import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import path from 'node:path';
import { PassThrough, Readable } from 'node:stream';
import test, { afterEach, beforeEach } from 'node:test';
import {
  DeleteObjectCommand,
  GetObjectCommand,
  HeadObjectCommand,
  PutObjectCommand,
} from '@aws-sdk/client-s3';
import { FieldValue, Timestamp } from 'firebase-admin/firestore';
import { adminAuth, adminDb, getAuditHmacSecret } from '../src/config/firebase';
import { handleGetAuthorizedDocumentAccess } from '../src/handlers/accessHandlers';
import { handleDeleteDocumentSecure } from '../src/handlers/deleteHandlers';
import { handleGrantDocumentAccess, handleRevokeDocumentAccess } from '../src/handlers/sharingHandlers';
import {
  handleConfirmDocumentUpload,
  handleRequestDocumentUpload,
  handleUploadDocumentBytes,
} from '../src/handlers/uploadHandlers';
import {
  VerifiableAuditEntry,
  VerifiableCheckpoint,
  verifyAuditChain,
} from '../src/services/auditService';
import { authenticateRequest } from '../src/middleware/auth';
import {
  getR2ConfigFromEnv,
  PrivateStorageService,
  PutPrivateObjectInput,
  R2StorageService,
  setPrivateStorageServiceForTests,
  StoredObjectMetadata,
} from '../src/services/r2StorageService';
import { ApiError, sendErrorResponse } from '../src/utils/errors';

// ---------------------------------------------------------------------------
// In-memory PrivateStorageService (simulates private R2 bucket without network)
// ---------------------------------------------------------------------------
class InMemoryR2Storage implements PrivateStorageService {
  public readonly objects = new Map<
    string,
    { body: Buffer; contentType: string; metadata?: Record<string, string> }
  >();
  public getStreamCalls = 0;

  async putObject(input: PutPrivateObjectInput): Promise<void> {
    this.objects.set(input.key, {
      body: Buffer.from(input.body),
      contentType: input.contentType,
      metadata: input.metadata,
    });
  }

  async headObject(key: string): Promise<StoredObjectMetadata | null> {
    const entry = this.objects.get(key);
    if (!entry) return null;
    return {
      sizeBytes: entry.body.byteLength,
      contentType: entry.contentType.split(';')[0].trim().toLowerCase(),
    };
  }

  async getObjectStream(key: string) {
    this.getStreamCalls += 1;
    const entry = this.objects.get(key);
    if (!entry) {
      throw new ApiError(404, 'STORAGE_OBJECT_MISSING', 'Document binary object not found.');
    }
    return Readable.from([entry.body]);
  }

  async deleteObject(key: string): Promise<void> {
    this.objects.delete(key);
  }
}

// ---------------------------------------------------------------------------
// Minimal deterministic in-memory Firestore + Auth test harness
// ---------------------------------------------------------------------------
function resolveSentinels(value: unknown): unknown {
  if (value === null || value === undefined) return value;
  if (value instanceof Timestamp) return value;
  if (
    typeof value === 'object' &&
    value !== null &&
    value.constructor?.name === 'ServerTimestampTransform'
  ) {
    return Timestamp.now();
  }
  if (Array.isArray(value)) {
    return value.map(resolveSentinels);
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (v === FieldValue.serverTimestamp()) {
        out[k] = Timestamp.now();
      } else {
        out[k] = resolveSentinels(v);
      }
    }
    return out;
  }
  return value;
}

class InMemoryFirestore {
  public readonly store = new Map<string, Map<string, Record<string, unknown>>>();
  private txChain: Promise<unknown> = Promise.resolve();

  private getCollectionMap(name: string): Map<string, Record<string, unknown>> {
    let map = this.store.get(name);
    if (!map) {
      map = new Map();
      this.store.set(name, map);
    }
    return map;
  }

  collection(name: string) {
    const colMap = this.getCollectionMap(name);
    const makeDocRef = (id: string) => ({
      id,
      path: `${name}/${id}`,
      get: async () => {
        const data = colMap.get(id);
        return {
          exists: Boolean(data),
          id,
          ref: makeDocRef(id),
          data: () => (data ? { ...data } : undefined),
        };
      },
      set: async (data: Record<string, unknown>) => {
        colMap.set(id, resolveSentinels(data) as Record<string, unknown>);
      },
      update: async (patch: Record<string, unknown>) => {
        const existing = colMap.get(id);
        if (!existing) throw new Error(`Doc ${name}/${id} does not exist`);
        colMap.set(id, { ...existing, ...(resolveSentinels(patch) as Record<string, unknown>) });
      },
      delete: async () => {
        colMap.delete(id);
      },
    });

    const buildQuery = (
      filters: Array<{ field: string; op: string; val: unknown }>,
      limitCount?: number
    ) => ({
      where(field: string, op: string, val: unknown) {
        return buildQuery([...filters, { field, op, val }], limitCount);
      },
      limit(n: number) {
        return buildQuery(filters, n);
      },
      get: async () => {
        let docs = Array.from(colMap.entries())
          .filter(([, data]) =>
            filters.every((f) => f.op === '==' && data[f.field] === f.val)
          )
          .map(([id, data]) => ({
            id,
            ref: makeDocRef(id),
            exists: true,
            data: () => ({ ...data }),
          }));
        if (typeof limitCount === 'number') {
          docs = docs.slice(0, limitCount);
        }
        return {
          empty: docs.length === 0,
          size: docs.length,
          docs,
        };
      },
    });

    return {
      doc: (id: string) => makeDocRef(id),
      where: (field: string, op: string, val: unknown) => buildQuery([{ field, op, val }]),
    };
  }

  async runTransaction<T>(fn: (tx: FirebaseFirestore.Transaction) => Promise<T>): Promise<T> {
    const run = async () => {
      const pendingWrites: Array<() => void> = [];
      const tx = {
        get: async (target: { get: () => Promise<unknown> }) => target.get(),
        set: (
          ref: { path: string; id: string },
          data: Record<string, unknown>
        ) => {
          const [col] = ref.path.split('/');
          pendingWrites.push(() => {
            this.getCollectionMap(col).set(ref.id, resolveSentinels(data) as Record<string, unknown>);
          });
        },
        update: (
          ref: { path: string; id: string },
          patch: Record<string, unknown>
        ) => {
          const [col] = ref.path.split('/');
          pendingWrites.push(() => {
            const colMap = this.getCollectionMap(col);
            const existing = colMap.get(ref.id);
            if (!existing) throw new Error(`Missing document ${ref.path} in transaction update`);
            colMap.set(ref.id, {
              ...existing,
              ...(resolveSentinels(patch) as Record<string, unknown>),
            });
          });
        },
      };
      const result = await fn(tx as unknown as FirebaseFirestore.Transaction);
      for (const write of pendingWrites) {
        write();
      }
      return result;
    };

    const next = this.txChain.then(run, run);
    this.txChain = next.catch(() => undefined);
    return next;
  }
}

function createMockReq(options: {
  method?: string;
  token?: string;
  headers?: Record<string, string>;
  body?: Record<string, unknown>;
  rawBody?: Buffer;
  query?: Record<string, string>;
}) {
  const req = new EventEmitter() as EventEmitter & {
    method: string;
    headers: Record<string, string>;
    body: unknown;
    rawBody?: Buffer;
    query: Record<string, string>;
  };
  req.method = options.method || 'POST';
  req.headers = { ...(options.headers || {}) };
  if (options.token) {
    req.headers.authorization = `Bearer ${options.token}`;
  }
  req.body = options.rawBody ?? options.body ?? {};
  req.rawBody = options.rawBody;
  req.query = options.query || {};
  return req;
}

function createMockRes() {
  const chunks: Buffer[] = [];
  const headers = new Map<string, string>();
  const res = new EventEmitter() as EventEmitter & {
    statusCode: number;
    headersSent: boolean;
    jsonBody?: unknown;
    status: (code: number) => unknown;
    json: (payload: unknown) => unknown;
    setHeader: (k: string, v: string) => void;
    write: (chunk: Buffer | string) => boolean;
    end: (cb?: () => void) => void;
    destroy: () => void;
    bodyBuffer: () => Buffer;
  };
  res.statusCode = 200;
  res.headersSent = false;
  res.status = (code: number) => {
    res.statusCode = code;
    return res;
  };
  res.json = (payload: unknown) => {
    res.headersSent = true;
    res.jsonBody = payload;
    return res;
  };
  res.setHeader = (k: string, v: string) => {
    headers.set(k.toLowerCase(), v);
  };
  res.write = (chunk: Buffer | string) => {
    res.headersSent = true;
    chunks.push(typeof chunk === 'string' ? Buffer.from(chunk) : chunk);
    return true;
  };
  res.end = (cb?: () => void) => {
    res.headersSent = true;
    cb?.();
  };
  res.destroy = () => undefined;
  res.bodyBuffer = () => Buffer.concat(chunks);
  return { res, headers };
}

// ---------------------------------------------------------------------------
// 1. R2 Config & S3-Compatible SDK Unit Tests
// ---------------------------------------------------------------------------
test('R2 config fails closed on missing or placeholder env variables and never leaks secrets', () => {
  assert.throws(
    () => getR2ConfigFromEnv({}),
    (err: unknown) => err instanceof ApiError && err.statusCode === 500 && err.code === 'R2_STORAGE_MISCONFIGURED'
  );

  assert.throws(
    () =>
      getR2ConfigFromEnv({
        R2_ACCOUNT_ID: 'your_r2_account_id',
        R2_ACCESS_KEY_ID: 'key_123456',
        R2_SECRET_ACCESS_KEY: 'secret_123456',
        R2_BUCKET_NAME: 'trustvault-private',
      }),
    (err: unknown) => err instanceof ApiError && err.code === 'R2_STORAGE_MISCONFIGURED'
  );

  const cfg = getR2ConfigFromEnv({
    R2_ACCOUNT_ID: 'acct_12345678',
    R2_ACCESS_KEY_ID: 'r2_access_key_test',
    R2_SECRET_ACCESS_KEY: 'r2_secret_key_test',
    R2_BUCKET_NAME: 'trustvault-private-docs',
  });
  assert.equal(cfg.accountId, 'acct_12345678');
  assert.equal(cfg.bucketName, 'trustvault-private-docs');
});

test('R2StorageService issues S3 commands with private CacheControl and handles 404/NotFound cleanly', async () => {
  const sentCommands: unknown[] = [];
  const fakeStream = new PassThrough();
  fakeStream.end(Buffer.from('r2-bytes'));

  const mockS3 = {
    async send(command: unknown) {
      sentCommands.push(command);
      if (command instanceof PutObjectCommand) {
        return { ETag: '"etag-1"' };
      }
      if (command instanceof HeadObjectCommand) {
        if (command.input.Key === 'missing.txt') {
          const err = new Error('NotFound');
          err.name = 'NotFound';
          throw err;
        }
        return { ContentLength: 8, ContentType: 'text/plain; charset=utf-8' };
      }
      if (command instanceof GetObjectCommand) {
        if (command.input.Key === 'missing.txt') {
          const err = new Error('NoSuchKey');
          err.name = 'NoSuchKey';
          throw err;
        }
        return { Body: fakeStream };
      }
      if (command instanceof DeleteObjectCommand) {
        return {};
      }
      throw new Error('Unexpected S3 command');
    },
  };

  const service = new R2StorageService(
    {
      accountId: 'acct_12345678',
      accessKeyId: 'access_test',
      secretAccessKey: 'secret_test',
      bucketName: 'trustvault-private-docs',
    },
    mockS3
  );

  await service.putObject({
    key: 'vault/u1/doc_1/report.txt',
    body: Buffer.from('r2-bytes'),
    contentType: 'text/plain',
    metadata: { ownerid: 'u1', documentid: 'doc_1' },
  });

  const putCmd = sentCommands[0] as PutObjectCommand;
  assert.equal(putCmd.input.Bucket, 'trustvault-private-docs');
  assert.equal(putCmd.input.Key, 'vault/u1/doc_1/report.txt');
  assert.equal(putCmd.input.CacheControl, 'no-store, private');
  assert.equal(putCmd.input.ACL, undefined);

  const meta = await service.headObject('vault/u1/doc_1/report.txt');
  assert.deepEqual(meta, { sizeBytes: 8, contentType: 'text/plain' });

  const missingMeta = await service.headObject('missing.txt');
  assert.equal(missingMeta, null);

  const stream = await service.getObjectStream('vault/u1/doc_1/report.txt');
  assert.ok(stream);

  await assert.rejects(
    () => service.getObjectStream('missing.txt'),
    (err: unknown) => err instanceof ApiError && err.statusCode === 404 && err.code === 'STORAGE_OBJECT_MISSING'
  );

  await service.deleteObject('vault/u1/doc_1/report.txt');
  assert.ok(sentCommands[5] instanceof DeleteObjectCommand);
});

test('Frontend source never references R2 credentials or @aws-sdk/client-s3', () => {
  const srcRoot = path.resolve(__dirname, '../../src');
  const files: string[] = [];
  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (/\.(ts|tsx|js|jsx)$/.test(entry.name)) files.push(full);
    }
  };
  walk(srcRoot);

  const forbidden = ['R2_ACCESS_KEY_ID', 'R2_SECRET_ACCESS_KEY', 'R2_ACCOUNT_ID', '@aws-sdk/client-s3'];
  for (const file of files) {
    const content = fs.readFileSync(file, 'utf8');
    for (const token of forbidden) {
      assert.equal(content.includes(token), false, `${file} must not reference ${token}`);
    }
  }
});

// ---------------------------------------------------------------------------
// 2. End-to-End Handler Security Tests with R2 Storage & Audit Chain
// ---------------------------------------------------------------------------
let memoryR2: InMemoryR2Storage;
let memoryDb: InMemoryFirestore;
let origSecret: string | undefined;
let origCollection: typeof adminDb.collection;
let origRunTx: typeof adminDb.runTransaction;
let origVerifyIdToken: typeof adminAuth.verifyIdToken;
let origGetUserByEmail: typeof adminAuth.getUserByEmail;

const USERS = {
  owner: { uid: 'uid_owner', email: 'owner@trustvault.test', name: 'Owner User', emailVerified: true },
  viewer: { uid: 'uid_viewer', email: 'viewer@trustvault.test', name: 'Viewer User', emailVerified: true },
  downloader: {
    uid: 'uid_downloader',
    email: 'downloader@trustvault.test',
    name: 'Downloader User',
    emailVerified: true,
  },
  outsider: {
    uid: 'uid_outsider',
    email: 'outsider@trustvault.test',
    name: 'Outsider User',
    emailVerified: true,
  },
  unverified: {
    uid: 'uid_unverified',
    email: 'unverified@trustvault.test',
    name: 'Unverified User',
    emailVerified: false,
  },
};

beforeEach(() => {
  origSecret = process.env.AUDIT_HMAC_SECRET;
  process.env.AUDIT_HMAC_SECRET = crypto.randomBytes(32).toString('hex');

  memoryR2 = new InMemoryR2Storage();
  setPrivateStorageServiceForTests(memoryR2);

  memoryDb = new InMemoryFirestore();
  origCollection = adminDb.collection.bind(adminDb);
  origRunTx = adminDb.runTransaction.bind(adminDb);
  origVerifyIdToken = adminAuth.verifyIdToken.bind(adminAuth);
  origGetUserByEmail = adminAuth.getUserByEmail.bind(adminAuth);

  (adminDb as unknown as { collection: unknown }).collection = (name: string) =>
    memoryDb.collection(name);
  (adminDb as unknown as { runTransaction: unknown }).runTransaction = <T>(
    fn: (tx: FirebaseFirestore.Transaction) => Promise<T>
  ) => memoryDb.runTransaction(fn);

  (adminAuth as unknown as { verifyIdToken: unknown }).verifyIdToken = async (token: string) => {
    const found = Object.entries(USERS).find(([key]) => `tok_${key}` === token);
    if (!found) {
      throw new Error('Invalid token');
    }
    const u = found[1];
    return {
      uid: u.uid,
      email: u.email,
      name: u.name,
      email_verified: u.emailVerified,
      auth_time: Math.floor(Date.now() / 1000),
    };
  };

  (adminAuth as unknown as { getUserByEmail: unknown }).getUserByEmail = async (email: string) => {
    const found = Object.values(USERS).find((u) => u.email === email.toLowerCase());
    if (!found) {
      const err = new Error('There is no user record corresponding to the provided identifier.') as Error & {
        code: string;
      };
      err.code = 'auth/user-not-found';
      throw err;
    }
    return {
      uid: found.uid,
      email: found.email,
      disabled: false,
    };
  };
});

afterEach(() => {
  setPrivateStorageServiceForTests(null);
  (adminDb as unknown as { collection: unknown }).collection = origCollection;
  (adminDb as unknown as { runTransaction: unknown }).runTransaction = origRunTx;
  (adminAuth as unknown as { verifyIdToken: unknown }).verifyIdToken = origVerifyIdToken;
  (adminAuth as unknown as { getUserByEmail: unknown }).getUserByEmail = origGetUserByEmail;
  if (origSecret === undefined) {
    delete process.env.AUDIT_HMAC_SECRET;
  } else {
    process.env.AUDIT_HMAC_SECRET = origSecret;
  }
});

test('End-to-end R2 upload, view, download, unauthorized access, immediate revocation, deletion, and audit chain', async () => {
  const secretContent = Buffer.from('Confidential R2 Document Body', 'utf8');

  // 1. Unauthenticated & unverified rejections
  await assert.rejects(
    () =>
      handleRequestDocumentUpload(
        createMockReq({ body: { fileName: 'secret.txt', mimeType: 'text/plain', sizeBytes: 10 } }) as never,
        createMockRes().res as never
      ),
    (err: unknown) => err instanceof ApiError && err.statusCode === 401
  );

  await assert.rejects(
    () =>
      handleRequestDocumentUpload(
        createMockReq({
          token: 'tok_unverified',
          body: { fileName: 'secret.txt', mimeType: 'text/plain', sizeBytes: 10 },
        }) as never,
        createMockRes().res as never
      ),
    (err: unknown) => err instanceof ApiError && err.statusCode === 403 && err.code === 'EMAIL_NOT_VERIFIED'
  );

  // 2. Three-step upload session state machine -> stored privately in R2
  const reqUploadRes = createMockRes();
  await handleRequestDocumentUpload(
    createMockReq({
      token: 'tok_owner',
      body: {
        fileName: 'board-memo.txt',
        mimeType: 'text/plain',
        sizeBytes: secretContent.byteLength,
      },
    }) as never,
    reqUploadRes.res as never
  );
  assert.equal(reqUploadRes.res.statusCode, 201);
  const { documentId, sessionId, uploadToken, storagePath } = reqUploadRes.res.jsonBody as {
    documentId: string;
    sessionId: string;
    uploadToken: string;
    storagePath: string;
  };
  assert.ok(storagePath.startsWith(`vault/${USERS.owner.uid}/${documentId}/`));

  const putRes = createMockRes();
  await handleUploadDocumentBytes(
    createMockReq({
      method: 'PUT',
      token: 'tok_owner',
      headers: {
        'content-type': 'text/plain',
        'x-upload-session-id': sessionId,
        'x-upload-token': uploadToken,
      },
      rawBody: secretContent,
    }) as never,
    putRes.res as never
  );
  assert.equal(putRes.res.statusCode, 200);
  assert.equal(memoryR2.objects.has(storagePath), true);

  // Replay of single-use upload token must fail (409)
  await assert.rejects(
    () =>
      handleUploadDocumentBytes(
        createMockReq({
          method: 'PUT',
          token: 'tok_owner',
          headers: {
            'content-type': 'text/plain',
            'x-upload-session-id': sessionId,
            'x-upload-token': uploadToken,
          },
          rawBody: secretContent,
        }) as never,
        createMockRes().res as never
      ),
    (err: unknown) => err instanceof ApiError && err.statusCode === 409
  );

  const confirmRes = createMockRes();
  await handleConfirmDocumentUpload(
    createMockReq({ token: 'tok_owner', body: { sessionId } }) as never,
    confirmRes.res as never
  );
  assert.equal(confirmRes.res.statusCode, 200);

  // Duplicate confirmation rejected (409)
  await assert.rejects(
    () =>
      handleConfirmDocumentUpload(
        createMockReq({ token: 'tok_owner', body: { sessionId } }) as never,
        createMockRes().res as never
      ),
    (err: unknown) => err instanceof ApiError && err.statusCode === 409
  );

  // 3. Outsider unauthorized access rejected with non-disclosing 404
  await assert.rejects(
    () =>
      handleGetAuthorizedDocumentAccess(
        createMockReq({
          method: 'GET',
          token: 'tok_outsider',
          query: { documentId, mode: 'VIEW' },
        }) as never,
        createMockRes().res as never
      ),
    (err: unknown) => err instanceof ApiError && err.statusCode === 404
  );
  assert.equal(memoryR2.getStreamCalls, 0);

  // 4. Grant VIEW and DOWNLOAD shares
  const grantViewRes = createMockRes();
  await handleGrantDocumentAccess(
    createMockReq({
      token: 'tok_owner',
      body: { documentId, recipientEmail: USERS.viewer.email, permission: 'VIEW' },
    }) as never,
    grantViewRes.res as never
  );
  assert.equal(grantViewRes.res.statusCode, 201);
  const { shareId: viewShareId } = grantViewRes.res.jsonBody as { shareId: string };

  const grantDlRes = createMockRes();
  await handleGrantDocumentAccess(
    createMockReq({
      token: 'tok_owner',
      body: { documentId, recipientEmail: USERS.downloader.email, permission: 'DOWNLOAD' },
    }) as never,
    grantDlRes.res as never
  );
  assert.equal(grantDlRes.res.statusCode, 201);

  // 5. VIEW recipient can VIEW (inline, no-store)
  const viewRes = createMockRes();
  await handleGetAuthorizedDocumentAccess(
    createMockReq({
      method: 'GET',
      token: 'tok_viewer',
      query: { documentId, mode: 'VIEW' },
    }) as never,
    viewRes.res as never
  );
  assert.equal(viewRes.res.statusCode, 200);
  assert.equal(viewRes.res.bodyBuffer().toString('utf8'), secretContent.toString('utf8'));
  assert.match(viewRes.headers.get('content-disposition') || '', /^inline;/);
  assert.match(viewRes.headers.get('cache-control') || '', /no-store/);

  // 6. VIEW recipient cannot DOWNLOAD (403 DOWNLOAD_FORBIDDEN, zero extra R2 stream reads)
  const streamsBeforeForbiddenDl = memoryR2.getStreamCalls;
  await assert.rejects(
    () =>
      handleGetAuthorizedDocumentAccess(
        createMockReq({
          method: 'GET',
          token: 'tok_viewer',
          query: { documentId, mode: 'DOWNLOAD' },
        }) as never,
        createMockRes().res as never
      ),
    (err: unknown) => err instanceof ApiError && err.statusCode === 403 && err.code === 'DOWNLOAD_FORBIDDEN'
  );
  assert.equal(memoryR2.getStreamCalls, streamsBeforeForbiddenDl);

  // 7. DOWNLOAD recipient can DOWNLOAD (attachment)
  const dlRes = createMockRes();
  await handleGetAuthorizedDocumentAccess(
    createMockReq({
      method: 'GET',
      token: 'tok_downloader',
      query: { documentId, mode: 'DOWNLOAD' },
    }) as never,
    dlRes.res as never
  );
  assert.equal(dlRes.res.statusCode, 200);
  assert.equal(dlRes.res.bodyBuffer().toString('utf8'), secretContent.toString('utf8'));
  assert.match(dlRes.headers.get('content-disposition') || '', /^attachment;/);

  // 8. Immediate revocation blocks VIEW immediately with zero R2 stream opened
  const revokeRes = createMockRes();
  await handleRevokeDocumentAccess(
    createMockReq({ token: 'tok_owner', body: { shareId: viewShareId } }) as never,
    revokeRes.res as never
  );
  assert.equal(revokeRes.res.statusCode, 200);

  const streamsBeforeRevokedRead = memoryR2.getStreamCalls;
  await assert.rejects(
    () =>
      handleGetAuthorizedDocumentAccess(
        createMockReq({
          method: 'GET',
          token: 'tok_viewer',
          query: { documentId, mode: 'VIEW' },
        }) as never,
        createMockRes().res as never
      ),
    (err: unknown) => err instanceof ApiError && err.statusCode === 403 && err.code === 'ACCESS_REVOKED'
  );
  assert.equal(memoryR2.getStreamCalls, streamsBeforeRevokedRead);

  // 9. Non-owner cannot delete (403), owner delete removes R2 object & revokes remaining shares
  await assert.rejects(
    () =>
      handleDeleteDocumentSecure(
        createMockReq({ token: 'tok_outsider', body: { documentId } }) as never,
        createMockRes().res as never
      ),
    (err: unknown) => err instanceof ApiError && err.statusCode === 403
  );

  const deleteRes = createMockRes();
  await handleDeleteDocumentSecure(
    createMockReq({ token: 'tok_owner', body: { documentId } }) as never,
    deleteRes.res as never
  );
  assert.equal(deleteRes.res.statusCode, 200);
  assert.equal(memoryR2.objects.has(storagePath), false);

  await assert.rejects(
    () =>
      handleGetAuthorizedDocumentAccess(
        createMockReq({
          method: 'GET',
          token: 'tok_downloader',
          query: { documentId, mode: 'DOWNLOAD' },
        }) as never,
        createMockRes().res as never
      ),
    (err: unknown) => err instanceof ApiError && err.statusCode === 404
  );

  // 10. Tamper-evident audit chain & HMAC checkpoints verify cleanly across all events
  const auditEntries = Array.from(memoryDb.store.get('auditLogs')?.values() || [])
    .map((d) => d as unknown as VerifiableAuditEntry)
    .sort((a, b) => a.sequenceNumber - b.sequenceNumber);
  const checkpoints = Array.from(memoryDb.store.get('auditCheckpoints')?.values() || [])
    .map((d) => d as unknown as VerifiableCheckpoint)
    .sort((a, b) => a.sequenceNumber - b.sequenceNumber);

  assert.ok(auditEntries.some((e) => e.action === 'UPLOAD' && e.result === 'SUCCESS'));
  assert.ok(auditEntries.some((e) => e.action === 'VIEW' && e.result === 'SUCCESS'));
  assert.ok(auditEntries.some((e) => e.action === 'DOWNLOAD' && e.result === 'SUCCESS'));
  assert.ok(auditEntries.some((e) => e.action === 'ACCESS_DENIED' && e.result === 'DENIED'));
  assert.ok(auditEntries.some((e) => e.action === 'SHARE_REVOKED' && e.result === 'SUCCESS'));
  assert.ok(auditEntries.some((e) => e.action === 'DELETE' && e.result === 'SUCCESS'));

  const chainCheck = verifyAuditChain(auditEntries, {
    checkpoints,
    secret: getAuditHmacSecret(),
  });
  assert.equal(chainCheck.valid, true, chainCheck.errors.join('; '));
});

test('Auth middleware distinguishes invalid user tokens from Firebase Admin IAM/backend failures', async () => {
  // 1. Genuine invalid/expired user token -> 401 INVALID_TOKEN
  (adminAuth as unknown as { verifyIdToken: unknown }).verifyIdToken = async () => {
    const err = new Error('Firebase ID token has expired.') as Error & { code: string };
    err.code = 'auth/id-token-expired';
    throw err;
  };
  await assert.rejects(
    () => authenticateRequest(createMockReq({ token: 'expired_jwt' }) as never),
    (err: unknown) => err instanceof ApiError && err.statusCode === 401 && err.code === 'INVALID_TOKEN'
  );

  // 2. Revoked user token -> 401 TOKEN_REVOKED
  (adminAuth as unknown as { verifyIdToken: unknown }).verifyIdToken = async () => {
    const err = new Error('Token revoked') as Error & { code: string };
    err.code = 'auth/id-token-revoked';
    throw err;
  };
  await assert.rejects(
    () => authenticateRequest(createMockReq({ token: 'revoked_jwt' }) as never),
    (err: unknown) => err instanceof ApiError && err.statusCode === 401 && err.code === 'TOKEN_REVOKED'
  );

  // 3. Identity Toolkit / Admin backend internal error -> 500 AUTH_BACKEND_MISCONFIGURED (never 401)
  (adminAuth as unknown as { verifyIdToken: unknown }).verifyIdToken = async () => {
    const err = new Error(
      'https://console.developers.google.com/apis/api/identitytoolkit.googleapis.com/overview?project=1018618956575'
    ) as Error & { code: string };
    err.code = 'auth/internal-error';
    throw err;
  };
  await assert.rejects(
    () => authenticateRequest(createMockReq({ token: 'valid_jwt' }) as never),
    (err: unknown) =>
      err instanceof ApiError && err.statusCode === 500 && err.code === 'AUTH_BACKEND_MISCONFIGURED'
  );

  // 4. Firestore admins/{uid} lookup PERMISSION_DENIED -> 500 FIREBASE_ADMIN_PERMISSION_DENIED
  (adminAuth as unknown as { verifyIdToken: unknown }).verifyIdToken = async () => ({
    uid: USERS.owner.uid,
    email: USERS.owner.email,
    name: USERS.owner.name,
    email_verified: true,
    auth_time: Math.floor(Date.now() / 1000),
  });
  (adminDb as unknown as { collection: unknown }).collection = () => ({
    doc: () => ({
      get: async () => {
        const err = new Error('7 PERMISSION_DENIED: Missing or insufficient permissions.') as Error & {
          code: number;
        };
        err.code = 7;
        throw err;
      },
    }),
  });
  await assert.rejects(
    () => authenticateRequest(createMockReq({ token: 'valid_jwt' }) as never),
    (err: unknown) =>
      err instanceof ApiError &&
      err.statusCode === 500 &&
      err.code === 'FIREBASE_ADMIN_PERMISSION_DENIED'
  );

  // 5. sendErrorResponse classifies raw gRPC PERMISSION_DENIED safely without leaking internals
  const { res } = createMockRes();
  const rawGrpcErr = new Error('7 PERMISSION_DENIED: Missing or insufficient permissions.') as Error & {
    code: number;
  };
  rawGrpcErr.code = 7;
  sendErrorResponse(res as never, rawGrpcErr);
  assert.equal(res.statusCode, 500);
  const payload = res.jsonBody as { error: { code: string; message: string } };
  assert.equal(payload.error.code, 'FIREBASE_ADMIN_PERMISSION_DENIED');
  assert.equal(payload.error.message.includes('1018618956575'), false);
});

test('Upload failure logs safely and marks session UPLOAD_FAILED without silent catch', async () => {
  const payload = Buffer.from('Confidential payload', 'utf8');
  const reqRes = createMockRes();
  await handleRequestDocumentUpload(
    createMockReq({
      token: 'tok_owner',
      body: { fileName: 'report.txt', mimeType: 'text/plain', sizeBytes: payload.byteLength },
    }) as never,
    reqRes.res as never
  );
  const { sessionId, uploadToken } = reqRes.res.jsonBody as {
    sessionId: string;
    uploadToken: string;
  };

  setPrivateStorageServiceForTests({
    async putObject() {
      throw new ApiError(
        500,
        'R2_STORAGE_MISCONFIGURED',
        'Cloudflare R2 configuration variable R2_ACCOUNT_ID is missing or invalid.'
      );
    },
    async headObject() {
      return null;
    },
    async getObjectStream() {
      throw new Error('unused');
    },
    async deleteObject() {},
  });

  const loggedErrors: unknown[][] = [];
  const origConsoleError = console.error;
  console.error = (...args: unknown[]) => {
    loggedErrors.push(args);
  };
  try {
    await assert.rejects(
      () =>
        handleUploadDocumentBytes(
          createMockReq({
            method: 'PUT',
            token: 'tok_owner',
            headers: {
              'content-type': 'text/plain',
              'x-upload-session-id': sessionId,
              'x-upload-token': uploadToken,
            },
            rawBody: payload,
          }) as never,
          createMockRes().res as never
        ),
      (err: unknown) => err instanceof ApiError && err.code === 'R2_STORAGE_MISCONFIGURED'
    );
  } finally {
    console.error = origConsoleError;
  }

  const sessionDoc = memoryDb.store.get('uploadSessions')?.get(sessionId);
  assert.equal(sessionDoc?.status, 'UPLOAD_FAILED');
  assert.equal(sessionDoc?.failureCode, 'R2_STORAGE_MISCONFIGURED');
  assert.equal(loggedErrors.length, 1);
  assert.equal(JSON.stringify(loggedErrors).includes(uploadToken), false);
});

test('grantDocumentAccess distinguishes missing recipient from Firebase Admin IAM and network/internal errors', async () => {
  const docId = 'doc_share_err_test';
  await memoryDb.collection('documents').doc(docId).set({
    id: docId,
    ownerId: USERS.owner.uid,
    ownerEmail: USERS.owner.email,
    ownerName: USERS.owner.name,
    fileName: 'policy.pdf',
    mimeType: 'application/pdf',
    sizeBytes: 1024,
    storagePath: `vault/${USERS.owner.uid}/${docId}/policy.pdf`,
    status: 'ACTIVE',
    shareCount: 0,
  });

  // 1. Genuine missing recipient (auth/user-not-found) -> 404 RECIPIENT_NOT_FOUND
  await assert.rejects(
    () =>
      handleGrantDocumentAccess(
        createMockReq({
          token: 'tok_owner',
          body: {
            documentId: docId,
            recipientEmail: 'missing.user@trustvault.test',
            permission: 'VIEW',
          },
        }) as never,
        createMockRes().res as never
      ),
    (err: unknown) =>
      err instanceof ApiError && err.statusCode === 404 && err.code === 'RECIPIENT_NOT_FOUND'
  );

  // 2. Firebase Admin IAM permission denied -> 500 FIREBASE_ADMIN_PERMISSION_DENIED (never 404)
  const origConsoleError = console.error;
  console.error = () => undefined;
  try {
    (adminAuth as unknown as { getUserByEmail: unknown }).getUserByEmail = async () => {
      const err = new Error('Insufficient permission to access Identity Toolkit resource.') as Error & {
        code: string;
      };
      err.code = 'auth/insufficient-permission';
      throw err;
    };

    await assert.rejects(
      () =>
        handleGrantDocumentAccess(
          createMockReq({
            token: 'tok_owner',
            body: {
              documentId: docId,
              recipientEmail: USERS.viewer.email,
              permission: 'VIEW',
            },
          }) as never,
          createMockRes().res as never
        ),
      (err: unknown) =>
        err instanceof ApiError &&
        err.statusCode === 500 &&
        err.code === 'FIREBASE_ADMIN_PERMISSION_DENIED'
    );

    // 3. Firebase Admin internal/config error -> 500 AUTH_BACKEND_MISCONFIGURED (never 404)
    (adminAuth as unknown as { getUserByEmail: unknown }).getUserByEmail = async () => {
      const err = new Error(
        'https://console.developers.google.com/apis/api/identitytoolkit.googleapis.com/overview'
      ) as Error & { code: string };
      err.code = 'auth/internal-error';
      throw err;
    };

    await assert.rejects(
      () =>
        handleGrantDocumentAccess(
          createMockReq({
            token: 'tok_owner',
            body: {
              documentId: docId,
              recipientEmail: USERS.viewer.email,
              permission: 'VIEW',
            },
          }) as never,
          createMockRes().res as never
        ),
      (err: unknown) =>
        err instanceof ApiError &&
        err.statusCode === 500 &&
        err.code === 'AUTH_BACKEND_MISCONFIGURED'
    );

    // 4. Generic network failure -> NOT masked as 404; sendErrorResponse returns 500 INTERNAL_ERROR
    (adminAuth as unknown as { getUserByEmail: unknown }).getUserByEmail = async () => {
      const err = new Error('read ECONNRESET') as Error & { code: string };
      err.code = 'ECONNRESET';
      throw err;
    };

    let caughtNetworkErr: unknown;
    try {
      await handleGrantDocumentAccess(
        createMockReq({
          token: 'tok_owner',
          body: {
            documentId: docId,
            recipientEmail: USERS.viewer.email,
            permission: 'VIEW',
          },
        }) as never,
        createMockRes().res as never
      );
      assert.fail('Expected handleGrantDocumentAccess to reject on network error');
    } catch (err) {
      caughtNetworkErr = err;
    }
    assert.equal(caughtNetworkErr instanceof ApiError, false);

    const { res: netRes } = createMockRes();
    sendErrorResponse(netRes as never, caughtNetworkErr);
    assert.equal(netRes.statusCode, 500);
    assert.deepEqual(netRes.jsonBody, {
      error: {
        code: 'INTERNAL_ERROR',
        message: 'An unexpected server error occurred. Please try again later.',
      },
    });
  } finally {
    console.error = origConsoleError;
  }
});
