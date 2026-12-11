import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import type { AddressInfo } from 'node:net';
import http from 'node:http';
import { Readable } from 'node:stream';
import test, { after, afterEach, before, beforeEach } from 'node:test';
import { FieldValue, Timestamp } from 'firebase-admin/firestore';
import { adminAuth, adminDb } from '../src/config/firebase';
import { createApiApp } from '../src/server';
import {
  PrivateStorageService,
  PutPrivateObjectInput,
  setPrivateStorageServiceForTests,
  StoredObjectMetadata,
} from '../src/services/supabaseStorageService';
import { ApiError } from '../src/utils/errors';
import { createCsrfToken } from '../src/middleware/sessionSecurity';

class InMemoryPrivateStorage implements PrivateStorageService {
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
      orderBySpec?: { field: string; direction: 'asc' | 'desc' },
      limitCount?: number
    ) => ({
      where(field: string, op: string, val: unknown) {
        return buildQuery([...filters, { field, op, val }], orderBySpec, limitCount);
      },
      orderBy(field: string, direction: 'asc' | 'desc' = 'asc') {
        return buildQuery(filters, { field, direction }, limitCount);
      },
      limit(n: number) {
        return buildQuery(filters, orderBySpec, n);
      },
      get: async () => {
        let entries = Array.from(colMap.entries()).filter(([, data]) =>
          filters.every((f) => f.op === '==' && data[f.field] === f.val)
        );
        if (orderBySpec) {
          entries.sort(([, a], [, b]) => {
            const va = Number(a[orderBySpec.field] ?? 0);
            const vb = Number(b[orderBySpec.field] ?? 0);
            return orderBySpec.direction === 'desc' ? vb - va : va - vb;
          });
        }
        if (typeof limitCount === 'number') {
          entries = entries.slice(0, limitCount);
        }
        const docs = entries.map(([id, data]) => ({
          id,
          ref: makeDocRef(id),
          exists: true,
          data: () => ({ ...data }),
        }));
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
      orderBy: (field: string, direction: 'asc' | 'desc' = 'asc') =>
        buildQuery([], { field, direction }),
      limit: (n: number) => buildQuery([], undefined, n),
      get: async () => buildQuery([]).get(),
    };
  }

  async runTransaction<T>(fn: (tx: FirebaseFirestore.Transaction) => Promise<T>): Promise<T> {
    const run = async () => {
      const pendingWrites: Array<() => void> = [];
      const tx = {
        get: async (target: { get: () => Promise<unknown> }) => target.get(),
        set: (ref: { path: string; id: string }, data: Record<string, unknown>) => {
          const [col] = ref.path.split('/');
          pendingWrites.push(() => {
            this.getCollectionMap(col).set(ref.id, resolveSentinels(data) as Record<string, unknown>);
          });
        },
        update: (ref: { path: string; id: string }, patch: Record<string, unknown>) => {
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

const USERS = {
  owner: { uid: 'uid_user_a', email: 'usera@trustvault.test', name: 'User A', emailVerified: true },
  viewer: { uid: 'uid_user_b', email: 'userb@trustvault.test', name: 'User B', emailVerified: true },
  downloader: {
    uid: 'uid_user_c',
    email: 'userc@trustvault.test',
    name: 'User C',
    emailVerified: true,
  },
  admin: { uid: 'uid_admin', email: 'admin@trustvault.test', name: 'Sec Admin', emailVerified: true },
};

const SESSION_COOKIES = {
  owner: 'session_owner',
  viewer: 'session_viewer',
  downloader: 'session_downloader',
  admin: 'session_admin',
};

function authHeaders(token: string): Record<string, string> {
  const key = token.replace(/^tok_/, '') as keyof typeof SESSION_COOKIES;
  const cookie = SESSION_COOKIES[key];

  if (!cookie) {
    throw new Error(`Unknown test token: ${token}`);
  }

  return {
    Cookie: `tv_session=${cookie}`,
    'X-CSRF-Token': createCsrfToken(cookie),
  };
}
let server: http.Server;
let baseUrl: string;
let memoryStorage: InMemoryPrivateStorage;
let memoryDb: InMemoryFirestore;
let origSecret: string | undefined;
let origAppUrl: string | undefined;
let origCollection: typeof adminDb.collection;
let origRunTx: typeof adminDb.runTransaction;
let origVerifyIdToken: typeof adminAuth.verifyIdToken;
let origVerifySessionCookie: typeof adminAuth.verifySessionCookie;
let origGetUserByEmail: typeof adminAuth.getUserByEmail;

before(async () => {
  const app = createApiApp();
  server = await new Promise<http.Server>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const addr = server.address() as AddressInfo;
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

after(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

beforeEach(async () => {
  origSecret = process.env.AUDIT_HMAC_SECRET;
  origAppUrl = process.env.APP_URL;
  process.env.AUDIT_HMAC_SECRET = crypto.randomBytes(32).toString('hex');
  process.env.APP_URL = 'https://trustvault-eval.vercel.app';

  memoryStorage = new InMemoryPrivateStorage();
  setPrivateStorageServiceForTests(memoryStorage);

  memoryDb = new InMemoryFirestore();
  await memoryDb.collection('admins').doc(USERS.admin.uid).set({ active: true });

  origCollection = adminDb.collection.bind(adminDb);
  origRunTx = adminDb.runTransaction.bind(adminDb);
  origVerifyIdToken = adminAuth.verifyIdToken.bind(adminAuth);
  origVerifySessionCookie = adminAuth.verifySessionCookie.bind(adminAuth);
  origGetUserByEmail = adminAuth.getUserByEmail.bind(adminAuth);

  (adminDb as unknown as { collection: unknown }).collection = (name: string) =>
    memoryDb.collection(name);
  (adminDb as unknown as { runTransaction: unknown }).runTransaction = <T>(
    fn: (tx: FirebaseFirestore.Transaction) => Promise<T>
  ) => memoryDb.runTransaction(fn);

  (adminAuth as unknown as { verifyIdToken: unknown }).verifyIdToken = async (token: string) => {
    const found = Object.entries(USERS).find(([key]) => `tok_${key}` === token);
    if (!found) throw new Error('Invalid token');
    const u = found[1];
    return {
      uid: u.uid,
      email: u.email,
      name: u.name,
      email_verified: u.emailVerified,
      auth_time: Math.floor(Date.now() / 1000),
    };
  };

  (adminAuth as unknown as { verifySessionCookie: unknown }).verifySessionCookie =
    async (cookie: string) => {
      const found = Object.entries(SESSION_COOKIES).find(([, value]) => value === cookie);
      if (!found) throw new Error('Invalid session cookie');

      const u = USERS[found[0] as keyof typeof USERS];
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
      const err = new Error('User not found') as Error & { code: string };
      err.code = 'auth/user-not-found';
      throw err;
    }
    return { uid: found.uid, email: found.email, disabled: false };
  };
});

afterEach(() => {
  setPrivateStorageServiceForTests(null);
  (adminDb as unknown as { collection: unknown }).collection = origCollection;
  (adminDb as unknown as { runTransaction: unknown }).runTransaction = origRunTx;
  (adminAuth as unknown as { verifyIdToken: unknown }).verifyIdToken = origVerifyIdToken;
  (adminAuth as unknown as { verifySessionCookie: unknown }).verifySessionCookie = origVerifySessionCookie;
  (adminAuth as unknown as { getUserByEmail: unknown }).getUserByEmail = origGetUserByEmail;
  if (origSecret === undefined) delete process.env.AUDIT_HMAC_SECRET;
  else process.env.AUDIT_HMAC_SECRET = origSecret;
  if (origAppUrl === undefined) delete process.env.APP_URL;
  else process.env.APP_URL = origAppUrl;
});

async function uploadOverHttp(
  token: string,
  fileName: string,
  mimeType: string,
  payload: Buffer,
  prefix = ''
): Promise<{ documentId: string; sessionId: string }> {
  const reqRes = await fetch(`${baseUrl}${prefix}/requestDocumentUpload`, {
    method: 'POST',
    headers: {
      ...authHeaders(token),
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ fileName, mimeType, sizeBytes: payload.byteLength }),
  });
  assert.equal(reqRes.status, 201);
  const { documentId, sessionId, uploadToken } = (await reqRes.json()) as {
    documentId: string;
    sessionId: string;
    uploadToken: string;
  };

  const putRes = await fetch(`${baseUrl}${prefix}/uploadDocumentBytes`, {
    method: 'PUT',
    headers: {
      ...authHeaders(token),
      'Content-Type': mimeType,
      'X-Upload-Session-Id': sessionId,
      'X-Upload-Token': uploadToken,
    },
    body: new Uint8Array(payload),
  });
  assert.equal(putRes.status, 200);

  const confirmRes = await fetch(`${baseUrl}${prefix}/confirmDocumentUpload`, {
    method: 'POST',
    headers: {
      ...authHeaders(token),
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ sessionId }),
  });
  assert.equal(confirmRes.status, 200);
  return { documentId, sessionId };
}

test('HTTP Express: Health, Security Headers, and Strict CORS Policy', async () => {
  const health = await fetch(`${baseUrl}/api/health`);
  assert.equal(health.status, 200);
  assert.equal(health.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(health.headers.get('x-frame-options'), 'DENY');
  assert.equal(health.headers.get('referrer-policy'), 'no-referrer');
  assert.equal(health.headers.get('x-powered-by'), null);

  // Configured APP_URL origin is permitted
  const okCors = await fetch(`${baseUrl}/recordLoginAudit`, {
    method: 'POST',
    headers: {
      ...authHeaders('tok_owner'),
      Origin: 'https://trustvault-eval.vercel.app',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ loginAttemptId: 'cors_ok_1' }),
  });
  assert.equal(okCors.status, 200);
  assert.equal(okCors.headers.get('access-control-allow-origin'), 'https://trustvault-eval.vercel.app');

  // Untrusted third-party Vercel/Render/attacker origins are blocked (403 ORIGIN_FORBIDDEN)
  for (const evilOrigin of [
    'https://attacker-clone.vercel.app',
    'https://evil-tenant.onrender.com',
    'https://evil.example.com',
  ]) {
    const evilCors = await fetch(`${baseUrl}/recordLoginAudit`, {
      method: 'POST',
      headers: {
        ...authHeaders('tok_owner'),
        Origin: evilOrigin,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({}),
    });
    assert.equal(evilCors.status, 403, `Must reject untrusted origin ${evilOrigin}`);
  }
});

test('HTTP Express: G1/G2/G3/G4 Direct API attacks, ID manipulation, immediate revocation, and owner-only ops', async () => {
  const content = Buffer.from('%PDF-1.7\nConfidential TrustVault Assessment\n', 'utf8');
  const { documentId } = await uploadOverHttp('tok_owner', 'assessment.pdf', 'application/pdf', content, '/api');

  // 1. Unauthenticated document access -> 401
  const unauthGet = await fetch(`${baseUrl}/api/getAuthorizedDocumentAccess?documentId=${documentId}&mode=VIEW`);
  assert.equal(unauthGet.status, 401);

  // 2. Unauthorized document access by User B -> 404 non-disclosing (0 storage reads)
  const unauthUserB = await fetch(
    `${baseUrl}/api/getAuthorizedDocumentAccess?documentId=${documentId}&mode=VIEW`,
    { headers: { ...authHeaders('tok_viewer') } }
  );
  assert.equal(unauthUserB.status, 404);
  assert.equal(memoryStorage.getStreamCalls, 0);

  // 3. Document ID manipulation / traversal -> 400 INVALID_ID
  for (const badId of ['../secret', 'doc/../../etc', 'bad id with spaces']) {
    const badRes = await fetch(
      `${baseUrl}/api/getAuthorizedDocumentAccess?documentId=${encodeURIComponent(badId)}&mode=VIEW`,
      { headers: { ...authHeaders('tok_viewer') } }
    );
    assert.equal(badRes.status, 400);
  }

  // Guessed nonexistent document ID -> 404
  const guessedRes = await fetch(
    `${baseUrl}/api/getAuthorizedDocumentAccess?documentId=doc_00000000000000000000000000000000&mode=VIEW`,
    { headers: { ...authHeaders('tok_viewer') } }
  );
  assert.equal(guessedRes.status, 404);

  // 4. Unauthorized sharing & deletion by User B -> 403 FORBIDDEN
  const unauthShare = await fetch(`${baseUrl}/api/grantDocumentAccess`, {
    method: 'POST',
    headers: { ...authHeaders('tok_viewer'), 'Content-Type': 'application/json' },
    body: JSON.stringify({
      documentId,
      recipientEmail: USERS.viewer.email,
      permission: 'DOWNLOAD',
      ownerId: USERS.viewer.uid, // Spoofed frontend ownerId must be ignored
    }),
  });
  assert.equal(unauthShare.status, 403);

  const unauthDelete = await fetch(`${baseUrl}/api/deleteDocumentSecure`, {
    method: 'POST',
    headers: { ...authHeaders('tok_viewer'), 'Content-Type': 'application/json' },
    body: JSON.stringify({ documentId }),
  });
  assert.equal(unauthDelete.status, 403);

  // 5. Grant VIEW to User B and DOWNLOAD to User C
  const shareBRes = await fetch(`${baseUrl}/api/grantDocumentAccess`, {
    method: 'POST',
    headers: { ...authHeaders('tok_owner'), 'Content-Type': 'application/json' },
    body: JSON.stringify({ documentId, recipientEmail: USERS.viewer.email, permission: 'VIEW' }),
  });
  assert.equal(shareBRes.status, 201);
  const { shareId: shareBId } = (await shareBRes.json()) as { shareId: string };

  const shareCRes = await fetch(`${baseUrl}/api/grantDocumentAccess`, {
    method: 'POST',
    headers: { ...authHeaders('tok_owner'), 'Content-Type': 'application/json' },
    body: JSON.stringify({ documentId, recipientEmail: USERS.downloader.email, permission: 'DOWNLOAD' }),
  });
  assert.equal(shareCRes.status, 201);

  // User B can VIEW (inline, no-store)
  const viewB = await fetch(
    `${baseUrl}/api/getAuthorizedDocumentAccess?documentId=${documentId}&mode=VIEW`,
    { headers: { ...authHeaders('tok_viewer') } }
  );
  assert.equal(viewB.status, 200);
  assert.equal(Buffer.from(await viewB.arrayBuffer()).toString('utf8'), content.toString('utf8'));
  assert.match(viewB.headers.get('content-disposition') || '', /^inline;/);
  assert.match(viewB.headers.get('cache-control') || '', /no-store/);

  // User B CANNOT DOWNLOAD (403 DOWNLOAD_FORBIDDEN)
  const dlB = await fetch(
    `${baseUrl}/api/getAuthorizedDocumentAccess?documentId=${documentId}&mode=DOWNLOAD`,
    { headers: { ...authHeaders('tok_viewer') } }
  );
  assert.equal(dlB.status, 403);
  const dlBBody = (await dlB.json()) as { error: { code: string } };
  assert.equal(dlBBody.error.code, 'DOWNLOAD_FORBIDDEN');

  // User C can DOWNLOAD (200 attachment)
  const dlC = await fetch(
    `${baseUrl}/api/getAuthorizedDocumentAccess?documentId=${documentId}&mode=DOWNLOAD`,
    { headers: { ...authHeaders('tok_downloader') } }
  );
  assert.equal(dlC.status, 200);
  assert.match(dlC.headers.get('content-disposition') || '', /^attachment;/);

  // Unauthorized revoke by User C -> 403
  const unauthRevoke = await fetch(`${baseUrl}/api/revokeDocumentAccess`, {
    method: 'POST',
    headers: { ...authHeaders('tok_downloader'), 'Content-Type': 'application/json' },
    body: JSON.stringify({ shareId: shareBId }),
  });
  assert.equal(unauthRevoke.status, 403);

  // 6. Immediate revocation by owner -> User B immediately blocked on same route & download
  const revokeB = await fetch(`${baseUrl}/api/revokeDocumentAccess`, {
    method: 'POST',
    headers: { ...authHeaders('tok_owner'), 'Content-Type': 'application/json' },
    body: JSON.stringify({ shareId: shareBId }),
  });
  assert.equal(revokeB.status, 200);

  const streamsBeforeRevoked = memoryStorage.getStreamCalls;
  const afterRevokeView = await fetch(
    `${baseUrl}/api/getAuthorizedDocumentAccess?documentId=${documentId}&mode=VIEW`,
    { headers: { ...authHeaders('tok_viewer') } }
  );
  assert.equal(afterRevokeView.status, 403);
  const afterRevokeDl = await fetch(
    `${baseUrl}/api/getAuthorizedDocumentAccess?documentId=${documentId}&mode=DOWNLOAD`,
    { headers: { ...authHeaders('tok_viewer') } }
  );
  assert.equal(afterRevokeDl.status, 403);
  assert.equal(memoryStorage.getStreamCalls, streamsBeforeRevoked);
});

test('HTTP Express: G5 Audit scoping, concurrent sequence integrity, duplicate prevention, and tamper detection', async () => {
  // Concurrent LOGIN + UPLOAD + SHARE operations
  const [l1, l2, l3] = await Promise.all([
    fetch(`${baseUrl}/recordLoginAudit`, {
      method: 'POST',
      headers: { ...authHeaders('tok_owner'), 'Content-Type': 'application/json' },
      body: JSON.stringify({ loginAttemptId: 'conc_1' }),
    }),
    fetch(`${baseUrl}/recordLoginAudit`, {
      method: 'POST',
      headers: { ...authHeaders('tok_owner'), 'Content-Type': 'application/json' },
      body: JSON.stringify({ loginAttemptId: 'conc_1' }), // Retry duplicate!
    }),
    fetch(`${baseUrl}/recordLoginAudit`, {
      method: 'POST',
      headers: { ...authHeaders('tok_viewer'), 'Content-Type': 'application/json' },
      body: JSON.stringify({ loginAttemptId: 'conc_2' }),
    }),
  ]);
  assert.equal(l1.status, 200);
  assert.equal(l2.status, 200);
  assert.equal(l3.status, 200);

  const docBuf = Buffer.from('Concurrent Audit Integrity Payload', 'utf8');
  const { documentId } = await uploadOverHttp('tok_owner', 'audit-check.txt', 'text/plain', docBuf);

  await fetch(`${baseUrl}/grantDocumentAccess`, {
    method: 'POST',
    headers: { ...authHeaders('tok_owner'), 'Content-Type': 'application/json' },
    body: JSON.stringify({ documentId, recipientEmail: USERS.viewer.email, permission: 'VIEW' }),
  });

  // Scoped audit logs: User B must only see logs where actorUid === User B or ownerId === User B
  const userBLogsRes = await fetch(`${baseUrl}/getAuditLogs`, {
    headers: { ...authHeaders('tok_viewer') },
  });
  assert.equal(userBLogsRes.status, 200);
  const userBLogsBody = (await userBLogsRes.json()) as {
    scope: string;
    logs: Array<{ ownerId: string; actorUid: string; action: string }>;
  };
  assert.equal(userBLogsBody.scope, 'USER_SCOPED');
  assert.ok(
    userBLogsBody.logs.every(
      (l) => l.ownerId === USERS.viewer.uid || l.actorUid === USERS.viewer.uid
    )
  );
  // Must NOT see User A's LOGIN or UPLOAD audit records
  assert.equal(
    userBLogsBody.logs.some((l) => l.action === 'UPLOAD' && l.ownerId === USERS.owner.uid),
    false
  );

  // Ordinary users must NOT modify or delete audit logs via HTTP API (no mutation routes exist)
  const mutAudit = await fetch(`${baseUrl}/auditLogs/evt_1`, {
    method: 'DELETE',
    headers: { ...authHeaders('tok_viewer') },
  });
  assert.equal(mutAudit.status, 404);

  // Non-admin cannot invoke global verifyAuditIntegrity -> 403
  const nonAdminVerify = await fetch(`${baseUrl}/verifyAuditIntegrity`, {
    headers: { ...authHeaders('tok_owner') },
  });
  assert.equal(nonAdminVerify.status, 403);

  // Admin verifyAuditIntegrity succeeds cleanly with valid: true
  const adminVerify = await fetch(`${baseUrl}/verifyAuditIntegrity`, {
    headers: { ...authHeaders('tok_admin') },
  });
  assert.equal(adminVerify.status, 200);
  const verifyBody = (await adminVerify.json()) as {
    valid: boolean;
    verifiedCount: number;
    errors: string[];
  };
  assert.equal(verifyBody.valid, true, verifyBody.errors.join('; '));
  assert.ok(verifyBody.verifiedCount >= 4);

  // Controlled tampering test: modify one auditLog entry in Firestore and verify detection
  const auditMap = memoryDb.store.get('auditLogs')!;
  const [firstId, firstEntry] = Array.from(auditMap.entries())[0];
  auditMap.set(firstId, { ...firstEntry, details: 'TAMPERED_BY_ADVERSARY' });

  const tamperedVerify = await fetch(`${baseUrl}/verifyAuditIntegrity`, {
    headers: { ...authHeaders('tok_admin') },
  });
  assert.equal(tamperedVerify.status, 200);
  const tamperedBody = (await tamperedVerify.json()) as {
    valid: boolean;
    errors: string[];
  };
  assert.equal(tamperedBody.valid, false);
  assert.ok(tamperedBody.errors.some((e) => e.includes('Payload tampering detected')));
});

test('HTTP Express: Rejects spoofed file signatures (executable/HTML disguised as PDF/PNG/text) and malformed JSON', async () => {
  // Malformed JSON -> 400 INVALID_JSON (not HTML 500)
  const badJsonRes = await fetch(`${baseUrl}/api/requestDocumentUpload`, {
    method: 'POST',
    headers: { ...authHeaders('tok_owner'), 'Content-Type': 'application/json' },
    body: '{bad-json',
  });
  assert.equal(badJsonRes.status, 400);
  const badJsonBody = (await badJsonRes.json()) as { error: { code: string } };
  assert.equal(badJsonBody.error.code, 'INVALID_JSON');

  // PE executable disguised as application/pdf -> 400 INVALID_FILE_CONTENT
  const fakePdf = Buffer.from('MZ\x90\x00This is an executable disguised as PDF', 'utf8');
  const reqRes = await fetch(`${baseUrl}/api/requestDocumentUpload`, {
    method: 'POST',
    headers: { ...authHeaders('tok_owner'), 'Content-Type': 'application/json' },
    body: JSON.stringify({
      fileName: 'trojan.pdf',
      mimeType: 'application/pdf',
      sizeBytes: fakePdf.byteLength,
    }),
  });
  assert.equal(reqRes.status, 201);
  const { sessionId, uploadToken } = (await reqRes.json()) as {
    sessionId: string;
    uploadToken: string;
  };

  const putFakePdf = await fetch(`${baseUrl}/api/uploadDocumentBytes`, {
    method: 'PUT',
    headers: {
      ...authHeaders('tok_owner'),
      'Content-Type': 'application/pdf',
      'X-Upload-Session-Id': sessionId,
      'X-Upload-Token': uploadToken,
    },
    body: new Uint8Array(fakePdf),
  });
  assert.equal(putFakePdf.status, 400);
  const fakePdfErr = (await putFakePdf.json()) as { error: { code: string } };
  assert.equal(fakePdfErr.error.code, 'INVALID_FILE_CONTENT');
  assert.equal(memoryStorage.objects.size, 0);
});
