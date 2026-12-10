import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import test from 'node:test';
import {
  getAuditHmacSecret,
  MAX_UPLOAD_SIZE_BYTES,
  validateAuditHmacSecretValue,
} from '../src/config/firebase';
import { deliverAuthorizedStream } from '../src/handlers/accessHandlers';
import {
  computeCheckpointMac,
  computeEntryHash,
  GENESIS_HASH,
  VerifiableAuditEntry,
  verifyAuditChain,
  verifyCheckpointMac,
} from '../src/services/auditService';
import { ApiError } from '../src/utils/errors';
import {
  sanitizeStorageFileName,
  validateEmail,
  validateFileName,
  validateFileSignature,
  validateFileSize,
  validateId,
  validateMimeType,
  validatePermission,
} from '../src/utils/validation';

function buildSignedEntry(params: {
  sequenceNumber: number;
  prevHash: string;
  id: string;
  actorUid: string;
  actorEmail: string;
  ownerId: string;
  action: VerifiableAuditEntry['action'];
  documentId: string;
  result: VerifiableAuditEntry['result'];
  details: string;
  occurredAtIso: string;
  secret: string;
}): VerifiableAuditEntry {
  const entryHash = computeEntryHash({
    sequenceNumber: params.sequenceNumber,
    prevHash: params.prevHash,
    eventId: params.id,
    actorUid: params.actorUid,
    actorEmail: params.actorEmail,
    ownerId: params.ownerId,
    action: params.action,
    documentId: params.documentId,
    permission: 'NONE',
    result: params.result,
    details: params.details,
    occurredAtIso: params.occurredAtIso,
  });
  const checkpointMac = computeCheckpointMac(params.sequenceNumber, entryHash, params.secret);
  return {
    id: params.id,
    sequenceNumber: params.sequenceNumber,
    prevHash: params.prevHash,
    entryHash,
    checkpointMac,
    actorUid: params.actorUid,
    actorEmail: params.actorEmail,
    ownerId: params.ownerId,
    action: params.action,
    documentId: params.documentId,
    permission: 'NONE',
    result: params.result,
    details: params.details,
    occurredAtIso: params.occurredAtIso,
  };
}

test('Validation rejects path traversal and invalid IDs with HTTP 400', () => {
  assert.throws(
    () => validateFileName('../secret.pdf'),
    (err: unknown) => err instanceof ApiError && err.statusCode === 400
  );
  assert.throws(
    () => validateFileName('dir/file.pdf'),
    (err: unknown) => err instanceof ApiError && err.statusCode === 400
  );
  assert.throws(
    () => validateId('bad/id', 'documentId'),
    (err: unknown) => err instanceof ApiError && err.statusCode === 400
  );
  assert.equal(validateId('doc_abc-123', 'documentId'), 'doc_abc-123');
  assert.equal(sanitizeStorageFileName('Q4 Report (Final).pdf'), 'Q4_Report__Final_.pdf');
});

test('Validation enforces MIME allowlist and upload size limit (HTTP 413)', () => {
  assert.equal(validateMimeType('application/pdf; charset=utf-8'), 'application/pdf');
  assert.throws(
    () => validateMimeType('application/x-msdownload'),
    (err: unknown) => err instanceof ApiError && err.statusCode === 400
  );
  assert.throws(
    () => validateFileSize(0),
    (err: unknown) => err instanceof ApiError && err.statusCode === 400
  );
  assert.throws(
    () => validateFileSize(MAX_UPLOAD_SIZE_BYTES + 1),
    (err: unknown) => err instanceof ApiError && err.statusCode === 413
  );
  assert.equal(validateFileSize(1024), 1024);
});

test('Validation accepts only VIEW and DOWNLOAD permissions and valid emails', () => {
  assert.equal(validatePermission('VIEW'), 'VIEW');
  assert.equal(validatePermission('DOWNLOAD'), 'DOWNLOAD');
  assert.throws(
    () => validatePermission('OWNER'),
    (err: unknown) => err instanceof ApiError && err.statusCode === 400
  );
  assert.equal(validateEmail(' User@Example.COM '), 'user@example.com');
  assert.throws(
    () => validateEmail('not-an-email'),
    (err: unknown) => err instanceof ApiError && err.statusCode === 400
  );
});

test('Priority 1: Audit HMAC secret fails closed when missing, weak, or placeholder', () => {
  const original = process.env.AUDIT_HMAC_SECRET;
  try {
    delete process.env.AUDIT_HMAC_SECRET;
    assert.throws(
      () => getAuditHmacSecret(),
      (err: unknown) => err instanceof ApiError && err.code === 'AUDIT_SECRET_MISCONFIGURED'
    );

    process.env.AUDIT_HMAC_SECRET = 'too-short-secret';
    assert.throws(
      () => getAuditHmacSecret(),
      (err: unknown) => err instanceof ApiError && err.code === 'AUDIT_SECRET_MISCONFIGURED'
    );

    assert.throws(
      () => validateAuditHmacSecretValue('MY_AUDIT_HMAC_SECRET'),
      (err: unknown) => err instanceof ApiError && err.code === 'AUDIT_SECRET_MISCONFIGURED'
    );

    const strongSecret = crypto.randomBytes(32).toString('hex');
    process.env.AUDIT_HMAC_SECRET = strongSecret;
    assert.equal(getAuditHmacSecret(), strongSecret);
  } finally {
    if (original === undefined) {
      delete process.env.AUDIT_HMAC_SECRET;
    } else {
      process.env.AUDIT_HMAC_SECRET = original;
    }
  }
});

test('Priority 1 & 6: HMAC signatures verify across restarts and reject incorrect secrets', () => {
  const original = process.env.AUDIT_HMAC_SECRET;
  const runtimeSecret = crypto.randomBytes(32).toString('hex');
  const wrongSecret = crypto.randomBytes(32).toString('hex');

  try {
    process.env.AUDIT_HMAC_SECRET = runtimeSecret;
    const e1 = buildSignedEntry({
      sequenceNumber: 1,
      prevHash: GENESIS_HASH,
      id: 'evt_1',
      actorUid: 'user_1',
      actorEmail: 'user1@example.com',
      ownerId: 'user_1',
      action: 'LOGIN',
      documentId: 'auth_session',
      result: 'SUCCESS',
      details: 'Authenticated sign-in verified.',
      occurredAtIso: '2026-12-08T14:00:00.000Z',
      secret: getAuditHmacSecret(),
    });

    // Simulate process restart by clearing and restoring configured secret
    delete process.env.AUDIT_HMAC_SECRET;
    assert.throws(() => verifyCheckpointMac(1, e1.entryHash, e1.checkpointMac));

    process.env.AUDIT_HMAC_SECRET = runtimeSecret;
    assert.equal(verifyCheckpointMac(1, e1.entryHash, e1.checkpointMac), true);

    // Wrong secret must fail verification
    assert.equal(verifyCheckpointMac(1, e1.entryHash, e1.checkpointMac, wrongSecret), false);
    const wrongResult = verifyAuditChain([e1], { secret: wrongSecret });
    assert.equal(wrongResult.valid, false);
    assert.ok(wrongResult.errors.some((msg) => msg.includes('Invalid HMAC checkpoint')));
  } finally {
    if (original === undefined) {
      delete process.env.AUDIT_HMAC_SECRET;
    } else {
      process.env.AUDIT_HMAC_SECRET = original;
    }
  }
});

test('Priority 6: verifyAuditChain detects missing, reordered, modified, and duplicate events', () => {
  const secret = crypto.randomBytes(32).toString('hex');
  const e1 = buildSignedEntry({
    sequenceNumber: 1,
    prevHash: GENESIS_HASH,
    id: 'evt_1',
    actorUid: 'user_1',
    actorEmail: 'user1@example.com',
    ownerId: 'user_1',
    action: 'LOGIN',
    documentId: 'auth_session',
    result: 'SUCCESS',
    details: 'Sign-in 1',
    occurredAtIso: '2026-12-08T14:00:00.000Z',
    secret,
  });
  const e2 = buildSignedEntry({
    sequenceNumber: 2,
    prevHash: e1.entryHash,
    id: 'evt_2',
    actorUid: 'user_1',
    actorEmail: 'user1@example.com',
    ownerId: 'user_1',
    action: 'UPLOAD',
    documentId: 'doc_1',
    result: 'SUCCESS',
    details: 'Uploaded file',
    occurredAtIso: '2026-12-08T14:01:00.000Z',
    secret,
  });
  const e3 = buildSignedEntry({
    sequenceNumber: 3,
    prevHash: e2.entryHash,
    id: 'evt_3',
    actorUid: 'user_1',
    actorEmail: 'user1@example.com',
    ownerId: 'user_1',
    action: 'VIEW',
    documentId: 'doc_1',
    result: 'SUCCESS',
    details: 'Viewed file',
    occurredAtIso: '2026-12-08T14:02:00.000Z',
    secret,
  });

  const valid = verifyAuditChain([e1, e2, e3], {
    secret,
    checkpoints: [
      { sequenceNumber: 1, eventId: e1.id, entryHash: e1.entryHash, checkpointMac: e1.checkpointMac },
      { sequenceNumber: 2, eventId: e2.id, entryHash: e2.entryHash, checkpointMac: e2.checkpointMac },
      { sequenceNumber: 3, eventId: e3.id, entryHash: e3.entryHash, checkpointMac: e3.checkpointMac },
    ],
  });
  assert.equal(valid.valid, true);
  assert.equal(valid.verifiedCount, 3);

  // 1. Missing event (e2 removed)
  const missingResult = verifyAuditChain([e1, e3], { secret });
  assert.equal(missingResult.valid, false);
  assert.ok(missingResult.errors.some((m) => m.includes('Sequence mismatch')));

  // 2. Reordered events (e1, e3, e2)
  const reorderedResult = verifyAuditChain([e1, e3, e2], { secret });
  assert.equal(reorderedResult.valid, false);
  assert.ok(reorderedResult.errors.some((m) => m.includes('Hash chain broken')));

  // 3. Modified event payload (details or actor altered)
  const modifiedE2: VerifiableAuditEntry = { ...e2, actorUid: 'attacker_uid' };
  const modifiedResult = verifyAuditChain([e1, modifiedE2, e3], { secret });
  assert.equal(modifiedResult.valid, false);
  assert.ok(modifiedResult.errors.some((m) => m.includes('Payload tampering detected')));

  // 4. Duplicate event ID
  const duplicateResult = verifyAuditChain([e1, { ...e2, id: e1.id }], { secret });
  assert.equal(duplicateResult.valid, false);
  assert.ok(duplicateResult.errors.some((m) => m.includes('Duplicate event ID')));
});

function createMockResponse() {
  const chunks: Buffer[] = [];
  const headerMap = new Map<string, string>();
  const emitter = new EventEmitter() as EventEmitter & {
    statusCode: number;
    headersSent: boolean;
    writableEnded: boolean;
    destroyed: boolean;
    status: (code: number) => unknown;
    setHeader: (k: string, v: string) => void;
    write: (chunk: Buffer | string) => boolean;
    end: (cb?: () => void) => void;
    destroy: () => void;
  };
  emitter.statusCode = 0;
  emitter.headersSent = false;
  emitter.writableEnded = false;
  emitter.destroyed = false;
  emitter.status = (code: number) => {
    emitter.statusCode = code;
    return emitter;
  };
  emitter.setHeader = (k: string, v: string) => {
    headerMap.set(k.toLowerCase(), v);
  };
  emitter.write = (chunk: Buffer | string) => {
    emitter.headersSent = true;
    chunks.push(typeof chunk === 'string' ? Buffer.from(chunk) : chunk);
    return true;
  };
  emitter.end = (cb?: () => void) => {
    emitter.headersSent = true;
    emitter.writableEnded = true;
    cb?.();
  };
  emitter.destroy = () => {
    emitter.destroyed = true;
  };
  return { res: emitter, chunks, headerMap };
}

test('Priority 2: Pre-delivery Storage stream failure prevents headers and successful audit outcome', async () => {
  const readStream = new PassThrough();
  const req = new EventEmitter();
  const { res, chunks, headerMap } = createMockResponse();

  const deliveryPromise = deliverAuthorizedStream({
    readStream,
    req,
    res: res as never,
    headers: { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' },
  });

  readStream.emit('error', new Error('Simulated pre-delivery GCS outage'));
  const outcome = await deliveryPromise;

  assert.equal(outcome.deliveryStarted, false);
  assert.equal(outcome.completed, false);
  assert.equal(outcome.bytesDelivered, 0);
  assert.equal(res.statusCode, 0);
  assert.equal(res.headersSent, false);
  assert.equal(chunks.length, 0);
  assert.equal(headerMap.size, 0);
});

test('Priority 2: Mid-delivery Storage stream error reports incomplete delivery (not completed)', async () => {
  const readStream = new PassThrough();
  const req = new EventEmitter();
  const { res, chunks } = createMockResponse();

  const deliveryPromise = deliverAuthorizedStream({
    readStream,
    req,
    res: res as never,
    headers: { 'Content-Type': 'text/plain' },
  });

  readStream.emit('data', Buffer.from('chunk'));
  readStream.emit('error', new Error('Simulated mid-stream failure'));
  const outcome = await deliveryPromise;

  assert.equal(outcome.deliveryStarted, true);
  assert.equal(outcome.completed, false);
  assert.equal(outcome.bytesDelivered, 5);
  assert.equal(Buffer.concat(chunks).toString('utf8'), 'chunk');
});

test('Priority 2: Successful Storage stream delivery sets headers and completes with exact byte count', async () => {
  const readStream = new PassThrough();
  const req = new EventEmitter();
  const { res, chunks, headerMap } = createMockResponse();

  const deliveryPromise = deliverAuthorizedStream({
    readStream,
    req,
    res: res as never,
    headers: {
      'Content-Type': 'application/pdf',
      'Cache-Control': 'no-store, no-cache, must-revalidate, private',
    },
  });

  readStream.write(Buffer.from('TrustVault '));
  readStream.end(Buffer.from('Document'));
  const outcome = await deliveryPromise;

  assert.equal(outcome.deliveryStarted, true);
  assert.equal(outcome.completed, true);
  assert.equal(outcome.bytesDelivered, 19);
  assert.equal(res.statusCode, 200);
  assert.equal(headerMap.get('content-type'), 'application/pdf');
  assert.equal(Buffer.concat(chunks).toString('utf8'), 'TrustVault Document');
});

test('Validation rejects spoofed file signatures (MZ/ELF/HTML disguised as PDF, PNG, JPEG, or JSON)', () => {
  // Valid signatures pass
  validateFileSignature(Buffer.from('%PDF-1.7\nhello'), 'application/pdf');
  validateFileSignature(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]), 'image/png');
  validateFileSignature(Buffer.from([0xff, 0xd8, 0xff, 0xe0]), 'image/jpeg');
  validateFileSignature(Buffer.from('{"ok":true}'), 'application/json');
  validateFileSignature(Buffer.from('Plain UTF-8 document text'), 'text/plain');

  // PE executable disguised as PDF -> 400 INVALID_FILE_CONTENT
  assert.throws(
    () => validateFileSignature(Buffer.from('MZ\x90\x00fake'), 'application/pdf'),
    (err: unknown) => err instanceof ApiError && err.statusCode === 400 && err.code === 'INVALID_FILE_CONTENT'
  );

  // HTML script disguised as PNG -> 400 INVALID_FILE_CONTENT
  assert.throws(
    () => validateFileSignature(Buffer.from('<script>alert(1)</script>'), 'image/png'),
    (err: unknown) => err instanceof ApiError && err.statusCode === 400 && err.code === 'INVALID_FILE_CONTENT'
  );

  // Null bytes in text/plain -> 400 INVALID_FILE_CONTENT
  assert.throws(
    () => validateFileSignature(Buffer.from([0x41, 0x00, 0x42]), 'text/plain'),
    (err: unknown) => err instanceof ApiError && err.statusCode === 400 && err.code === 'INVALID_FILE_CONTENT'
  );

  // Invalid JSON -> 400 INVALID_FILE_CONTENT
  assert.throws(
    () => validateFileSignature(Buffer.from('{not-json'), 'application/json'),
    (err: unknown) => err instanceof ApiError && err.statusCode === 400 && err.code === 'INVALID_FILE_CONTENT'
  );
});
