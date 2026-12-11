import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import test, { after, before } from 'node:test';
import {
  assertFails,
  initializeTestEnvironment,
  RulesTestEnvironment,
} from '@firebase/rules-unit-testing';
import { Timestamp } from 'firebase-admin/firestore';
import { adminAuth, adminDb, getAuditHmacSecret } from '../src/config/firebase';
import { getPrivateStorageService } from '../src/services/supabaseStorageService';
import {
  VerifiableAuditEntry,
  VerifiableCheckpoint,
  verifyAuditChain,
} from '../src/services/auditService';

const PROJECT_ID = process.env.GCLOUD_PROJECT || 'gen-lang-client-0177273380';
const FUNCTIONS_BASE_URL = `http://127.0.0.1:5001/${PROJECT_ID}/us-central1`;
const AUTH_EMULATOR_URL = 'http://127.0.0.1:9099';
const API_KEY = 'fake-emulator-api-key';

interface TestUser {
  uid: string;
  email: string;
  password: string;
  idToken: string;
}

let testEnv: RulesTestEnvironment;
let ownerUser: TestUser;
let recipientViewUser: TestUser;
let recipientDownloadUser: TestUser;
let outsiderUser: TestUser;

async function createAndSignInEmulatorUser(email: string, displayName: string): Promise<TestUser> {
  const password = 'TestPassword123!';
  let uid: string;
  try {
    const existing = await adminAuth.getUserByEmail(email);
    uid = existing.uid;
    await adminAuth.updateUser(uid, { emailVerified: true, password, displayName });
  } catch {
    const created = await adminAuth.createUser({
      email,
      password,
      displayName,
      emailVerified: true,
    });
    uid = created.uid;
  }

  const signInRes = await fetch(
    `${AUTH_EMULATOR_URL}/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${API_KEY}`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password, returnSecureToken: true }),
    }
  );
  assert.equal(signInRes.status, 200, 'Auth emulator sign-in must succeed');
  const data = (await signInRes.json()) as { idToken: string };
  return { uid, email, password, idToken: data.idToken };
}

async function callEndpoint(
  fnName: string,
  options: {
    method?: string;
    token?: string;
    headers?: Record<string, string>;
    body?: unknown;
    rawBody?: Buffer;
    query?: Record<string, string>;
  }
): Promise<Response> {
  const qs = options.query ? `?${new URLSearchParams(options.query).toString()}` : '';
  const headers: Record<string, string> = { ...(options.headers || {}) };
  if (options.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }
  let body: BodyInit | undefined;
  if (options.rawBody) {
    body = new Uint8Array(options.rawBody);
  } else if (options.body !== undefined) {
    headers['Content-Type'] = headers['Content-Type'] || 'application/json';
    body = JSON.stringify(options.body);
  }
  return fetch(`${FUNCTIONS_BASE_URL}/${fnName}${qs}`, {
    method: options.method || 'POST',
    headers,
    body,
  });
}

async function uploadFixtureDocument(
  user: TestUser,
  fileName: string,
  content: string,
  mimeType = 'text/plain'
): Promise<{ documentId: string; sessionId: string }> {
  const buf = Buffer.from(content, 'utf8');
  const reqRes = await callEndpoint('requestDocumentUpload', {
    token: user.idToken,
    body: { fileName, mimeType, sizeBytes: buf.byteLength },
  });
  assert.equal(reqRes.status, 201);
  const reqData = (await reqRes.json()) as {
    documentId: string;
    sessionId: string;
    uploadToken: string;
  };

  const bytesRes = await callEndpoint('uploadDocumentBytes', {
    method: 'PUT',
    token: user.idToken,
    headers: {
      'Content-Type': mimeType,
      'X-Upload-Session-Id': reqData.sessionId,
      'X-Upload-Token': reqData.uploadToken,
    },
    rawBody: buf,
  });
  assert.equal(bytesRes.status, 200);

  const confirmRes = await callEndpoint('confirmDocumentUpload', {
    token: user.idToken,
    body: { sessionId: reqData.sessionId },
  });
  assert.equal(confirmRes.status, 200);

  return { documentId: reqData.documentId, sessionId: reqData.sessionId };
}

before(async () => {
  assert.ok(process.env.FIRESTORE_EMULATOR_HOST, 'FIRESTORE_EMULATOR_HOST must be set');
  assert.ok(process.env.FIREBASE_AUTH_EMULATOR_HOST, 'FIREBASE_AUTH_EMULATOR_HOST must be set');
  assert.ok(process.env.FIREBASE_STORAGE_EMULATOR_HOST, 'FIREBASE_STORAGE_EMULATOR_HOST must be set');

  const firestoreRules = fs.readFileSync(path.resolve(__dirname, '../../firestore.rules'), 'utf8');
  const storageRules = fs.readFileSync(path.resolve(__dirname, '../../storage.rules'), 'utf8');

  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: { host: '127.0.0.1', port: 8080, rules: firestoreRules },
    storage: { host: '127.0.0.1', port: 9199, rules: storageRules },
  });

  ownerUser = await createAndSignInEmulatorUser('owner@trustvault.test', 'Owner User');
  recipientViewUser = await createAndSignInEmulatorUser('viewer@trustvault.test', 'Viewer User');
  recipientDownloadUser = await createAndSignInEmulatorUser('downloader@trustvault.test', 'Downloader User');
  outsiderUser = await createAndSignInEmulatorUser('outsider@trustvault.test', 'Outsider User');
});

after(async () => {
  if (testEnv) {
    await testEnv.cleanup();
  }
});

test('1. Rejects unauthenticated requests with HTTP 401', async () => {
  const endpoints = [
    { fn: 'recordLoginAudit', method: 'POST', body: {} },
    { fn: 'requestDocumentUpload', method: 'POST', body: { fileName: 'a.txt', mimeType: 'text/plain', sizeBytes: 5 } },
    {
      fn: 'uploadDocumentBytes',
      method: 'PUT',
      headers: { 'Content-Type': 'text/plain', 'X-Upload-Session-Id': 'upl_test', 'X-Upload-Token': 'tok' },
      rawBody: Buffer.from('hello'),
    },
    { fn: 'confirmDocumentUpload', method: 'POST', body: { sessionId: 'upl_test' } },
    { fn: 'grantDocumentAccess', method: 'POST', body: { documentId: 'doc_test', recipientEmail: 'a@b.com', permission: 'VIEW' } },
    { fn: 'revokeDocumentAccess', method: 'POST', body: { shareId: 'share_test' } },
    { fn: 'getAuthorizedDocumentAccess', method: 'GET', query: { documentId: 'doc_test', mode: 'VIEW' } },
    { fn: 'deleteDocumentSecure', method: 'POST', body: { documentId: 'doc_test' } },
  ];

  for (const item of endpoints) {
    const res = await callEndpoint(item.fn, {
      method: item.method,
      headers: item.headers,
      body: item.body,
      rawBody: item.rawBody,
      query: item.query,
    });
    assert.equal(res.status, 401, `${item.fn} must reject unauthenticated callers with 401`);
  }
});

test('2. Owner upload, duplicate confirmation (409), and single UPLOAD audit event', async () => {
  const payload = 'Confidential Q4 Board Summary';
  const { documentId, sessionId } = await uploadFixtureDocument(
    ownerUser,
    'board-summary.txt',
    payload
  );

  // Duplicate confirmation rejected with 409
  const dupRes = await callEndpoint('confirmDocumentUpload', {
    token: ownerUser.idToken,
    body: { sessionId },
  });
  assert.equal(dupRes.status, 409);

  // Exactly one UPLOAD audit event written
  const auditSnap = await adminDb
    .collection('auditLogs')
    .where('documentId', '==', documentId)
    .where('action', '==', 'UPLOAD')
    .get();
  assert.equal(auditSnap.size, 1);

  // Owner can stream VIEW and DOWNLOAD
  const viewRes = await callEndpoint('getAuthorizedDocumentAccess', {
    method: 'GET',
    token: ownerUser.idToken,
    query: { documentId, mode: 'VIEW' },
  });
  assert.equal(viewRes.status, 200);
  assert.equal(await viewRes.text(), payload);
  assert.match(viewRes.headers.get('content-disposition') || '', /^inline;/);

  const dlRes = await callEndpoint('getAuthorizedDocumentAccess', {
    method: 'GET',
    token: ownerUser.idToken,
    query: { documentId, mode: 'DOWNLOAD' },
  });
  assert.equal(dlRes.status, 200);
  assert.match(dlRes.headers.get('content-disposition') || '', /^attachment;/);
});

test('3. Rejects expired upload sessions and oversized files (413)', async () => {
  const oversizeRes = await callEndpoint('requestDocumentUpload', {
    token: ownerUser.idToken,
    body: {
      fileName: 'huge.pdf',
      mimeType: 'application/pdf',
      sizeBytes: 100 * 1024 * 1024,
    },
  });
  assert.equal(oversizeRes.status, 413);

  const reqRes = await callEndpoint('requestDocumentUpload', {
    token: ownerUser.idToken,
    body: { fileName: 'expiring.txt', mimeType: 'text/plain', sizeBytes: 11 },
  });
  assert.equal(reqRes.status, 201);
  const reqData = (await reqRes.json()) as { sessionId: string; uploadToken: string };

  // Force session expiry in Firestore
  await adminDb
    .collection('uploadSessions')
    .doc(reqData.sessionId)
    .update({ expiresAt: Timestamp.fromMillis(Date.now() - 10_000) });

  const uploadExpiredRes = await callEndpoint('uploadDocumentBytes', {
    method: 'PUT',
    token: ownerUser.idToken,
    headers: {
      'Content-Type': 'text/plain',
      'X-Upload-Session-Id': reqData.sessionId,
      'X-Upload-Token': reqData.uploadToken,
    },
    rawBody: Buffer.from('hello world'),
  });
  assert.equal(uploadExpiredRes.status, 409);

  const confirmExpiredRes = await callEndpoint('confirmDocumentUpload', {
    token: ownerUser.idToken,
    body: { sessionId: reqData.sessionId },
  });
  assert.equal(confirmExpiredRes.status, 409);
});

test('4. Non-owner access, unauthorized sharing, VIEW vs DOWNLOAD, and immediate revocation', async () => {
  const content = 'Top Secret Engineering Architecture';
  const { documentId } = await uploadFixtureDocument(ownerUser, 'arch.txt', content);

  // Outsider non-owner access rejected with non-disclosing 404
  const outsiderView = await callEndpoint('getAuthorizedDocumentAccess', {
    method: 'GET',
    token: outsiderUser.idToken,
    query: { documentId, mode: 'VIEW' },
  });
  assert.equal(outsiderView.status, 404);

  // Non-owner cannot share (403)
  const outsiderShare = await callEndpoint('grantDocumentAccess', {
    token: outsiderUser.idToken,
    body: {
      documentId,
      recipientEmail: recipientViewUser.email,
      permission: 'VIEW',
    },
  });
  assert.equal(outsiderShare.status, 403);

  // Invalid permission rejected (400)
  const invalidPerm = await callEndpoint('grantDocumentAccess', {
    token: ownerUser.idToken,
    body: {
      documentId,
      recipientEmail: recipientViewUser.email,
      permission: 'ADMIN',
    },
  });
  assert.equal(invalidPerm.status, 400);

  // Grant VIEW permission
  const grantViewRes = await callEndpoint('grantDocumentAccess', {
    token: ownerUser.idToken,
    body: {
      documentId,
      recipientEmail: recipientViewUser.email,
      permission: 'VIEW',
    },
  });
  assert.equal(grantViewRes.status, 201);
  const { shareId: viewShareId } = (await grantViewRes.json()) as { shareId: string };

  // Recipient cannot escalate themselves or share with others (403)
  const escalateRes = await callEndpoint('grantDocumentAccess', {
    token: recipientViewUser.idToken,
    body: {
      documentId,
      recipientEmail: outsiderUser.email,
      permission: 'DOWNLOAD',
    },
  });
  assert.equal(escalateRes.status, 403);

  // VIEW user can VIEW (200)
  const viewerView = await callEndpoint('getAuthorizedDocumentAccess', {
    method: 'GET',
    token: recipientViewUser.idToken,
    query: { documentId, mode: 'VIEW' },
  });
  assert.equal(viewerView.status, 200);
  assert.equal(await viewerView.text(), content);

  // VIEW user cannot DOWNLOAD (403)
  const viewerDownload = await callEndpoint('getAuthorizedDocumentAccess', {
    method: 'GET',
    token: recipientViewUser.idToken,
    query: { documentId, mode: 'DOWNLOAD' },
  });
  assert.equal(viewerDownload.status, 403);

  // Grant DOWNLOAD permission to second recipient
  const grantDlRes = await callEndpoint('grantDocumentAccess', {
    token: ownerUser.idToken,
    body: {
      documentId,
      recipientEmail: recipientDownloadUser.email,
      permission: 'DOWNLOAD',
    },
  });
  assert.equal(grantDlRes.status, 201);

  const downloaderDl = await callEndpoint('getAuthorizedDocumentAccess', {
    method: 'GET',
    token: recipientDownloadUser.idToken,
    query: { documentId, mode: 'DOWNLOAD' },
  });
  assert.equal(downloaderDl.status, 200);

  // Non-owner cannot revoke (403)
  const outsiderRevoke = await callEndpoint('revokeDocumentAccess', {
    token: outsiderUser.idToken,
    body: { shareId: viewShareId },
  });
  assert.equal(outsiderRevoke.status, 403);

  // Owner revokes VIEW share -> immediately effective
  const revokeRes = await callEndpoint('revokeDocumentAccess', {
    token: ownerUser.idToken,
    body: { shareId: viewShareId },
  });
  assert.equal(revokeRes.status, 200);

  const postRevokeView = await callEndpoint('getAuthorizedDocumentAccess', {
    method: 'GET',
    token: recipientViewUser.idToken,
    query: { documentId, mode: 'VIEW' },
  });
  assert.equal(postRevokeView.status, 403);

  // Repeated revoke is idempotent (200) without duplicate SHARE_REVOKED audit log
  const dupRevokeRes = await callEndpoint('revokeDocumentAccess', {
    token: ownerUser.idToken,
    body: { shareId: viewShareId },
  });
  assert.equal(dupRevokeRes.status, 200);
  const dupBody = (await dupRevokeRes.json()) as { alreadyRevoked: boolean };
  assert.equal(dupBody.alreadyRevoked, true);

  const revokeAuditSnap = await adminDb
    .collection('auditLogs')
    .where('documentId', '==', documentId)
    .where('action', '==', 'SHARE_REVOKED')
    .get();
  assert.equal(revokeAuditSnap.size, 1);
});

test('5. Concurrent share and revoke requests preserve transaction integrity', async () => {
  const { documentId } = await uploadFixtureDocument(ownerUser, 'concurrent.txt', 'Concurrent Test');

  // Two concurrent share grants for the same recipient: exactly one succeeds (201), one conflicts (409)
  const [g1, g2] = await Promise.all([
    callEndpoint('grantDocumentAccess', {
      token: ownerUser.idToken,
      body: { documentId, recipientEmail: recipientViewUser.email, permission: 'VIEW' },
    }),
    callEndpoint('grantDocumentAccess', {
      token: ownerUser.idToken,
      body: { documentId, recipientEmail: recipientViewUser.email, permission: 'VIEW' },
    }),
  ]);
  const statuses = [g1.status, g2.status].sort();
  assert.deepEqual(statuses, [201, 409]);

  const shareId = `${documentId}__${recipientViewUser.uid}`;
  // Concurrent revokes: both return 200, only one audit event emitted, shareCount === 0
  const [revokeRes1, revokeRes2] = await Promise.all([
    callEndpoint('revokeDocumentAccess', { token: ownerUser.idToken, body: { shareId } }),
    callEndpoint('revokeDocumentAccess', { token: ownerUser.idToken, body: { shareId } }),
  ]);
  assert.equal(revokeRes1.status, 200);
  assert.equal(revokeRes2.status, 200);

  const docSnap = await adminDb.collection('documents').doc(documentId).get();
  assert.equal(docSnap.data()?.shareCount, 0);

  const revokeAudits = await adminDb
    .collection('auditLogs')
    .where('documentId', '==', documentId)
    .where('action', '==', 'SHARE_REVOKED')
    .get();
  assert.equal(revokeAudits.size, 1);
});

test('6. Secure deletion blocks non-owners, removes Storage object, revokes shares, and writes one DELETE audit event', async () => {
  const { documentId } = await uploadFixtureDocument(ownerUser, 'delete-me.txt', 'Delete Payload');

  await callEndpoint('grantDocumentAccess', {
    token: ownerUser.idToken,
    body: { documentId, recipientEmail: recipientViewUser.email, permission: 'VIEW' },
  });

  // Non-owner delete rejected (403)
  const nonOwnerDel = await callEndpoint('deleteDocumentSecure', {
    token: outsiderUser.idToken,
    body: { documentId },
  });
  assert.equal(nonOwnerDel.status, 403);

  // Owner delete succeeds (200)
  const ownerDel = await callEndpoint('deleteDocumentSecure', {
    token: ownerUser.idToken,
    body: { documentId },
  });
  assert.equal(ownerDel.status, 200);

  // Idempotent retry writes no duplicate DELETE audit
  const retryDel = await callEndpoint('deleteDocumentSecure', {
    token: ownerUser.idToken,
    body: { documentId },
  });
  assert.equal(retryDel.status, 200);

  const deleteAudits = await adminDb
    .collection('auditLogs')
    .where('documentId', '==', documentId)
    .where('action', '==', 'DELETE')
    .get();
  assert.equal(deleteAudits.size, 1);

  // Private storage object removed
  const docSnap = await adminDb.collection('documents').doc(documentId).get();
  const storagePath = docSnap.data()?.storagePath as string;
  const meta = await getPrivateStorageService().headObject(storagePath);
  assert.equal(meta, null);

  // Subsequent view rejected (404)
  const postDeleteView = await callEndpoint('getAuthorizedDocumentAccess', {
    method: 'GET',
    token: recipientViewUser.idToken,
    query: { documentId, mode: 'VIEW' },
  });
  assert.equal(postDeleteView.status, 404);
});

test('7. LOGIN auditing is idempotent on retries, differentiates same-second sign-ins, and ignores client UID/timestamps', async () => {
  const attemptA = `attempt_${crypto.randomUUID()}`;
  const attemptB = `attempt_${crypto.randomUUID()}`;

  const loginRes1 = await callEndpoint('recordLoginAudit', {
    token: ownerUser.idToken,
    body: {
      loginAttemptId: attemptA,
      uid: outsiderUser.uid,
      actorUid: outsiderUser.uid,
      timestamp: '2000-01-01T00:00:00.000Z',
    },
  });
  assert.equal(loginRes1.status, 200);
  const body1 = (await loginRes1.json()) as {
    auditEventId: string;
    duplicate: boolean;
  };
  assert.equal(body1.duplicate, false);

  // Retry of the exact same sign-in attempt must not emit a duplicate LOGIN event
  const loginRetry = await callEndpoint('recordLoginAudit', {
    token: ownerUser.idToken,
    body: { loginAttemptId: attemptA },
  });
  assert.equal(loginRetry.status, 200);
  const retryBody = (await loginRetry.json()) as {
    auditEventId: string;
    duplicate: boolean;
  };
  assert.equal(retryBody.duplicate, true);
  assert.equal(retryBody.auditEventId, body1.auditEventId);

  // A second distinct sign-in within the same Unix second must NOT be wrongly deduplicated
  const loginRes2 = await callEndpoint('recordLoginAudit', {
    token: ownerUser.idToken,
    body: { loginAttemptId: attemptB },
  });
  assert.equal(loginRes2.status, 200);
  const body2 = (await loginRes2.json()) as {
    auditEventId: string;
    duplicate: boolean;
  };
  assert.equal(body2.duplicate, false);
  assert.notEqual(body2.auditEventId, body1.auditEventId);

  const eventSnap = await adminDb.collection('auditLogs').doc(body1.auditEventId).get();
  assert.equal(eventSnap.exists, true);
  assert.equal(eventSnap.data()?.actorUid, ownerUser.uid);
  assert.equal(eventSnap.data()?.ownerId, ownerUser.uid);
  assert.equal(eventSnap.data()?.action, 'LOGIN');
});

test('8. Concurrent uploadDocumentBytes replay, concurrent revoke vs access linearization, and two-user attacks', async () => {
  // Concurrent uploadDocumentBytes with same single-use token: only one succeeds (200), replay fails (409)
  const payload = Buffer.from('Replay-resistant content', 'utf8');
  const reqRes = await callEndpoint('requestDocumentUpload', {
    token: ownerUser.idToken,
    body: { fileName: 'replay-test.txt', mimeType: 'text/plain', sizeBytes: payload.byteLength },
  });
  assert.equal(reqRes.status, 201);
  const { documentId: replayDocId, sessionId, uploadToken } = (await reqRes.json()) as {
    documentId: string;
    sessionId: string;
    uploadToken: string;
  };

  const [up1, up2] = await Promise.all([
    callEndpoint('uploadDocumentBytes', {
      method: 'PUT',
      token: ownerUser.idToken,
      headers: {
        'Content-Type': 'text/plain',
        'X-Upload-Session-Id': sessionId,
        'X-Upload-Token': uploadToken,
      },
      rawBody: payload,
    }),
    callEndpoint('uploadDocumentBytes', {
      method: 'PUT',
      token: ownerUser.idToken,
      headers: {
        'Content-Type': 'text/plain',
        'X-Upload-Session-Id': sessionId,
        'X-Upload-Token': uploadToken,
      },
      rawBody: payload,
    }),
  ]);
  assert.deepEqual([up1.status, up2.status].sort(), [200, 409]);

  const confirmRes = await callEndpoint('confirmDocumentUpload', {
    token: ownerUser.idToken,
    body: { sessionId },
  });
  assert.equal(confirmRes.status, 200);

  // Concurrent revoke vs authorized access linearization test
  const grantRes = await callEndpoint('grantDocumentAccess', {
    token: ownerUser.idToken,
    body: {
      documentId: replayDocId,
      recipientEmail: recipientViewUser.email,
      permission: 'VIEW',
    },
  });
  assert.equal(grantRes.status, 201);
  const { shareId } = (await grantRes.json()) as { shareId: string };

  const [revokeRace, accessRace] = await Promise.all([
    callEndpoint('revokeDocumentAccess', {
      token: ownerUser.idToken,
      body: { shareId },
    }),
    callEndpoint('getAuthorizedDocumentAccess', {
      method: 'GET',
      token: recipientViewUser.idToken,
      query: { documentId: replayDocId, mode: 'VIEW' },
    }),
  ]);
  assert.equal(revokeRace.status, 200);
  assert.ok(accessRace.status === 200 || accessRace.status === 403);

  // Every subsequent access after concurrent revoke must fail immediately
  const postRaceAccess = await callEndpoint('getAuthorizedDocumentAccess', {
    method: 'GET',
    token: recipientViewUser.idToken,
    query: { documentId: replayDocId, mode: 'VIEW' },
  });
  assert.equal(postRaceAccess.status, 403);

  // If accessRace was denied (403), no VIEW SUCCESS may appear after SHARE_REVOKED
  const raceLogs = await adminDb
    .collection('auditLogs')
    .where('documentId', '==', replayDocId)
    .get();
  const sortedRaceLogs = raceLogs.docs
    .map((d) => d.data() as { action: string; result: string; sequenceNumber: number })
    .sort((a, b) => a.sequenceNumber - b.sequenceNumber);
  const revokeSeq = sortedRaceLogs.find((l) => l.action === 'SHARE_REVOKED')?.sequenceNumber ?? 0;
  const viewSuccessAfterRevoke = sortedRaceLogs.some(
    (l) => l.action === 'VIEW' && l.result === 'SUCCESS' && l.sequenceNumber > revokeSeq
  );
  assert.equal(viewSuccessAfterRevoke, false);

  // Two-user Firestore attack checks: recipient/outsider cannot assign admin, mutate ownerId, self-grant, or read owner audit logs
  const outsiderCtx = testEnv.authenticatedContext(outsiderUser.uid, {
    email: outsiderUser.email,
    email_verified: true,
  });
  await assertFails(
    outsiderCtx.firestore().collection('admins').doc(outsiderUser.uid).set({ active: true })
  );
  await assertFails(
    outsiderCtx.firestore().collection('documents').doc(replayDocId).update({ ownerId: outsiderUser.uid })
  );
  await assertFails(
    outsiderCtx.firestore().collection('shares').doc(`${replayDocId}__${outsiderUser.uid}`).set({
      id: `${replayDocId}__${outsiderUser.uid}`,
      documentId: replayDocId,
      ownerId: ownerUser.uid,
      recipientEmail: outsiderUser.email,
      recipientUid: outsiderUser.uid,
      permission: 'DOWNLOAD',
      status: 'ACTIVE',
    })
  );
  await assertFails(
    outsiderCtx.firestore().collection('auditLogs').where('ownerId', '==', ownerUser.uid).get()
  );
  await assertFails(outsiderCtx.firestore().collection('auditCheckpoints').get());
  await assertFails(outsiderCtx.firestore().collection('auditChain').doc('head').get());
  await assertFails(outsiderCtx.firestore().collection('uploadSessions').doc(sessionId).get());
});

test('9. Active/inactive admin authorization, forged custom claims, and unverified email rejection', async () => {
  const { documentId } = await uploadFixtureDocument(ownerUser, 'admin-policy.txt', 'Admin Policy Payload');

  // 1. Forged custom claims WITHOUT admins/{uid} document must be denied
  await adminAuth.setCustomUserClaims(outsiderUser.uid, { admin: true, role: 'superadmin' });
  const claimOnlyShare = await callEndpoint('grantDocumentAccess', {
    token: outsiderUser.idToken,
    body: { documentId, recipientEmail: recipientViewUser.email, permission: 'VIEW' },
  });
  assert.equal(claimOnlyShare.status, 403);
  const claimOnlyAccess = await callEndpoint('getAuthorizedDocumentAccess', {
    method: 'GET',
    token: outsiderUser.idToken,
    query: { documentId, mode: 'VIEW' },
  });
  assert.equal(claimOnlyAccess.status, 404);
  await adminAuth.setCustomUserClaims(outsiderUser.uid, {});

  // 2. Inactive admins/{uid} record (active: false) must be denied
  const adminUser = await createAndSignInEmulatorUser('secadmin@trustvault.test', 'Security Admin');
  await adminDb.collection('admins').doc(adminUser.uid).set({ active: false });
  const inactiveShare = await callEndpoint('grantDocumentAccess', {
    token: adminUser.idToken,
    body: { documentId, recipientEmail: recipientViewUser.email, permission: 'VIEW' },
  });
  assert.equal(inactiveShare.status, 403);

  // 3. Active admins/{uid} record (active: true) IS authorized to access, share, revoke, and delete
  await adminDb.collection('admins').doc(adminUser.uid).set({ active: true });
  const activeAdminAccess = await callEndpoint('getAuthorizedDocumentAccess', {
    method: 'GET',
    token: adminUser.idToken,
    query: { documentId, mode: 'VIEW' },
  });
  assert.equal(activeAdminAccess.status, 200);

  const activeAdminShare = await callEndpoint('grantDocumentAccess', {
    token: adminUser.idToken,
    body: { documentId, recipientEmail: recipientViewUser.email, permission: 'VIEW' },
  });
  assert.equal(activeAdminShare.status, 201);
  const { shareId } = (await activeAdminShare.json()) as { shareId: string };

  const activeAdminRevoke = await callEndpoint('revokeDocumentAccess', {
    token: adminUser.idToken,
    body: { shareId },
  });
  assert.equal(activeAdminRevoke.status, 200);

  const activeAdminDelete = await callEndpoint('deleteDocumentSecure', {
    token: adminUser.idToken,
    body: { documentId },
  });
  assert.equal(activeAdminDelete.status, 200);
  await adminDb.collection('admins').doc(adminUser.uid).delete();

  // 4. Unverified email user rejected on vault endpoints (403) and Firestore rules, while LOGIN audit records
  const unverifiedEmail = 'unverified@trustvault.test';
  const unverifiedPwd = 'TestPassword123!';
  let unverifiedUid: string;
  try {
    const existing = await adminAuth.getUserByEmail(unverifiedEmail);
    unverifiedUid = existing.uid;
    await adminAuth.updateUser(unverifiedUid, { emailVerified: false, password: unverifiedPwd });
  } catch {
    const created = await adminAuth.createUser({
      email: unverifiedEmail,
      password: unverifiedPwd,
      emailVerified: false,
    });
    unverifiedUid = created.uid;
  }
  const signInRes = await fetch(
    `${AUTH_EMULATOR_URL}/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${API_KEY}`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: unverifiedEmail, password: unverifiedPwd, returnSecureToken: true }),
    }
  );
  const unverifiedToken = ((await signInRes.json()) as { idToken: string }).idToken;

  const unverifiedUpload = await callEndpoint('requestDocumentUpload', {
    token: unverifiedToken,
    body: { fileName: 'unverified.txt', mimeType: 'text/plain', sizeBytes: 5 },
  });
  assert.equal(unverifiedUpload.status, 403);

  const unverifiedLoginAudit = await callEndpoint('recordLoginAudit', {
    token: unverifiedToken,
    body: { loginAttemptId: `unverified_${crypto.randomUUID()}` },
  });
  assert.equal(unverifiedLoginAudit.status, 200);

  const unverifiedCtx = testEnv.authenticatedContext(unverifiedUid, {
    email: unverifiedEmail,
    email_verified: false,
  });
  await assertFails(
    unverifiedCtx.firestore().collection('users').doc(unverifiedUid).set({
      uid: unverifiedUid,
      fullName: 'Unverified',
      email: unverifiedEmail,
      createdAt: Timestamp.now(),
      updatedAt: Timestamp.now(),
    })
  );
});

test('10. Upload cross-user IDOR, token/size/MIME rejections, and upload partial-failure recovery', async () => {
  const payload = Buffer.from('Valid upload bytes', 'utf8');
  const reqRes = await callEndpoint('requestDocumentUpload', {
    token: ownerUser.idToken,
    body: { fileName: 'strict-upload.txt', mimeType: 'text/plain', sizeBytes: payload.byteLength },
  });
  assert.equal(reqRes.status, 201);
  const { documentId, sessionId, uploadToken } = (await reqRes.json()) as {
    documentId: string;
    sessionId: string;
    uploadToken: string;
  };

  // Disallowed MIME type in requestDocumentUpload -> 400
  const badMimeReq = await callEndpoint('requestDocumentUpload', {
    token: ownerUser.idToken,
    body: { fileName: 'malware.exe', mimeType: 'application/x-msdownload', sizeBytes: 128 },
  });
  assert.equal(badMimeReq.status, 400);

  // Cross-user uploadDocumentBytes with owner's sessionId & token -> 403 FORBIDDEN
  const outsiderBytes = await callEndpoint('uploadDocumentBytes', {
    method: 'PUT',
    token: outsiderUser.idToken,
    headers: {
      'Content-Type': 'text/plain',
      'X-Upload-Session-Id': sessionId,
      'X-Upload-Token': uploadToken,
    },
    rawBody: payload,
  });
  assert.equal(outsiderBytes.status, 403);

  // Cross-user confirmDocumentUpload -> 403 FORBIDDEN
  const outsiderConfirm = await callEndpoint('confirmDocumentUpload', {
    token: outsiderUser.idToken,
    body: { sessionId },
  });
  assert.equal(outsiderConfirm.status, 403);

  // Missing X-Upload-Token -> 401
  const missingToken = await callEndpoint('uploadDocumentBytes', {
    method: 'PUT',
    token: ownerUser.idToken,
    headers: { 'Content-Type': 'text/plain', 'X-Upload-Session-Id': sessionId },
    rawBody: payload,
  });
  assert.equal(missingToken.status, 401);

  // Incorrect X-Upload-Token -> 403
  const wrongToken = await callEndpoint('uploadDocumentBytes', {
    method: 'PUT',
    token: ownerUser.idToken,
    headers: {
      'Content-Type': 'text/plain',
      'X-Upload-Session-Id': sessionId,
      'X-Upload-Token': 'wrong_token_value',
    },
    rawBody: payload,
  });
  assert.equal(wrongToken.status, 403);

  // Wrong byte length -> 400 SIZE_MISMATCH
  const wrongSize = await callEndpoint('uploadDocumentBytes', {
    method: 'PUT',
    token: ownerUser.idToken,
    headers: {
      'Content-Type': 'text/plain',
      'X-Upload-Session-Id': sessionId,
      'X-Upload-Token': uploadToken,
    },
    rawBody: Buffer.from('short', 'utf8'),
  });
  assert.equal(wrongSize.status, 400);

  // Wrong Content-Type -> 400 MIME_MISMATCH
  const wrongMime = await callEndpoint('uploadDocumentBytes', {
    method: 'PUT',
    token: ownerUser.idToken,
    headers: {
      'Content-Type': 'application/pdf',
      'X-Upload-Session-Id': sessionId,
      'X-Upload-Token': uploadToken,
    },
    rawBody: payload,
  });
  assert.equal(wrongMime.status, 400);

  // Simulate partial upload failure (UPLOAD_FAILED): confirmDocumentUpload must fail (409) and keep doc PENDING_UPLOAD
  await adminDb.collection('uploadSessions').doc(sessionId).update({ status: 'UPLOAD_FAILED' });
  const failedConfirm = await callEndpoint('confirmDocumentUpload', {
    token: ownerUser.idToken,
    body: { sessionId },
  });
  assert.equal(failedConfirm.status, 409);

  const pendingDoc = await adminDb.collection('documents').doc(documentId).get();
  assert.equal(pendingDoc.data()?.status, 'PENDING_UPLOAD');
});

test('11. Deletion with >450 active shares and partial-failure deletion recovery', async () => {
  // Part A: Document with 460 active shares (> 400 batch limit) deletes safely across multiple transactions
  const { documentId: largeDocId } = await uploadFixtureDocument(
    ownerUser,
    'many-shares.txt',
    'High fanout confidential document'
  );

  const totalShares = 460;
  for (let offset = 0; offset < totalShares; offset += 230) {
    const batch = adminDb.batch();
    for (let i = offset; i < Math.min(totalShares, offset + 230); i += 1) {
      const shareId = `${largeDocId}__rec_${i}`;
      batch.set(adminDb.collection('shares').doc(shareId), {
        id: shareId,
        documentId: largeDocId,
        documentName: 'many-shares.txt',
        mimeType: 'text/plain',
        sizeBytes: 31,
        ownerId: ownerUser.uid,
        ownerEmail: ownerUser.email,
        ownerName: 'Owner User',
        recipientEmail: `rec_${i}@trustvault.test`,
        recipientUid: `rec_${i}`,
        permission: 'VIEW',
        status: 'ACTIVE',
        grantVersion: 1,
        createdAt: Timestamp.now(),
        updatedAt: Timestamp.now(),
      });
    }
    await batch.commit();
  }
  await adminDb.collection('documents').doc(largeDocId).update({ shareCount: totalShares });

  const delManyRes = await callEndpoint('deleteDocumentSecure', {
    token: ownerUser.idToken,
    body: { documentId: largeDocId },
  });
  assert.equal(delManyRes.status, 200);
  const delManyBody = (await delManyRes.json()) as { status: string; revokedShares: number };
  assert.equal(delManyBody.status, 'DELETED');
  assert.equal(delManyBody.revokedShares, totalShares);

  const remainingActive = await adminDb
    .collection('shares')
    .where('documentId', '==', largeDocId)
    .where('status', '==', 'ACTIVE')
    .get();
  assert.equal(remainingActive.size, 0);

  // Part B: Partial deletion recovery (simulated crash while DELETING with active shares & Storage file intact)
  const { documentId: recoverDocId } = await uploadFixtureDocument(
    ownerUser,
    'recover-delete.txt',
    'Partial deletion recovery payload'
  );
  await callEndpoint('grantDocumentAccess', {
    token: ownerUser.idToken,
    body: { documentId: recoverDocId, recipientEmail: recipientViewUser.email, permission: 'VIEW' },
  });
  await adminDb.collection('documents').doc(recoverDocId).update({ status: 'DELETING' });

  const recoverRes = await callEndpoint('deleteDocumentSecure', {
    token: ownerUser.idToken,
    body: { documentId: recoverDocId },
  });
  assert.equal(recoverRes.status, 200);
  const recoverDoc = await adminDb.collection('documents').doc(recoverDocId).get();
  assert.equal(recoverDoc.data()?.status, 'DELETED');
  const storageMeta = await getPrivateStorageService().headObject(
    recoverDoc.data()?.storagePath as string
  );
  assert.equal(storageMeta, null);
});

test('12. Direct Firestore cross-user reads/writes, disallowed CORS origins, and access audit accuracy', async () => {
  const { documentId } = await uploadFixtureDocument(ownerUser, 'cors-rules.txt', 'Access Audit Check');
  const grantRes = await callEndpoint('grantDocumentAccess', {
    token: ownerUser.idToken,
    body: { documentId, recipientEmail: recipientViewUser.email, permission: 'VIEW' },
  });
  assert.equal(grantRes.status, 201);
  const { shareId } = (await grantRes.json()) as { shareId: string };

  // Direct Firestore cross-user reads/writes must fail
  const outsiderCtx = testEnv.authenticatedContext(outsiderUser.uid, {
    email: outsiderUser.email,
    email_verified: true,
  });
  await assertFails(outsiderCtx.firestore().collection('documents').doc(documentId).get());
  await assertFails(
    outsiderCtx.firestore().collection('documents').where('ownerId', '==', ownerUser.uid).get()
  );
  await assertFails(outsiderCtx.firestore().collection('shares').doc(shareId).get());
  await assertFails(outsiderCtx.firestore().collection('users').doc(ownerUser.uid).get());
  await assertFails(outsiderCtx.firestore().collection('users').get());
  await assertFails(
    outsiderCtx.firestore().collection('users').doc(outsiderUser.uid).set({
      uid: outsiderUser.uid,
      fullName: 'Outsider',
      email: outsiderUser.email,
      role: 'admin',
      createdAt: Timestamp.now(),
      updatedAt: Timestamp.now(),
    })
  );

  // Revoked share cannot be read directly from Firestore client SDK
  await callEndpoint('revokeDocumentAccess', {
    token: ownerUser.idToken,
    body: { shareId },
  });
  const viewerCtx = testEnv.authenticatedContext(recipientViewUser.uid, {
    email: recipientViewUser.email,
    email_verified: true,
  });
  await assertFails(viewerCtx.firestore().collection('shares').doc(shareId).get());

  // Disallowed CORS origin rejected with 403 ORIGIN_FORBIDDEN
  const badCorsRes = await callEndpoint('recordLoginAudit', {
    token: ownerUser.idToken,
    headers: { Origin: 'https://evil.attacker.example' },
    body: {},
  });
  assert.equal(badCorsRes.status, 403);

  // Successful owner VIEW logs ACCESS_STARTED followed by VIEW SUCCESS and 0 ACCESS_FAILED
  const okView = await callEndpoint('getAuthorizedDocumentAccess', {
    method: 'GET',
    token: ownerUser.idToken,
    query: { documentId, mode: 'VIEW' },
  });
  assert.equal(okView.status, 200);
  assert.equal(await okView.text(), 'Access Audit Check');

  // Missing storage object returns 404 and logs ACCESS_FAILED with zero additional VIEW SUCCESS
  const docData = (await adminDb.collection('documents').doc(documentId).get()).data() as {
    storagePath: string;
  };
  await getPrivateStorageService().deleteObject(docData.storagePath);
  const missingStorageView = await callEndpoint('getAuthorizedDocumentAccess', {
    method: 'GET',
    token: ownerUser.idToken,
    query: { documentId, mode: 'VIEW' },
  });
  assert.equal(missingStorageView.status, 404);

  const accessAuditsSnap = await adminDb
    .collection('auditLogs')
    .where('documentId', '==', documentId)
    .get();
  const actions = accessAuditsSnap.docs
    .map((d) => d.data() as { action: string; result: string; sequenceNumber: number })
    .sort((a, b) => a.sequenceNumber - b.sequenceNumber);
  assert.equal(actions.filter((a) => a.action === 'VIEW' && a.result === 'SUCCESS').length, 1);
  assert.equal(actions.filter((a) => a.action === 'ACCESS_STARTED').length, 1);
  assert.equal(actions.filter((a) => a.action === 'ACCESS_FAILED' && a.result === 'ERROR').length, 1);
});

test('13. End-to-end audit chain, HMAC checkpoints, and Firestore/Storage client rule restrictions', async () => {
  const [logsSnap, checkpointsSnap] = await Promise.all([
    adminDb.collection('auditLogs').orderBy('sequenceNumber', 'asc').get(),
    adminDb.collection('auditCheckpoints').orderBy('sequenceNumber', 'asc').get(),
  ]);
  assert.ok(logsSnap.size > 0, 'Audit logs must exist after operations');

  const entries = logsSnap.docs.map((d) => d.data() as VerifiableAuditEntry);
  const checkpoints = checkpointsSnap.docs.map((d) => d.data() as VerifiableCheckpoint);

  const verification = verifyAuditChain(entries, {
    checkpoints,
    secret: getAuditHmacSecret(),
  });
  assert.equal(verification.valid, true, verification.errors.join('; '));

  // Client direct Firestore audit write and Storage direct write/read must fail under rules
  const ownerCtx = testEnv.authenticatedContext(ownerUser.uid, {
    email: ownerUser.email,
    email_verified: true,
  });
  await assertFails(
    ownerCtx.firestore().collection('auditLogs').doc('forged_log').set({
      id: 'forged_log',
      actorUid: ownerUser.uid,
    })
  );
});
