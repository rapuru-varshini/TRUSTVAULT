import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { Readable } from 'node:stream';
import test, { after, before } from 'node:test';
import { adminAuth, adminDb } from '../src/config/firebase';
import { createApiApp } from '../src/server';
import {
  PrivateStorageService,
  PutPrivateObjectInput,
  setPrivateStorageServiceForTests,
  StoredObjectMetadata,
} from '../src/services/supabaseStorageService';
import { ApiError } from '../src/utils/errors';

const AUTH_EMULATOR_URL = 'http://127.0.0.1:9099';
const API_KEY = 'fake-emulator-api-key';

class InMemoryPrivateStorage implements PrivateStorageService {
  public readonly objects = new Map<string, { body: Buffer; contentType: string }>();

  async putObject(input: PutPrivateObjectInput): Promise<void> {
    this.objects.set(input.key, {
      body: Buffer.from(input.body),
      contentType: input.contentType,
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

interface EmulatorUser {
  uid: string;
  email: string;
  idToken: string;
}

async function createAndSignIn(
  email: string,
  displayName: string,
  emailVerified = true
): Promise<EmulatorUser> {
  const password = 'TestPassword123!';
  let uid: string;
  try {
    const existing = await adminAuth.getUserByEmail(email);
    uid = existing.uid;
    await adminAuth.updateUser(uid, { emailVerified, password, displayName });
  } catch {
    const created = await adminAuth.createUser({
      email,
      password,
      displayName,
      emailVerified,
    });
    uid = created.uid;
  }

  const res = await fetch(
    `${AUTH_EMULATOR_URL}/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${API_KEY}`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password, returnSecureToken: true }),
    }
  );
  assert.equal(res.status, 200);
  const data = (await res.json()) as { idToken: string };
  return { uid, email, idToken: data.idToken };
}

let server: http.Server;
let baseUrl: string;
let memoryStorage: InMemoryPrivateStorage;
let owner: EmulatorUser;
let viewer: EmulatorUser;
let downloader: EmulatorUser;
let adminUser: EmulatorUser;
let unverifiedUser: EmulatorUser;

before(async () => {
  assert.ok(process.env.FIRESTORE_EMULATOR_HOST, 'FIRESTORE_EMULATOR_HOST must be set');
  assert.ok(process.env.FIREBASE_AUTH_EMULATOR_HOST, 'FIREBASE_AUTH_EMULATOR_HOST must be set');
  process.env.AUDIT_HMAC_SECRET = process.env.AUDIT_HMAC_SECRET || crypto.randomBytes(32).toString('hex');

  const projectId = process.env.GCLOUD_PROJECT || 'demo-trustvault';
  await fetch(
    `http://${process.env.FIRESTORE_EMULATOR_HOST}/emulator/v1/projects/${projectId}/databases/(default)/documents`,
    { method: 'DELETE' }
  );

  memoryStorage = new InMemoryPrivateStorage();
  setPrivateStorageServiceForTests(memoryStorage);

  owner = await createAndSignIn('emu-owner@trustvault.test', 'Emulator Owner', true);
  viewer = await createAndSignIn('emu-viewer@trustvault.test', 'Emulator Viewer', true);
  downloader = await createAndSignIn('emu-downloader@trustvault.test', 'Emulator Downloader', true);
  adminUser = await createAndSignIn('emu-admin@trustvault.test', 'Emulator Admin', true);
  unverifiedUser = await createAndSignIn('emu-unverified@trustvault.test', 'Unverified', false);

  await adminDb.collection('admins').doc(adminUser.uid).set({ active: true });

  const app = createApiApp();
  server = await new Promise<http.Server>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const addr = server.address() as AddressInfo;
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

after(async () => {
  setPrivateStorageServiceForTests(null);
  if (server) {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('Emulator + Express: Real Auth JWTs, unverified rejection, token revocation, G1-G4, and G5 audit chain', async () => {
  // 1. Unverified email rejected (403) on protected endpoint
  const unverifiedRes = await fetch(`${baseUrl}/api/requestDocumentUpload`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${unverifiedUser.idToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ fileName: 'a.txt', mimeType: 'text/plain', sizeBytes: 5 }),
  });
  assert.equal(unverifiedRes.status, 403);

  // 2. Owner 3-step upload with real Firestore transactions
  const docBytes = Buffer.from('Real Emulator Integration Document Content', 'utf8');
  const reqRes = await fetch(`${baseUrl}/api/requestDocumentUpload`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${owner.idToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      fileName: 'emu-doc.txt',
      mimeType: 'text/plain',
      sizeBytes: docBytes.byteLength,
    }),
  });
  assert.equal(reqRes.status, 201);
  const { documentId, sessionId, uploadToken } = (await reqRes.json()) as {
    documentId: string;
    sessionId: string;
    uploadToken: string;
  };

  const putRes = await fetch(`${baseUrl}/api/uploadDocumentBytes`, {
    method: 'PUT',
    headers: {
      Authorization: `Bearer ${owner.idToken}`,
      'Content-Type': 'text/plain',
      'X-Upload-Session-Id': sessionId,
      'X-Upload-Token': uploadToken,
    },
    body: new Uint8Array(docBytes),
  });
  assert.equal(putRes.status, 200);

  const confirmRes = await fetch(`${baseUrl}/api/confirmDocumentUpload`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${owner.idToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ sessionId }),
  });
  assert.equal(confirmRes.status, 200);

  // 3. Share VIEW & DOWNLOAD, test VIEW download block, test immediate revocation
  const shareViewRes = await fetch(`${baseUrl}/api/grantDocumentAccess`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${owner.idToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ documentId, recipientEmail: viewer.email, permission: 'VIEW' }),
  });
  assert.equal(shareViewRes.status, 201);
  const { shareId: viewShareId } = (await shareViewRes.json()) as { shareId: string };

  const shareDlRes = await fetch(`${baseUrl}/api/grantDocumentAccess`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${owner.idToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ documentId, recipientEmail: downloader.email, permission: 'DOWNLOAD' }),
  });
  assert.equal(shareDlRes.status, 201);

  const viewerDl = await fetch(
    `${baseUrl}/api/getAuthorizedDocumentAccess?documentId=${documentId}&mode=DOWNLOAD`,
    { headers: { Authorization: `Bearer ${viewer.idToken}` } }
  );
  assert.equal(viewerDl.status, 403);

  const viewerView = await fetch(
    `${baseUrl}/api/getAuthorizedDocumentAccess?documentId=${documentId}&mode=VIEW`,
    { headers: { Authorization: `Bearer ${viewer.idToken}` } }
  );
  assert.equal(viewerView.status, 200);
  assert.equal(await viewerView.text(), docBytes.toString('utf8'));

  const revokeRes = await fetch(`${baseUrl}/api/revokeDocumentAccess`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${owner.idToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ shareId: viewShareId }),
  });
  assert.equal(revokeRes.status, 200);

  const postRevoke = await fetch(
    `${baseUrl}/api/getAuthorizedDocumentAccess?documentId=${documentId}&mode=VIEW`,
    { headers: { Authorization: `Bearer ${viewer.idToken}` } }
  );
  assert.equal(postRevoke.status, 403);

  // 4. Concurrent audit writes against real Firestore Emulator transactions
  const concurrentLogins = await Promise.all([
    fetch(`${baseUrl}/api/recordLoginAudit`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${owner.idToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ loginAttemptId: 'emu_conc_1' }),
    }),
    fetch(`${baseUrl}/api/recordLoginAudit`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${viewer.idToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ loginAttemptId: 'emu_conc_2' }),
    }),
    fetch(`${baseUrl}/api/recordLoginAudit`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${downloader.idToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ loginAttemptId: 'emu_conc_3' }),
    }),
  ]);
  for (const r of concurrentLogins) {
    assert.equal(r.status, 200);
  }

  // 5. Real Firestore audit chain integrity check passes as admin
  const verifyOk = await fetch(`${baseUrl}/api/verifyAuditIntegrity`, {
    headers: { Authorization: `Bearer ${adminUser.idToken}` },
  });
  assert.equal(verifyOk.status, 200);
  const verifyOkBody = (await verifyOk.json()) as {
    valid: boolean;
    verifiedCount: number;
    errors: string[];
  };
  assert.equal(verifyOkBody.valid, true, verifyOkBody.errors.join('; '));
  assert.ok(verifyOkBody.verifiedCount >= 7);

  // 6. Token revocation check against Auth Emulator (checkRevoked: true)
  const tempUser = await createAndSignIn('emu-revoked-tok@trustvault.test', 'Revoked Token User', true);
  // Advance past the token's auth_time second so tokensValidAfterTime > auth_time
  await new Promise((r) => setTimeout(r, 1100));
  await adminAuth.revokeRefreshTokens(tempUser.uid);
  const revokedTokRes = await fetch(`${baseUrl}/api/getAuditLogs`, {
    headers: { Authorization: `Bearer ${tempUser.idToken}` },
  });
  assert.equal(revokedTokRes.status, 401);
  const revokedTokBody = (await revokedTokRes.json()) as { error: { code: string } };
  assert.equal(revokedTokBody.error.code, 'TOKEN_REVOKED');

  // 7. Controlled tampering in real Firestore Emulator detected by verifyAuditIntegrity
  const firstAuditSnap = await adminDb.collection('auditLogs').limit(1).get();
  const targetDoc = firstAuditSnap.docs[0];
  await targetDoc.ref.update({ details: 'TAMPERED_IN_FIRESTORE_EMULATOR' });

  const verifyTampered = await fetch(`${baseUrl}/api/verifyAuditIntegrity`, {
    headers: { Authorization: `Bearer ${adminUser.idToken}` },
  });
  assert.equal(verifyTampered.status, 200);
  const verifyTamperedBody = (await verifyTampered.json()) as {
    valid: boolean;
    errors: string[];
  };
  assert.equal(verifyTamperedBody.valid, false);
  assert.ok(verifyTamperedBody.errors.some((e) => e.includes('Payload tampering detected')));
});
