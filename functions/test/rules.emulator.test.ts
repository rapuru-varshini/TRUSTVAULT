import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test, { after, before } from 'node:test';
import {
  assertFails,
  assertSucceeds,
  initializeTestEnvironment,
  RulesTestEnvironment,
} from '@firebase/rules-unit-testing';
import { serverTimestamp } from 'firebase/firestore';

const PROJECT_ID = process.env.GCLOUD_PROJECT || 'demo-trustvault';

let testEnv: RulesTestEnvironment;

before(async () => {
  const firestoreRules = fs.readFileSync(path.resolve(__dirname, '../../firestore.rules'), 'utf8');
  const storageRules = fs.readFileSync(path.resolve(__dirname, '../../storage.rules'), 'utf8');

  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: { host: '127.0.0.1', port: 8080, rules: firestoreRules },
    storage: { host: '127.0.0.1', port: 9199, rules: storageRules },
  });
  await testEnv.clearFirestore();

  await testEnv.withSecurityRulesDisabled(async (ctx) => {
    const db = ctx.firestore();
    await db.collection('admins').doc('uid_active_admin').set({ active: true });
    await db.collection('admins').doc('uid_inactive_admin').set({ active: false });

    await db.collection('documents').doc('doc_owner_1').set({
      id: 'doc_owner_1',
      ownerId: 'uid_owner',
      ownerEmail: 'owner@trustvault.test',
      ownerName: 'Owner',
      fileName: 'secret.pdf',
      mimeType: 'application/pdf',
      sizeBytes: 1024,
      storagePath: 'vault/uid_owner/doc_owner_1/secret.pdf',
      status: 'ACTIVE',
      shareCount: 1,
      createdAt: new Date(),
      updatedAt: new Date(),
    });

    await db.collection('shares').doc('doc_owner_1__uid_viewer').set({
      id: 'doc_owner_1__uid_viewer',
      documentId: 'doc_owner_1',
      documentName: 'secret.pdf',
      mimeType: 'application/pdf',
      sizeBytes: 1024,
      ownerId: 'uid_owner',
      ownerEmail: 'owner@trustvault.test',
      ownerName: 'Owner',
      recipientEmail: 'viewer@trustvault.test',
      recipientUid: 'uid_viewer',
      permission: 'VIEW',
      status: 'ACTIVE',
      createdAt: new Date(),
      updatedAt: new Date(),
    });

    await db.collection('shares').doc('doc_owner_1__uid_revoked').set({
      id: 'doc_owner_1__uid_revoked',
      documentId: 'doc_owner_1',
      documentName: 'secret.pdf',
      mimeType: 'application/pdf',
      sizeBytes: 1024,
      ownerId: 'uid_owner',
      ownerEmail: 'owner@trustvault.test',
      ownerName: 'Owner',
      recipientEmail: 'revoked@trustvault.test',
      recipientUid: 'uid_revoked',
      permission: 'DOWNLOAD',
      status: 'REVOKED',
      createdAt: new Date(),
      updatedAt: new Date(),
    });

    await db.collection('auditLogs').doc('evt_1').set({
      id: 'evt_1',
      actorUid: 'uid_owner',
      actorEmail: 'owner@trustvault.test',
      ownerId: 'uid_owner',
      action: 'UPLOAD',
      documentId: 'doc_owner_1',
      documentName: 'secret.pdf',
      result: 'SUCCESS',
      details: 'Uploaded secret.pdf',
      sequenceNumber: 1,
      prevHash: '0'.repeat(64),
      entryHash: 'a'.repeat(64),
      checkpointMac: 'b'.repeat(64),
      timestamp: new Date(),
    });
  });
});

after(async () => {
  if (testEnv) {
    await testEnv.cleanup();
  }
});

test('Firestore & Storage Rules: Deny unauthenticated, unverified, directory enumeration, and shadow roles', async () => {
  const anon = testEnv.unauthenticatedContext();
  await assertFails(anon.firestore().collection('documents').doc('doc_owner_1').get());
  await assertFails(anon.firestore().collection('auditLogs').doc('evt_1').get());

  const unverified = testEnv.authenticatedContext('uid_unverified', {
    email: 'unverified@trustvault.test',
    email_verified: false,
  });
  await assertFails(unverified.firestore().collection('documents').doc('doc_owner_1').get());
  await assertFails(
    unverified.firestore().collection('users').doc('uid_unverified').set({
      uid: 'uid_unverified',
      fullName: 'Unverified',
      email: 'unverified@trustvault.test',
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    })
  );

  const outsider = testEnv.authenticatedContext('uid_outsider', {
    email: 'outsider@trustvault.test',
    email_verified: true,
  });
  await assertFails(outsider.firestore().collection('users').get());
  await assertFails(
    outsider.firestore().collection('users').doc('uid_outsider').set({
      uid: 'uid_outsider',
      fullName: 'Outsider',
      email: 'outsider@trustvault.test',
      role: 'admin',
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    })
  );

  // Direct Storage client reads/writes strictly denied
  const storageRef = outsider.storage().ref('vault/uid_owner/doc_owner_1/secret.pdf');
  await assertFails(storageRef.getDownloadURL());
  await assertFails(storageRef.putString('malicious'));
});

test('Firestore Rules: Block client mutations on documents/shares and enforce active-only share reads', async () => {
  const owner = testEnv.authenticatedContext('uid_owner', {
    email: 'owner@trustvault.test',
    email_verified: true,
  });
  const viewer = testEnv.authenticatedContext('uid_viewer', {
    email: 'viewer@trustvault.test',
    email_verified: true,
  });
  const revoked = testEnv.authenticatedContext('uid_revoked', {
    email: 'revoked@trustvault.test',
    email_verified: true,
  });

  await assertSucceeds(owner.firestore().collection('documents').doc('doc_owner_1').get());
  await assertFails(owner.firestore().collection('documents').doc('doc_owner_1').delete());
  await assertFails(
    viewer.firestore().collection('documents').doc('doc_owner_1').update({ ownerId: 'uid_viewer' })
  );

  await assertSucceeds(viewer.firestore().collection('shares').doc('doc_owner_1__uid_viewer').get());
  await assertFails(revoked.firestore().collection('shares').doc('doc_owner_1__uid_revoked').get());
  await assertFails(
    viewer.firestore().collection('shares').doc('doc_owner_1__uid_viewer').update({ permission: 'DOWNLOAD' })
  );
});

test('Firestore Rules: Audit logs are strictly append-only (no client write/update/delete) and scoped by owner/actor/admin', async () => {
  const owner = testEnv.authenticatedContext('uid_owner', {
    email: 'owner@trustvault.test',
    email_verified: true,
  });
  const outsider = testEnv.authenticatedContext('uid_outsider', {
    email: 'outsider@trustvault.test',
    email_verified: true,
  });
  const activeAdmin = testEnv.authenticatedContext('uid_active_admin', {
    email: 'admin@trustvault.test',
    email_verified: true,
  });
  const inactiveAdmin = testEnv.authenticatedContext('uid_inactive_admin', {
    email: 'inactive@trustvault.test',
    email_verified: true,
  });

  // Owner & active admin can read; outsider & inactive admin cannot
  await assertSucceeds(owner.firestore().collection('auditLogs').doc('evt_1').get());
  await assertSucceeds(activeAdmin.firestore().collection('auditLogs').doc('evt_1').get());
  await assertFails(outsider.firestore().collection('auditLogs').doc('evt_1').get());
  await assertFails(inactiveAdmin.firestore().collection('auditLogs').doc('evt_1').get());

  // Even owner & active admin CANNOT create, update, or delete auditLogs via client SDK
  for (const ctx of [owner, activeAdmin, outsider]) {
    await assertFails(ctx.firestore().collection('auditLogs').doc('forged').set({ id: 'forged' }));
    await assertFails(ctx.firestore().collection('auditLogs').doc('evt_1').update({ details: 'tampered' }));
    await assertFails(ctx.firestore().collection('auditLogs').doc('evt_1').delete());
  }

  // Privileged backend collections remain locked from all clients
  for (const col of ['admins', 'uploadSessions', 'auditChain', 'auditCheckpoints']) {
    await assertFails(activeAdmin.firestore().collection(col).get());
    await assertFails(activeAdmin.firestore().collection(col).doc('test').set({ x: 1 }));
  }
  assert.ok(true);
});
