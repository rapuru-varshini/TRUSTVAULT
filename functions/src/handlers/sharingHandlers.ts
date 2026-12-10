import { FieldValue } from 'firebase-admin/firestore';
import type { Response } from 'express';
import type { Request } from 'firebase-functions/v2/https';
import { adminAuth, adminDb } from '../config/firebase';
import { assertOwnerOrAdmin, authenticateRequest } from '../middleware/auth';
import { commitAuditTxWrite, readAuditTxContext } from '../services/auditService';
import { ApiError, classifyFirebaseAdminError } from '../utils/errors';
import { validateEmail, validateId, validatePermission } from '../utils/validation';

/**
 * POST /grantDocumentAccess
 * Resolves recipient via Firebase Admin Auth, validates VIEW/DOWNLOAD, prevents duplicate active grants atomically.
 */
export async function handleGrantDocumentAccess(req: Request, res: Response): Promise<void> {
  const actor = await authenticateRequest(req);
  const body = (req.body || {}) as Record<string, unknown>;

  const documentId = validateId(body.documentId, 'documentId');
  const recipientEmail = validateEmail(body.recipientEmail);
  const permission = validatePermission(body.permission);

  // Check document existence and caller ownership/admin privilege BEFORE looking up recipient email
  // so unauthorized callers cannot use grantDocumentAccess as an email-existence oracle or self-grant probe.
  const preDocSnap = await adminDb.collection('documents').doc(documentId).get();
  if (!preDocSnap.exists) {
    throw new ApiError(404, 'DOCUMENT_NOT_FOUND', 'Document not found.');
  }
  const preDocData = preDocSnap.data() as { ownerId: string; status: string };
  assertOwnerOrAdmin(preDocData.ownerId, actor);
  if (preDocData.status !== 'ACTIVE') {
    throw new ApiError(
      409,
      'DOCUMENT_UNAVAILABLE',
      'Document is not active and cannot be shared.'
    );
  }

  let recipientUser;
  try {
    recipientUser = await adminAuth.getUserByEmail(recipientEmail);
  } catch (error: unknown) {
    const code =
      typeof error === 'object' && error !== null && 'code' in error
        ? String((error as { code: unknown }).code)
        : '';

    if (code === 'auth/user-not-found') {
      throw new ApiError(
        404,
        'RECIPIENT_NOT_FOUND',
        'No registered TrustVault account found for the specified recipient email.'
      );
    }

    const adminBackendError = classifyFirebaseAdminError(error);
    if (adminBackendError) {
      console.error('Firebase Admin Auth recipient lookup failure:', {
        code: code || undefined,
        message: error instanceof Error ? error.message : String(error),
      });
      throw adminBackendError;
    }

    throw error;
  }

  if (recipientUser.disabled) {
    throw new ApiError(
      403,
      'RECIPIENT_DISABLED',
      'Cannot share documents with a disabled TrustVault account.'
    );
  }

  const shareId = `${documentId}__${recipientUser.uid}`;

  const result = await adminDb.runTransaction(async (tx) => {
    const docRef = adminDb.collection('documents').doc(documentId);
    const shareRef = adminDb.collection('shares').doc(shareId);

    const [docSnap, shareSnap] = await Promise.all([tx.get(docRef), tx.get(shareRef)]);

    if (!docSnap.exists) {
      throw new ApiError(404, 'DOCUMENT_NOT_FOUND', 'Document not found.');
    }

    const docData = docSnap.data() as {
      ownerId: string;
      ownerEmail: string;
      ownerName: string;
      fileName: string;
      mimeType: string;
      sizeBytes: number;
      status: string;
      shareCount?: number;
    };

    assertOwnerOrAdmin(docData.ownerId, actor);

    if (docData.status !== 'ACTIVE') {
      throw new ApiError(
        409,
        'DOCUMENT_UNAVAILABLE',
        'Document is not active and cannot be shared.'
      );
    }

    if (recipientUser.uid === docData.ownerId) {
      throw new ApiError(
        400,
        'INVALID_RECIPIENT',
        'Document owner already has full access.'
      );
    }

    const existingShare = shareSnap.exists
      ? (shareSnap.data() as { status?: string; grantVersion?: number })
      : null;

    if (existingShare?.status === 'ACTIVE') {
      throw new ApiError(
        409,
        'DUPLICATE_SHARE',
        'An active share grant already exists for this recipient and document.'
      );
    }

    const nextGrantVersion = (existingShare?.grantVersion || 0) + 1;
    const auditCtx = await readAuditTxContext(tx, `grant:${shareId}:${nextGrantVersion}`);
    if (auditCtx.duplicate) {
      return { shareId, auditEventId: auditCtx.eventId };
    }

    tx.set(shareRef, {
      id: shareId,
      documentId,
      documentName: docData.fileName,
      mimeType: docData.mimeType,
      sizeBytes: docData.sizeBytes,
      ownerId: docData.ownerId,
      ownerEmail: docData.ownerEmail,
      ownerName: docData.ownerName,
      recipientEmail: (recipientUser.email || recipientEmail).toLowerCase(),
      recipientUid: recipientUser.uid,
      permission,
      status: 'ACTIVE',
      grantVersion: nextGrantVersion,
      createdAt: FieldValue.serverTimestamp(),
      updatedAt: FieldValue.serverTimestamp(),
    });

    const currentCount = typeof docData.shareCount === 'number' ? docData.shareCount : 0;
    tx.update(docRef, {
      shareCount: currentCount + 1,
      updatedAt: FieldValue.serverTimestamp(),
    });

    const audit = commitAuditTxWrite(tx, auditCtx, {
      actorUid: actor.uid,
      actorEmail: actor.email,
      ownerId: docData.ownerId,
      action: 'SHARE_GRANTED',
      documentId,
      documentName: docData.fileName,
      targetEmail: (recipientUser.email || recipientEmail).toLowerCase(),
      permission,
      result: 'SUCCESS',
      details: `Granted ${permission} permission to ${(recipientUser.email || recipientEmail).toLowerCase()}.`,
      idempotencyKey: `grant:${shareId}:${nextGrantVersion}`,
    });

    return { shareId, auditEventId: audit.eventId };
  });

  res.status(201).json({
    ok: true,
    shareId: result.shareId,
    permission,
    auditEventId: result.auditEventId,
  });
}

/**
 * POST /revokeDocumentAccess
 * Marks share REVOKED inside a transaction, immediately takes effect, and is idempotent on repeated calls.
 */
export async function handleRevokeDocumentAccess(req: Request, res: Response): Promise<void> {
  const actor = await authenticateRequest(req);
  const body = (req.body || {}) as Record<string, unknown>;
  const shareId = validateId(body.shareId, 'shareId');

  const outcome = await adminDb.runTransaction(async (tx) => {
    const shareRef = adminDb.collection('shares').doc(shareId);
    const shareSnap = await tx.get(shareRef);

    if (!shareSnap.exists) {
      throw new ApiError(404, 'SHARE_NOT_FOUND', 'Share permission record not found.');
    }

    const shareData = shareSnap.data() as {
      documentId: string;
      documentName: string;
      ownerId: string;
      recipientEmail: string;
      permission: 'VIEW' | 'DOWNLOAD';
      status: 'ACTIVE' | 'REVOKED';
      grantVersion?: number;
    };

    assertOwnerOrAdmin(shareData.ownerId, actor);

    // Idempotent repeat revoke: do not mutate shareCount or emit duplicate audit event
    if (shareData.status === 'REVOKED') {
      return {
        alreadyRevoked: true,
        shareId,
        auditEventId: null as string | null,
      };
    }

    const docRef = adminDb.collection('documents').doc(shareData.documentId);
    const grantVersion = shareData.grantVersion || 1;
    const [docSnap, auditCtx] = await Promise.all([
      tx.get(docRef),
      readAuditTxContext(tx, `revoke:${shareId}:${grantVersion}`),
    ]);

    if (auditCtx.duplicate) {
      return {
        alreadyRevoked: true,
        shareId,
        auditEventId: auditCtx.eventId,
      };
    }

    tx.update(shareRef, {
      status: 'REVOKED',
      revokedAt: FieldValue.serverTimestamp(),
      revokedBy: actor.uid,
      updatedAt: FieldValue.serverTimestamp(),
    });

    if (docSnap.exists) {
      const currentCount = Number(docSnap.data()?.shareCount || 0);
      tx.update(docRef, {
        shareCount: Math.max(0, currentCount - 1),
        updatedAt: FieldValue.serverTimestamp(),
      });
    }

    const audit = commitAuditTxWrite(tx, auditCtx, {
      actorUid: actor.uid,
      actorEmail: actor.email,
      ownerId: shareData.ownerId,
      action: 'SHARE_REVOKED',
      documentId: shareData.documentId,
      documentName: shareData.documentName,
      targetEmail: shareData.recipientEmail,
      permission: shareData.permission,
      result: 'SUCCESS',
      details: `Revoked ${shareData.permission} permission from ${shareData.recipientEmail}.`,
      idempotencyKey: `revoke:${shareId}:${grantVersion}`,
    });

    return {
      alreadyRevoked: false,
      shareId,
      auditEventId: audit.eventId,
    };
  });

  res.status(200).json({
    ok: true,
    ...outcome,
  });
}
