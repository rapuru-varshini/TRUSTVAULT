import { FieldValue } from 'firebase-admin/firestore';
import type { Response } from 'express';
import type { Request } from 'firebase-functions/v2/https';
import { adminDb } from '../config/firebase';
import { assertOwnerOrAdmin, authenticateRequest } from '../middleware/auth';
import { commitAuditTxWrite, readAuditTxContext } from '../services/auditService';
import { getPrivateStorageService } from '../services/supabaseStorageService';
import { ApiError } from '../utils/errors';
import { validateId } from '../utils/validation';

// Firestore enforces a hard limit of 500 writes/mutations per transaction.
// Bounding each Phase 1 batch to 400 shares (+1 document update = 401 writes) leaves safe headroom.
export const DELETE_SHARE_BATCH_LIMIT = 400;

/**
 * POST/DELETE /deleteDocumentSecure
 * Resumable multi-phase deletion:
 * - Phase 1: Loops bounded Firestore transactions (<= 400 share revocations + 1 doc update each) locking
 *   the document as DELETING and revoking every active share without exceeding Firestore's 500-op cap.
 * - Phase 2: Deletes the private Cloud Storage object (ignoreNotFound: true). If this fails transiently,
 *   the document remains DELETING so retrying deleteDocumentSecure recovers cleanly.
 * - Phase 3: Atomically verifies ZERO active shares remain inside the final transaction, marks the
 *   document DELETED, and writes exactly one idempotent DELETE audit event.
 */
export async function handleDeleteDocumentSecure(req: Request, res: Response): Promise<void> {
  const actor = await authenticateRequest(req);
  const body = (req.body || {}) as Record<string, unknown>;
  const documentId = validateId(body.documentId || req.query.documentId, 'documentId');

  const docRef = adminDb.collection('documents').doc(documentId);

  let phase1Result: {
    alreadyDeleted: boolean;
    ownerId: string;
    fileName: string;
    storagePath: string;
    hasMoreShares: boolean;
    revokedInBatch: number;
  };

  let totalRevokedShares = 0;

  // Phase 1: Lock document (DELETING) and revoke all active shares in bounded resumable batches
  do {
    phase1Result = await adminDb.runTransaction(async (tx) => {
      const activeSharesQuery = adminDb
        .collection('shares')
        .where('documentId', '==', documentId)
        .where('status', '==', 'ACTIVE')
        .limit(DELETE_SHARE_BATCH_LIMIT);

      const [docSnap, sharesSnap] = await Promise.all([
        tx.get(docRef),
        tx.get(activeSharesQuery),
      ]);

      if (!docSnap.exists) {
        throw new ApiError(404, 'DOCUMENT_NOT_FOUND', 'Document not found.');
      }

      const docData = docSnap.data() as {
        ownerId: string;
        fileName: string;
        storagePath: string;
        status: string;
      };

      assertOwnerOrAdmin(docData.ownerId, actor);

      if (docData.status === 'DELETED') {
        return {
          alreadyDeleted: true,
          ownerId: docData.ownerId,
          fileName: docData.fileName,
          storagePath: docData.storagePath,
          hasMoreShares: false,
          revokedInBatch: 0,
        };
      }

      tx.update(docRef, {
        status: 'DELETING',
        shareCount: 0,
        updatedAt: FieldValue.serverTimestamp(),
      });

      for (const shareDoc of sharesSnap.docs) {
        tx.update(shareDoc.ref, {
          status: 'REVOKED',
          revokedAt: FieldValue.serverTimestamp(),
          revokedBy: actor.uid,
          updatedAt: FieldValue.serverTimestamp(),
        });
      }

      return {
        alreadyDeleted: false,
        ownerId: docData.ownerId,
        fileName: docData.fileName,
        storagePath: docData.storagePath,
        hasMoreShares: sharesSnap.size === DELETE_SHARE_BATCH_LIMIT,
        revokedInBatch: sharesSnap.size,
      };
    });

    totalRevokedShares += phase1Result.revokedInBatch;
  } while (!phase1Result.alreadyDeleted && phase1Result.hasMoreShares);

  if (phase1Result.alreadyDeleted) {
    res.status(200).json({
      ok: true,
      documentId,
      status: 'DELETED',
      alreadyDeleted: true,
    });
    return;
  }

  // Phase 2: Delete private storage object BEFORE marking document DELETED.
  // Transient errors abort before Phase 3, leaving status === DELETING for safe retry recovery.
  await getPrivateStorageService().deleteObject(phase1Result.storagePath);

  // Phase 3: Re-verify zero remaining ACTIVE shares, finalize DELETED, and emit one DELETE audit event
  const auditResult = await adminDb.runTransaction(async (tx) => {
    const remainingSharesQuery = adminDb
      .collection('shares')
      .where('documentId', '==', documentId)
      .where('status', '==', 'ACTIVE')
      .limit(1);

    const [docSnap, remainingSnap, auditCtx] = await Promise.all([
      tx.get(docRef),
      tx.get(remainingSharesQuery),
      readAuditTxContext(tx, `delete:${documentId}`),
    ]);

    if (!docSnap.exists) {
      throw new ApiError(404, 'DOCUMENT_NOT_FOUND', 'Document record disappeared during deletion.');
    }

    if (docSnap.data()?.status === 'DELETED' || auditCtx.duplicate) {
      return {
        eventId: auditCtx.eventId,
        alreadyDeleted: true,
      };
    }

    if (!remainingSnap.empty) {
      throw new ApiError(
        409,
        'SHARES_STILL_ACTIVE',
        'Active share permissions remain; retry document deletion to complete cleanup.'
      );
    }

    tx.update(docRef, {
      status: 'DELETED',
      shareCount: 0,
      storageCleanedAt: FieldValue.serverTimestamp(),
      deletedAt: FieldValue.serverTimestamp(),
      deletedBy: actor.uid,
      updatedAt: FieldValue.serverTimestamp(),
    });

    const written = commitAuditTxWrite(tx, auditCtx, {
      actorUid: actor.uid,
      actorEmail: actor.email,
      ownerId: phase1Result.ownerId,
      action: 'DELETE',
      documentId,
      documentName: phase1Result.fileName,
      result: 'SUCCESS',
      details: `Permanently deleted private object and revoked ${totalRevokedShares} active share(s) for ${phase1Result.fileName}.`,
      idempotencyKey: `delete:${documentId}`,
    });

    return {
      eventId: written.eventId,
      alreadyDeleted: false,
    };
  });

  res.status(200).json({
    ok: true,
    documentId,
    status: 'DELETED',
    alreadyDeleted: auditResult.alreadyDeleted,
    revokedShares: totalRevokedShares,
    auditEventId: auditResult.eventId,
  });
}
