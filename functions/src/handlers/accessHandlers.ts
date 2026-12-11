import type { Response } from 'express';
import type { Request } from 'firebase-functions/v2/https';
import { adminDb } from '../config/firebase';
import { authenticateRequest } from '../middleware/auth';
import { commitAuditTxWrite, readAuditTxContext, recordAuditEvent } from '../services/auditService';
import { getPrivateStorageService } from '../services/supabaseStorageService';
import { ApiError, HttpStatusCode } from '../utils/errors';
import { PermissionLevel, validateId, validatePermission } from '../utils/validation';

interface DocumentSnapshotData {
  id: string;
  ownerId: string;
  fileName: string;
  mimeType: string;
  sizeBytes: number;
  storagePath: string;
  status: string;
}

interface ShareSnapshotData {
  id: string;
  documentId: string;
  recipientUid?: string;
  recipientEmail: string;
  permission: PermissionLevel;
  status: 'ACTIVE' | 'REVOKED';
}

interface DenialDecision {
  statusCode: HttpStatusCode;
  code: string;
  message: string;
  details: string;
}

export interface StreamDeliveryOutcome {
  deliveryStarted: boolean;
  bytesDelivered: number;
  completed: boolean;
  clientAborted: boolean;
  error?: unknown;
}

export interface DeliverableReadableStream {
  on(event: string, listener: (...args: any[]) => void): this;
  once(event: string, listener: (...args: any[]) => void): this;
  destroy?: (err?: Error) => void;
  pause?: () => void;
  resume?: () => void;
}

function sanitizeContentDispositionFilename(name: string): string {
  return name.replace(/["\\\r\n]/g, '_');
}

function evaluateShareAccess(
  shareSnap: FirebaseFirestore.DocumentSnapshot | null,
  documentId: string,
  actorUid: string,
  actorEmail: string,
  mode: PermissionLevel
): DenialDecision | null {
  if (!shareSnap || !shareSnap.exists) {
    return {
      statusCode: 404,
      code: 'DOCUMENT_NOT_FOUND',
      message: 'Document not found or inaccessible.',
      details: `Denied ${mode} access: no active share permission found.`,
    };
  }

  const shareData = shareSnap.data() as ShareSnapshotData;
  if (shareData.documentId !== documentId) {
    return {
      statusCode: 404,
      code: 'DOCUMENT_NOT_FOUND',
      message: 'Document not found or inaccessible.',
      details: `Denied ${mode} access: share record documentId mismatch.`,
    };
  }

  if (
    (shareData.recipientUid && shareData.recipientUid !== actorUid) ||
    shareData.recipientEmail.toLowerCase() !== actorEmail
  ) {
    return {
      statusCode: 403,
      code: 'FORBIDDEN',
      message: 'Share permission does not belong to the authenticated user.',
      details: `Denied ${mode} access: recipient identity mismatch.`,
    };
  }

  if (shareData.status !== 'ACTIVE') {
    return {
      statusCode: 403,
      code: 'ACCESS_REVOKED',
      message: 'Access to this document has been revoked.',
      details: `Denied ${mode} access: share permission was revoked.`,
    };
  }

  if (mode === 'DOWNLOAD' && shareData.permission === 'VIEW') {
    return {
      statusCode: 403,
      code: 'DOWNLOAD_FORBIDDEN',
      message: 'Download is not permitted under your VIEW-only permission.',
      details: 'Denied DOWNLOAD request for a VIEW-only permission.',
    };
  }

  return null;
}

/**
 * Streams bytes from private Cloud Storage while deferring HTTP 200 header commitment until the
 * first chunk (or clean EOF) arrives from Storage. Prevents pre-delivery Storage failures from
 * masquerading as successful HTTP 200 deliveries.
 */
export function deliverAuthorizedStream(params: {
  readStream: DeliverableReadableStream;
  req: { on(event: 'close', listener: () => void): unknown; off?: (event: 'close', listener: () => void) => unknown };
  res: Response;
  headers: Record<string, string>;
}): Promise<StreamDeliveryOutcome> {
  const { readStream, req, res, headers } = params;

  return new Promise<StreamDeliveryOutcome>((resolve) => {
    let settled = false;
    let headersCommitted = false;
    let bytesDelivered = 0;
    let clientAborted = false;

    const commitHeadersOnce = () => {
      if (headersCommitted) return;
      headersCommitted = true;
      res.status(200);
      for (const [key, value] of Object.entries(headers)) {
        res.setHeader(key, value);
      }
    };

    const finish = (outcome: StreamDeliveryOutcome) => {
      if (settled) return;
      settled = true;
      req.off?.('close', onReqClose);
      resolve(outcome);
    };

    const onReqClose = () => {
      if (settled) return;
      clientAborted = true;
      readStream.destroy?.();
      finish({
        deliveryStarted: headersCommitted,
        bytesDelivered,
        completed: false,
        clientAborted: true,
      });
    };

    req.on('close', onReqClose);

    readStream.on('data', (chunk: Buffer | string) => {
      if (settled) return;
      commitHeadersOnce();
      const chunkLen = typeof chunk === 'string' ? Buffer.byteLength(chunk) : chunk.byteLength;
      bytesDelivered += chunkLen;
      const canContinue = res.write(chunk);
      if (!canContinue) {
        readStream.pause?.();
        res.once('drain', () => readStream.resume?.());
      }
    });

    readStream.on('end', () => {
      if (settled) return;
      commitHeadersOnce();
      res.end(() => {
        finish({
          deliveryStarted: true,
          bytesDelivered,
          completed: true,
          clientAborted,
        });
      });
    });

    readStream.on('error', (err: unknown) => {
      if (settled) return;
      if (!headersCommitted) {
        finish({
          deliveryStarted: false,
          bytesDelivered: 0,
          completed: false,
          clientAborted,
          error: err,
        });
      } else {
        res.destroy(err instanceof Error ? err : new Error(String(err)));
        finish({
          deliveryStarted: true,
          bytesDelivered,
          completed: false,
          clientAborted,
          error: err,
        });
      }
    });
  });
}

/**
 * GET or POST /getAuthorizedDocumentAccess
 * Server-side authenticated streaming proxy. Never issues signed Storage URLs, download tokens, or redirects.
 *
 * REVOCATION & LINEARIZATION BOUNDARY:
 * 1. Phase 1 verifies initial authorization so unauthorized callers cannot probe Storage existence.
 * 2. Phase 2 confirms the private Storage object exists before entering authorization commit.
 * 3. Phase 3 executes a serializable Firestore transaction re-verifying live document status + share
 *    permission AND writing ACCESS_STARTED (or ACCESS_DENIED if concurrently revoked). Because
 *    revokeDocumentAccess, deleteDocumentSecure, and Phase 3 touch the same documents/{id} and
 *    shares/{docId}__${uid} records, Firestore serializability establishes an exact linearization point.
 * 4. Phase 4 streams bytes via deliverAuthorizedStream: VIEW/DOWNLOAD SUCCESS is recorded ONLY after
 *    stream delivery completes; pre-delivery or mid-stream failures record ACCESS_FAILED instead.
 * 5. Once bytes begin flushing over TCP, already-delivered bytes cannot be recalled if revocation
 *    commits concurrently, though no-store cache headers disable caching and subsequent requests fail.
 */
export async function handleGetAuthorizedDocumentAccess(
  req: Request,
  res: Response
): Promise<void> {
  const actor = await authenticateRequest(req);

  const source = req.method === 'GET' ? req.query : ((req.body || {}) as Record<string, unknown>);
  const documentId = validateId(source.documentId, 'documentId');
  const mode = validatePermission(source.mode);

  const docRef = adminDb.collection('documents').doc(documentId);
  const shareRef = adminDb.collection('shares').doc(`${documentId}__${actor.uid}`);

  // Phase 1: Fast pre-check so unauthorized callers never probe private Storage object existence
  const preCheck = await adminDb.runTransaction(async (tx) => {
    const docSnap = await tx.get(docRef);
    if (!docSnap.exists) {
      return { kind: 'DOC_UNAVAILABLE' as const };
    }

    const docData = docSnap.data() as DocumentSnapshotData;
    if (docData.status !== 'ACTIVE') {
      return { kind: 'DOC_UNAVAILABLE' as const };
    }

    const isOwnerOrAdmin = docData.ownerId === actor.uid || actor.isAdmin;
    if (isOwnerOrAdmin) {
      return { kind: 'AUTHORIZED_PRECHECK' as const, docData, isOwnerOrAdmin: true };
    }

    const [shareSnap, auditCtx] = await Promise.all([
      tx.get(shareRef),
      readAuditTxContext(tx),
    ]);

    const denial = evaluateShareAccess(shareSnap, documentId, actor.uid, actor.email, mode);
    if (denial) {
      commitAuditTxWrite(tx, auditCtx, {
        actorUid: actor.uid,
        actorEmail: actor.email,
        ownerId: docData.ownerId,
        action: 'ACCESS_DENIED',
        documentId,
        documentName: docData.fileName,
        permission: mode,
        result: 'DENIED',
        details: denial.details,
      });
      return { kind: 'DENIED' as const, denial };
    }

    return { kind: 'AUTHORIZED_PRECHECK' as const, docData, isOwnerOrAdmin: false };
  });

  if (preCheck.kind === 'DOC_UNAVAILABLE') {
    throw new ApiError(404, 'DOCUMENT_NOT_FOUND', 'Document not found or inaccessible.');
  }
  if (preCheck.kind === 'DENIED') {
    throw new ApiError(
      preCheck.denial.statusCode,
      preCheck.denial.code,
      preCheck.denial.message
    );
  }

  // Phase 2: Verify private storage object exists before committing authorization start
  const storageService = getPrivateStorageService();
  const existingMeta = await storageService.headObject(preCheck.docData.storagePath);
  if (!existingMeta) {
    await recordAuditEvent({
      actorUid: actor.uid,
      actorEmail: actor.email,
      ownerId: preCheck.docData.ownerId,
      action: 'ACCESS_FAILED',
      documentId,
      documentName: preCheck.docData.fileName,
      permission: mode,
      result: 'ERROR',
      details: `Failed ${mode} access: private storage object missing.`,
    });
    throw new ApiError(404, 'STORAGE_OBJECT_MISSING', 'Document binary object not found.');
  }

  // Phase 3: Atomic linearization transaction — re-verify live permission and write ACCESS_STARTED (or ACCESS_DENIED)
  const finalCheck = await adminDb.runTransaction(async (tx) => {
    const [freshDocSnap, freshShareSnap, auditCtx] = await Promise.all([
      tx.get(docRef),
      preCheck.isOwnerOrAdmin ? Promise.resolve(null) : tx.get(shareRef),
      readAuditTxContext(tx),
    ]);

    if (!freshDocSnap.exists || freshDocSnap.data()?.status !== 'ACTIVE') {
      return { kind: 'DOC_UNAVAILABLE' as const };
    }

    const freshDocData = freshDocSnap.data() as DocumentSnapshotData;
    const isOwnerOrAdminNow = freshDocData.ownerId === actor.uid || actor.isAdmin;

    if (!isOwnerOrAdminNow) {
      const denial = evaluateShareAccess(freshShareSnap, documentId, actor.uid, actor.email, mode);
      if (denial) {
        commitAuditTxWrite(tx, auditCtx, {
          actorUid: actor.uid,
          actorEmail: actor.email,
          ownerId: freshDocData.ownerId,
          action: 'ACCESS_DENIED',
          documentId,
          documentName: freshDocData.fileName,
          permission: mode,
          result: 'DENIED',
          details: denial.details,
        });
        return { kind: 'DENIED' as const, denial };
      }
    }

    commitAuditTxWrite(tx, auditCtx, {
      actorUid: actor.uid,
      actorEmail: actor.email,
      ownerId: freshDocData.ownerId,
      action: 'ACCESS_STARTED',
      documentId,
      documentName: freshDocData.fileName,
      permission: mode,
      result: 'SUCCESS',
      details: `Authorized ${mode} stream session started for ${actor.email}.`,
    });

    return { kind: 'AUTHORIZED' as const, docData: freshDocData };
  });

  if (finalCheck.kind === 'DOC_UNAVAILABLE') {
    throw new ApiError(404, 'DOCUMENT_NOT_FOUND', 'Document is no longer available.');
  }
  if (finalCheck.kind === 'DENIED') {
    throw new ApiError(
      finalCheck.denial.statusCode,
      finalCheck.denial.code,
      finalCheck.denial.message
    );
  }

  const safeFilename = sanitizeContentDispositionFilename(finalCheck.docData.fileName);
  const disposition = mode === 'DOWNLOAD' ? 'attachment' : 'inline';

  // Phase 4: Open private storage stream and log VIEW/DOWNLOAD SUCCESS strictly after delivery completes
  let readStream: DeliverableReadableStream;
  try {
    readStream = await storageService.getObjectStream(finalCheck.docData.storagePath);
  } catch (err) {
    await recordAuditEvent({
      actorUid: actor.uid,
      actorEmail: actor.email,
      ownerId: finalCheck.docData.ownerId,
      action: 'ACCESS_FAILED',
      documentId,
      documentName: finalCheck.docData.fileName,
      permission: mode,
      result: 'ERROR',
      details: `Failed ${mode} stream before delivery began (0 bytes transmitted).`,
    });
    if (err instanceof ApiError) {
      throw err;
    }
    throw new ApiError(500, 'STREAM_FAILED', 'Failed to open document stream.');
  }

  const outcome = await deliverAuthorizedStream({
    readStream,
    req,
    res,
    headers: {
      'Content-Type': finalCheck.docData.mimeType || 'application/octet-stream',
      'Content-Disposition': `${disposition}; filename="${safeFilename}"`,
      'Cache-Control': 'no-store, no-cache, must-revalidate, private',
      Pragma: 'no-cache',
      Expires: '0',
      'X-Content-Type-Options': 'nosniff',
      'X-Robots-Tag': 'noindex, nofollow',
    },
  });

  if (outcome.completed) {
    await recordAuditEvent({
      actorUid: actor.uid,
      actorEmail: actor.email,
      ownerId: finalCheck.docData.ownerId,
      action: mode,
      documentId,
      documentName: finalCheck.docData.fileName,
      permission: mode,
      result: 'SUCCESS',
      details: `Completed authorized ${mode} stream (${outcome.bytesDelivered} bytes) to ${actor.email}.`,
    });
    return;
  }

  await recordAuditEvent({
    actorUid: actor.uid,
    actorEmail: actor.email,
    ownerId: finalCheck.docData.ownerId,
    action: 'ACCESS_FAILED',
    documentId,
    documentName: finalCheck.docData.fileName,
    permission: mode,
    result: 'ERROR',
    details: outcome.deliveryStarted
      ? `Interrupted ${mode} stream after ${outcome.bytesDelivered} bytes (${outcome.clientAborted ? 'client disconnected' : 'storage stream error'}).`
      : `Failed ${mode} stream before delivery began (0 bytes transmitted).`,
  });

  if (!outcome.deliveryStarted && !res.headersSent) {
    throw new ApiError(500, 'STREAM_FAILED', 'Failed to stream document bytes.');
  }
}
