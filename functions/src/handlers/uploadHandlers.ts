import crypto from 'node:crypto';
import { FieldValue, Timestamp } from 'firebase-admin/firestore';
import type { Response } from 'express';
import type { Request } from 'firebase-functions/v2/https';
import {
  adminDb,
  ALLOWED_MIME_TYPES,
  MAX_UPLOAD_SIZE_BYTES,
  UPLOAD_SESSION_TTL_MS,
} from '../config/firebase';
import { authenticateRequest } from '../middleware/auth';
import { commitAuditTxWrite, readAuditTxContext } from '../services/auditService';
import { getPrivateStorageService } from '../services/supabaseStorageService';
import { ApiError, classifyFirebaseAdminError } from '../utils/errors';
import {
  sanitizeStorageFileName,
  validateFileName,
  validateFileSignature,
  validateFileSize,
  validateId,
  validateMimeType,
} from '../utils/validation';

function hashUploadToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function getRawBodyBuffer(req: Request): Buffer {
  if (Buffer.isBuffer(req.rawBody)) {
    return req.rawBody;
  }
  if (Buffer.isBuffer(req.body)) {
    return req.body;
  }
  if (typeof req.body === 'string') {
    return Buffer.from(req.body, 'utf8');
  }
  throw new ApiError(400, 'INVALID_UPLOAD_BODY', 'Binary file payload is required.');
}

/**
 * POST /requestDocumentUpload
 * Reserves document metadata and issues a short-lived single-use upload session (HTTP 201).
 */
export async function handleRequestDocumentUpload(req: Request, res: Response): Promise<void> {
  const actor = await authenticateRequest(req);
  const body = (req.body || {}) as Record<string, unknown>;

  const fileName = validateFileName(body.fileName);
  const mimeType = validateMimeType(body.mimeType);
  const sizeBytes = validateFileSize(body.sizeBytes);

  const documentId = `doc_${crypto.randomUUID().replace(/-/g, '')}`;
  const sessionId = `upl_${crypto.randomUUID().replace(/-/g, '')}`;
  const uploadToken = crypto.randomBytes(32).toString('hex');
  const uploadTokenHash = hashUploadToken(uploadToken);
  const safeName = sanitizeStorageFileName(fileName);
  const storagePath = `vault/${actor.uid}/${documentId}/${safeName}`;
  const expiresAtMs = Date.now() + UPLOAD_SESSION_TTL_MS;
  const expiresAt = Timestamp.fromMillis(expiresAtMs);

  await adminDb.runTransaction(async (tx) => {
    const docRef = adminDb.collection('documents').doc(documentId);
    const sessionRef = adminDb.collection('uploadSessions').doc(sessionId);

    tx.set(docRef, {
      id: documentId,
      ownerId: actor.uid,
      ownerEmail: actor.email,
      ownerName: actor.name,
      fileName,
      mimeType,
      sizeBytes,
      storagePath,
      status: 'PENDING_UPLOAD',
      shareCount: 0,
      createdAt: FieldValue.serverTimestamp(),
      updatedAt: FieldValue.serverTimestamp(),
    });

    tx.set(sessionRef, {
      id: sessionId,
      documentId,
      ownerId: actor.uid,
      expectedFileName: fileName,
      expectedMimeType: mimeType,
      expectedSizeBytes: sizeBytes,
      storagePath,
      uploadTokenHash,
      status: 'ISSUED',
      expiresAt,
      createdAt: FieldValue.serverTimestamp(),
    });
  });

  res.status(201).json({
    documentId,
    sessionId,
    uploadToken,
    storagePath,
    expiresAt: new Date(expiresAtMs).toISOString(),
    maxUploadSizeBytes: MAX_UPLOAD_SIZE_BYTES,
  });
}

/**
 * PUT/POST /uploadDocumentBytes
 * Authenticated server-side upload proxy writing directly to private Storage without exposing signed URLs or tokens.
 * Atomically transitions upload session ISSUED -> UPLOADING -> BYTES_UPLOADED to prevent concurrent replay.
 */
export async function handleUploadDocumentBytes(req: Request, res: Response): Promise<void> {
  const actor = await authenticateRequest(req);
  const sessionId = validateId(
    req.headers['x-upload-session-id'] || req.query.sessionId,
    'sessionId'
  );
  const uploadToken =
    typeof req.headers['x-upload-token'] === 'string' ? req.headers['x-upload-token'].trim() : '';

  if (!uploadToken) {
    throw new ApiError(401, 'MISSING_UPLOAD_TOKEN', 'Upload authorization token is required.');
  }

  const contentLengthHeader = req.headers['content-length'];
  if (contentLengthHeader) {
    const declaredLength = Number.parseInt(String(contentLengthHeader), 10);
    if (Number.isFinite(declaredLength) && declaredLength > MAX_UPLOAD_SIZE_BYTES) {
      throw new ApiError(
        413,
        'FILE_TOO_LARGE',
        `Upload payload exceeds maximum size limit of ${MAX_UPLOAD_SIZE_BYTES} bytes.`
      );
    }
  }

  const payload = getRawBodyBuffer(req);
  if (payload.byteLength <= 0) {
    throw new ApiError(400, 'EMPTY_PAYLOAD', 'Uploaded file payload cannot be empty.');
  }
  if (payload.byteLength > MAX_UPLOAD_SIZE_BYTES) {
    throw new ApiError(
      413,
      'FILE_TOO_LARGE',
      `Uploaded file exceeds limit of ${MAX_UPLOAD_SIZE_BYTES} bytes.`
    );
  }

  const contentTypeHeader = String(req.headers['content-type'] || '')
    .split(';')[0]
    .trim()
    .toLowerCase();

  const sessionRef = adminDb.collection('uploadSessions').doc(sessionId);
  const providedHash = hashUploadToken(uploadToken);

  // Atomically claim the single-use upload session (ISSUED -> UPLOADING) before writing to Storage
  const claimed = await adminDb.runTransaction(async (tx) => {
    const sessionSnap = await tx.get(sessionRef);
    if (!sessionSnap.exists) {
      throw new ApiError(404, 'UPLOAD_SESSION_NOT_FOUND', 'Upload session not found.');
    }

    const session = sessionSnap.data() as {
      documentId: string;
      ownerId: string;
      expectedMimeType: string;
      expectedSizeBytes: number;
      storagePath: string;
      uploadTokenHash: string;
      status: string;
      expiresAt: Timestamp;
    };

    if (session.ownerId !== actor.uid) {
      throw new ApiError(403, 'FORBIDDEN', 'You do not own this upload session.');
    }

    if (
      providedHash.length !== session.uploadTokenHash.length ||
      !crypto.timingSafeEqual(Buffer.from(providedHash), Buffer.from(session.uploadTokenHash))
    ) {
      throw new ApiError(403, 'INVALID_UPLOAD_TOKEN', 'Upload authorization token is invalid.');
    }

    if (session.status !== 'ISSUED') {
      throw new ApiError(409, 'UPLOAD_SESSION_ALREADY_USED', 'Upload session has already been used.');
    }

    if (session.expiresAt.toMillis() < Date.now()) {
      throw new ApiError(409, 'UPLOAD_SESSION_EXPIRED', 'Upload session has expired.');
    }

    if (payload.byteLength !== session.expectedSizeBytes) {
      throw new ApiError(
        400,
        'SIZE_MISMATCH',
        'Uploaded payload size does not match reserved metadata.'
      );
    }

    if (contentTypeHeader && contentTypeHeader !== session.expectedMimeType) {
      throw new ApiError(
        400,
        'MIME_MISMATCH',
        'Uploaded Content-Type does not match reserved MIME type.'
      );
    }

    validateFileSignature(payload, session.expectedMimeType);

    tx.update(sessionRef, {
      status: 'UPLOADING',
      uploadingStartedAt: FieldValue.serverTimestamp(),
    });

    return session;
  });

  // Write directly into private Supabase Storage without public URLs or signed URLs.
  // Cross-service note: Supabase Storage and Firestore do not share 2PC; UPLOADING -> UPLOAD_FAILED/BYTES_UPLOADED
  // preserves session state integrity across partial failures.
  const storageService = getPrivateStorageService();
  try {
    await storageService.putObject({
      key: claimed.storagePath,
      body: payload,
      contentType: claimed.expectedMimeType,
      metadata: {
        ownerid: actor.uid,
        documentid: claimed.documentId,
      },
    });
  } catch (err) {
    const primaryCode = err instanceof ApiError ? err.code : 'STORAGE_UPLOAD_ERROR';
    console.error('Private Supabase storage upload failed; marking upload session UPLOAD_FAILED.', {
      sessionId,
      documentId: claimed.documentId,
      code: primaryCode,
      message: err instanceof Error ? err.message : String(err),
    });
    try {
      await sessionRef.update({
        status: 'UPLOAD_FAILED',
        failedAt: FieldValue.serverTimestamp(),
        failureCode: primaryCode,
      });
    } catch (rollbackErr) {
      const classified = classifyFirebaseAdminError(rollbackErr);
      console.error('Failed to mark upload session UPLOAD_FAILED after storage error.', {
        sessionId,
        documentId: claimed.documentId,
        code: classified ? classified.code : 'FIRESTORE_ROLLBACK_ERROR',
        message: rollbackErr instanceof Error ? rollbackErr.message : String(rollbackErr),
      });
    }
    throw err;
  }

  await adminDb.runTransaction(async (tx) => {
    const snap = await tx.get(sessionRef);
    if (!snap.exists || snap.data()?.status !== 'UPLOADING') {
      throw new ApiError(409, 'UPLOAD_STATE_CONFLICT', 'Upload session state changed unexpectedly.');
    }
    tx.update(sessionRef, {
      status: 'BYTES_UPLOADED',
      uploadedAt: FieldValue.serverTimestamp(),
    });
  });

  res.status(200).json({
    ok: true,
    sessionId,
    documentId: claimed.documentId,
    bytesReceived: payload.byteLength,
  });
}

/**
 * POST /confirmDocumentUpload
 * Validates reserved session, Storage object existence/size/MIME, activates document, and logs one UPLOAD event.
 */
export async function handleConfirmDocumentUpload(req: Request, res: Response): Promise<void> {
  const actor = await authenticateRequest(req);
  const body = (req.body || {}) as Record<string, unknown>;
  const sessionId = validateId(body.sessionId, 'sessionId');

  const sessionRef = adminDb.collection('uploadSessions').doc(sessionId);
  const preSnap = await sessionRef.get();
  if (!preSnap.exists) {
    throw new ApiError(404, 'UPLOAD_SESSION_NOT_FOUND', 'Upload session not found.');
  }

  const preSession = preSnap.data() as {
    documentId: string;
    ownerId: string;
    expectedFileName: string;
    expectedMimeType: string;
    expectedSizeBytes: number;
    storagePath: string;
    status: string;
    expiresAt: Timestamp;
  };

  if (preSession.ownerId !== actor.uid) {
    throw new ApiError(403, 'FORBIDDEN', 'You are not authorized to confirm this upload.');
  }

  if (preSession.status === 'CONFIRMED') {
    throw new ApiError(
      409,
      'DUPLICATE_CONFIRMATION',
      'Upload session has already been confirmed.'
    );
  }

  if (preSession.expiresAt.toMillis() < Date.now()) {
    throw new ApiError(
      409,
      'UPLOAD_SESSION_EXPIRED',
      'Upload session has expired and can no longer be confirmed.'
    );
  }

  if (preSession.status !== 'BYTES_UPLOADED') {
    throw new ApiError(
      409,
      'UPLOAD_INCOMPLETE',
      'Upload bytes have not completed verification in private storage.'
    );
  }

  // Verify private Supabase Storage object exists and inspect actual stored metadata
  const metadata = await getPrivateStorageService().headObject(preSession.storagePath);
  if (!metadata) {
    throw new ApiError(
      404,
      'STORAGE_OBJECT_MISSING',
      'Uploaded file object was not found in private storage.'
    );
  }

  const actualSize = metadata.sizeBytes;
  const actualContentType = metadata.contentType;

  if (!Number.isFinite(actualSize) || actualSize <= 0) {
    throw new ApiError(400, 'INVALID_STORED_FILE', 'Stored object is empty or invalid.');
  }
  if (actualSize > MAX_UPLOAD_SIZE_BYTES) {
    throw new ApiError(
      413,
      'FILE_TOO_LARGE',
      `Stored object exceeds maximum upload limit of ${MAX_UPLOAD_SIZE_BYTES} bytes.`
    );
  }
  if (actualSize !== preSession.expectedSizeBytes) {
    throw new ApiError(
      400,
      'SIZE_MISMATCH',
      'Stored file size does not match reserved document metadata.'
    );
  }
  if (!ALLOWED_MIME_TYPES.has(actualContentType) || actualContentType !== preSession.expectedMimeType) {
    throw new ApiError(
      400,
      'MIME_MISMATCH',
      'Stored content type failed metadata verification.'
    );
  }

  const auditResult = await adminDb.runTransaction(async (tx) => {
    const docRef = adminDb.collection('documents').doc(preSession.documentId);
    const [txSessionSnap, txDocSnap, auditCtx] = await Promise.all([
      tx.get(sessionRef),
      tx.get(docRef),
      readAuditTxContext(tx, `upload:${sessionId}`),
    ]);

    if (!txSessionSnap.exists || !txDocSnap.exists) {
      throw new ApiError(404, 'RESOURCE_NOT_FOUND', 'Reserved document or upload session missing.');
    }

    const txSession = txSessionSnap.data() as {
      ownerId: string;
      status: string;
      expiresAt: Timestamp;
    };
    const txDoc = txDocSnap.data() as {
      ownerId: string;
      status: string;
    };

    if (txSession.ownerId !== actor.uid || txDoc.ownerId !== actor.uid) {
      throw new ApiError(403, 'FORBIDDEN', 'Ownership check failed during confirmation.');
    }
    if (txSession.status === 'CONFIRMED' || txDoc.status === 'ACTIVE' || auditCtx.duplicate) {
      throw new ApiError(409, 'DUPLICATE_CONFIRMATION', 'Document upload was already confirmed.');
    }
    if (txSession.status !== 'BYTES_UPLOADED') {
      throw new ApiError(409, 'UPLOAD_INCOMPLETE', 'Upload bytes must complete before confirmation.');
    }
    if (txDoc.status !== 'PENDING_UPLOAD') {
      throw new ApiError(
        409,
        'DOCUMENT_UNAVAILABLE',
        'Document is no longer pending upload and cannot be activated.'
      );
    }
    if (txSession.expiresAt.toMillis() < Date.now()) {
      throw new ApiError(409, 'UPLOAD_SESSION_EXPIRED', 'Upload session expired before confirmation.');
    }

    tx.update(sessionRef, {
      status: 'CONFIRMED',
      confirmedAt: FieldValue.serverTimestamp(),
    });

    tx.update(docRef, {
      status: 'ACTIVE',
      sizeBytes: actualSize,
      mimeType: actualContentType,
      updatedAt: FieldValue.serverTimestamp(),
    });

    return commitAuditTxWrite(tx, auditCtx, {
      actorUid: actor.uid,
      actorEmail: actor.email,
      ownerId: actor.uid,
      action: 'UPLOAD',
      documentId: preSession.documentId,
      documentName: preSession.expectedFileName,
      result: 'SUCCESS',
      details: `Confirmed private upload (${actualSize} bytes, ${actualContentType}).`,
      idempotencyKey: `upload:${sessionId}`,
    });
  });

  res.status(200).json({
    ok: true,
    documentId: preSession.documentId,
    status: 'ACTIVE',
    auditEventId: auditResult.eventId,
  });
}
