import type { Response } from 'express';
import type { Request } from 'firebase-functions/v2/https';
import { adminDb } from '../config/firebase';
import { authenticateRequest } from '../middleware/auth';
import {
  type VerifiableAuditEntry,
  type VerifiableCheckpoint,
  verifyAuditChain,
} from '../services/auditService';
import { ApiError } from '../utils/errors';

/**
 * GET /getAuditLogs
 * Returns audit entries authorized for the authenticated caller:
 * - Active administrators receive global audit logs (bounded).
 * - Ordinary verified users receive only logs where ownerId === uid or actorUid === uid.
 */
export async function handleGetAuditLogs(req: Request, res: Response): Promise<void> {
  const actor = await authenticateRequest(req);

  const rawLimit = Number.parseInt(String(req.query.limit || '100'), 10);
  const queryLimit = Number.isFinite(rawLimit) && rawLimit > 0 ? Math.min(rawLimit, 500) : 100;

  if (actor.isAdmin) {
    const snap = await adminDb
      .collection('auditLogs')
      .orderBy('sequenceNumber', 'desc')
      .limit(queryLimit)
      .get();

    const logs = snap.docs.map((d) => ({ ...d.data(), id: d.id }));
    res.status(200).json({
      ok: true,
      scope: 'ADMIN_ALL',
      logs,
    });
    return;
  }

  const [ownerSnap, actorSnap] = await Promise.all([
    adminDb
      .collection('auditLogs')
      .where('ownerId', '==', actor.uid)
      .limit(queryLimit)
      .get(),
    adminDb
      .collection('auditLogs')
      .where('actorUid', '==', actor.uid)
      .limit(queryLimit)
      .get(),
  ]);

  const merged = new Map<string, Record<string, unknown>>();
  for (const docSnap of [...ownerSnap.docs, ...actorSnap.docs]) {
    merged.set(docSnap.id, { ...docSnap.data(), id: docSnap.id });
  }

  const logs = Array.from(merged.values()).sort((a, b) => {
    const seqA = typeof a.sequenceNumber === 'number' ? a.sequenceNumber : 0;
    const seqB = typeof b.sequenceNumber === 'number' ? b.sequenceNumber : 0;
    return seqB - seqA;
  });

  res.status(200).json({
    ok: true,
    scope: 'USER_SCOPED',
    logs,
  });
}

/**
 * GET /verifyAuditIntegrity
 * Admin-only endpoint that verifies the full global SHA-256 hash chain, monotonic sequence
 * numbering, and HMAC-SHA256 checkpoint signatures across Firestore auditLogs & auditCheckpoints.
 */
export async function handleVerifyAuditIntegrity(req: Request, res: Response): Promise<void> {
  const actor = await authenticateRequest(req);

  if (!actor.isAdmin) {
    throw new ApiError(
      403,
      'FORBIDDEN',
      'Only authorized TrustVault administrators can verify the global audit hash chain.'
    );
  }

  const [logsSnap, checkpointsSnap, headSnap] = await Promise.all([
    adminDb.collection('auditLogs').orderBy('sequenceNumber', 'asc').get(),
    adminDb.collection('auditCheckpoints').orderBy('sequenceNumber', 'asc').get(),
    adminDb.collection('auditChain').doc('head').get(),
  ]);

  const entries = logsSnap.docs.map((d) => ({
    ...(d.data() as Omit<VerifiableAuditEntry, 'id'>),
    id: d.id,
  }));
  const checkpoints = checkpointsSnap.docs.map((d) => d.data() as VerifiableCheckpoint);

  const verification = verifyAuditChain(entries, { checkpoints });
  const headData = headSnap.exists
    ? (headSnap.data() as { sequenceNumber?: number; lastHash?: string })
    : null;

  if (
    headData &&
    typeof headData.sequenceNumber === 'number' &&
    entries.length > 0 &&
    headData.sequenceNumber !== entries[entries.length - 1].sequenceNumber
  ) {
    verification.errors.push(
      `Audit chain head sequence (#${headData.sequenceNumber}) does not match last audit entry (#${entries[entries.length - 1].sequenceNumber}).`
    );
  }

  const valid = verification.errors.length === 0;
  res.status(200).json({
    ok: true,
    valid,
    verifiedCount: verification.verifiedCount,
    headSequence: headData?.sequenceNumber ?? 0,
    errors: verification.errors,
  });
}
