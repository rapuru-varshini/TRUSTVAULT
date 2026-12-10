import crypto from 'node:crypto';
import { FieldValue, Transaction } from 'firebase-admin/firestore';
import { adminDb, getAuditHmacSecret, validateAuditHmacSecretValue } from '../config/firebase';

export type AuditAction =
  | 'LOGIN'
  | 'UPLOAD'
  | 'SHARE_GRANTED'
  | 'SHARE_REVOKED'
  | 'ACCESS_STARTED'
  | 'ACCESS_FAILED'
  | 'VIEW'
  | 'DOWNLOAD'
  | 'DELETE'
  | 'ACCESS_DENIED';

export type AuditResult = 'SUCCESS' | 'DENIED' | 'ERROR';

export interface AuditEventInput {
  actorUid: string;
  actorEmail: string;
  ownerId: string;
  action: AuditAction;
  documentId: string;
  documentName: string;
  targetEmail?: string;
  permission?: 'VIEW' | 'DOWNLOAD' | 'NONE';
  result: AuditResult;
  details: string;
  idempotencyKey?: string;
}

export interface AuditTxContext {
  eventId: string;
  duplicate: boolean;
  nextSequence: number;
  prevHash: string;
}

export interface VerifiableAuditEntry {
  id: string;
  sequenceNumber: number;
  prevHash: string;
  entryHash: string;
  checkpointMac: string;
  actorUid: string;
  actorEmail: string;
  ownerId: string;
  action: AuditAction;
  documentId: string;
  targetEmail?: string;
  permission?: 'VIEW' | 'DOWNLOAD' | 'NONE';
  result: AuditResult;
  details: string;
  occurredAtIso: string;
}

export interface VerifiableCheckpoint {
  sequenceNumber: number;
  eventId: string;
  entryHash: string;
  checkpointMac: string;
}

export interface AuditChainVerificationResult {
  valid: boolean;
  verifiedCount: number;
  errors: string[];
}

export const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';

function deterministicEventId(idempotencyKey?: string): string {
  if (!idempotencyKey) {
    return `evt_${crypto.randomUUID().replace(/-/g, '')}`;
  }
  const digest = crypto.createHash('sha256').update(idempotencyKey).digest('hex').slice(0, 32);
  return `evt_${digest}`;
}

export function computeEntryHash(params: {
  sequenceNumber: number;
  prevHash: string;
  eventId: string;
  actorUid: string;
  actorEmail?: string;
  ownerId?: string;
  action: AuditAction;
  documentId: string;
  targetEmail?: string;
  permission?: 'VIEW' | 'DOWNLOAD' | 'NONE';
  result: AuditResult;
  details?: string;
  occurredAtIso: string;
}): string {
  const canonical = JSON.stringify([
    params.sequenceNumber,
    params.prevHash,
    params.eventId,
    params.actorUid,
    params.actorEmail || '',
    params.ownerId || '',
    params.action,
    params.documentId,
    params.targetEmail || '',
    params.permission || 'NONE',
    params.result,
    params.details || '',
    params.occurredAtIso,
  ]);
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export function computeCheckpointMac(
  sequenceNumber: number,
  entryHash: string,
  secretOverride?: string
): string {
  const secret =
    secretOverride !== undefined
      ? validateAuditHmacSecretValue(secretOverride)
      : getAuditHmacSecret();
  return crypto
    .createHmac('sha256', secret)
    .update(`${sequenceNumber}:${entryHash}`)
    .digest('hex');
}

export function verifyCheckpointMac(
  sequenceNumber: number,
  entryHash: string,
  providedMac: string,
  secretOverride?: string
): boolean {
  if (typeof providedMac !== 'string' || !/^[0-9a-f]{64}$/i.test(providedMac)) {
    return false;
  }
  const expectedMac = computeCheckpointMac(sequenceNumber, entryHash, secretOverride);
  const expectedBuf = Buffer.from(expectedMac, 'hex');
  const providedBuf = Buffer.from(providedMac.toLowerCase(), 'hex');
  if (expectedBuf.length !== providedBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(expectedBuf, providedBuf);
}

/**
 * Verifies monotonic sequence numbering, duplicate absence, prevHash chaining,
 * canonical payload hashes, HMAC checkpoint signatures, and optional checkpoint docs.
 */
export function verifyAuditChain(
  entries: VerifiableAuditEntry[],
  options: {
    checkpoints?: VerifiableCheckpoint[];
    secret?: string;
  } = {}
): AuditChainVerificationResult {
  const secret =
    options.secret !== undefined
      ? validateAuditHmacSecretValue(options.secret)
      : getAuditHmacSecret();

  const errors: string[] = [];
  const seenEventIds = new Set<string>();
  const checkpointBySeq = new Map<number, VerifiableCheckpoint>();

  if (options.checkpoints) {
    for (const cp of options.checkpoints) {
      if (checkpointBySeq.has(cp.sequenceNumber)) {
        errors.push(`Duplicate checkpoint detected at sequence #${cp.sequenceNumber}.`);
      } else {
        checkpointBySeq.set(cp.sequenceNumber, cp);
      }
    }
  }

  let expectedSequence = 1;
  let expectedPrevHash = GENESIS_HASH;

  for (const entry of entries) {
    if (entry.sequenceNumber !== expectedSequence) {
      errors.push(
        `Sequence mismatch at event ${entry.id}: expected #${expectedSequence}, found #${entry.sequenceNumber}.`
      );
    }

    if (seenEventIds.has(entry.id)) {
      errors.push(`Duplicate event ID detected: ${entry.id}.`);
    }
    seenEventIds.add(entry.id);

    if (entry.prevHash !== expectedPrevHash) {
      errors.push(
        `Hash chain broken at sequence #${entry.sequenceNumber} (${entry.id}): prevHash mismatch.`
      );
    }

    const recomputedHash = computeEntryHash({
      sequenceNumber: entry.sequenceNumber,
      prevHash: entry.prevHash,
      eventId: entry.id,
      actorUid: entry.actorUid,
      actorEmail: entry.actorEmail,
      ownerId: entry.ownerId,
      action: entry.action,
      documentId: entry.documentId,
      targetEmail: entry.targetEmail,
      permission: entry.permission,
      result: entry.result,
      details: entry.details,
      occurredAtIso: entry.occurredAtIso,
    });

    if (recomputedHash !== entry.entryHash) {
      errors.push(
        `Payload tampering detected at sequence #${entry.sequenceNumber} (${entry.id}): entryHash mismatch.`
      );
    }

    if (!verifyCheckpointMac(entry.sequenceNumber, entry.entryHash, entry.checkpointMac, secret)) {
      errors.push(
        `Invalid HMAC checkpoint signature at sequence #${entry.sequenceNumber} (${entry.id}).`
      );
    }

    if (options.checkpoints) {
      const cp = checkpointBySeq.get(entry.sequenceNumber);
      if (!cp) {
        errors.push(`Missing auditCheckpoint record for sequence #${entry.sequenceNumber}.`);
      } else if (
        cp.eventId !== entry.id ||
        cp.entryHash !== entry.entryHash ||
        cp.checkpointMac !== entry.checkpointMac
      ) {
        errors.push(`auditCheckpoint mismatch at sequence #${entry.sequenceNumber} (${entry.id}).`);
      }
    }

    expectedPrevHash = entry.entryHash;
    expectedSequence += 1;
  }

  if (options.checkpoints && options.checkpoints.length !== entries.length) {
    errors.push(
      `Checkpoint count (${options.checkpoints.length}) does not match audit log count (${entries.length}).`
    );
  }

  return {
    valid: errors.length === 0,
    verifiedCount: entries.length,
    errors,
  };
}

/**
 * Must be called during the READ phase of a Firestore transaction before any writes.
 */
export async function readAuditTxContext(
  tx: Transaction,
  idempotencyKey?: string
): Promise<AuditTxContext> {
  const eventId = deterministicEventId(idempotencyKey);
  const chainHeadRef = adminDb.collection('auditChain').doc('head');
  const logRef = adminDb.collection('auditLogs').doc(eventId);

  const [headSnap, existingLogSnap] = await Promise.all([
    tx.get(chainHeadRef),
    idempotencyKey ? tx.get(logRef) : Promise.resolve(null),
  ]);

  if (existingLogSnap && existingLogSnap.exists) {
    const existingData = existingLogSnap.data() as {
      sequenceNumber?: number;
      prevHash?: string;
    };
    return {
      eventId,
      duplicate: true,
      nextSequence: existingData.sequenceNumber || 0,
      prevHash: existingData.prevHash || GENESIS_HASH,
    };
  }

  const headData = headSnap.exists
    ? (headSnap.data() as { sequenceNumber?: number; lastHash?: string })
    : null;
  const currentSeq = typeof headData?.sequenceNumber === 'number' ? headData.sequenceNumber : 0;
  const prevHash = typeof headData?.lastHash === 'string' ? headData.lastHash : GENESIS_HASH;

  return {
    eventId,
    duplicate: false,
    nextSequence: currentSeq + 1,
    prevHash,
  };
}

/**
 * Must be called during the WRITE phase of the same Firestore transaction.
 */
export function commitAuditTxWrite(
  tx: Transaction,
  ctx: AuditTxContext,
  input: AuditEventInput
): { eventId: string; sequenceNumber: number; entryHash: string; checkpointMac: string } {
  if (ctx.duplicate) {
    return {
      eventId: ctx.eventId,
      sequenceNumber: ctx.nextSequence,
      entryHash: '',
      checkpointMac: '',
    };
  }

  const occurredAtIso = new Date().toISOString();
  const normalizedDocName = input.documentName.slice(0, 255);
  const normalizedTargetEmail = input.targetEmail ? input.targetEmail.slice(0, 254) : '';
  const normalizedPermission = input.permission || 'NONE';
  const normalizedDetails = input.details.slice(0, 500);

  const entryHash = computeEntryHash({
    sequenceNumber: ctx.nextSequence,
    prevHash: ctx.prevHash,
    eventId: ctx.eventId,
    actorUid: input.actorUid,
    actorEmail: input.actorEmail,
    ownerId: input.ownerId,
    action: input.action,
    documentId: input.documentId,
    targetEmail: normalizedTargetEmail,
    permission: normalizedPermission,
    result: input.result,
    details: normalizedDetails,
    occurredAtIso,
  });

  const checkpointMac = computeCheckpointMac(ctx.nextSequence, entryHash);
  const logRef = adminDb.collection('auditLogs').doc(ctx.eventId);
  const chainHeadRef = adminDb.collection('auditChain').doc('head');
  const checkpointRef = adminDb
    .collection('auditCheckpoints')
    .doc(`seq_${String(ctx.nextSequence).padStart(12, '0')}`);

  tx.set(logRef, {
    id: ctx.eventId,
    actorUid: input.actorUid,
    actorEmail: input.actorEmail,
    ownerId: input.ownerId,
    action: input.action,
    documentId: input.documentId,
    documentName: normalizedDocName,
    targetEmail: normalizedTargetEmail,
    permission: normalizedPermission,
    result: input.result,
    details: normalizedDetails,
    sequenceNumber: ctx.nextSequence,
    prevHash: ctx.prevHash,
    entryHash,
    checkpointMac,
    occurredAtIso,
    timestamp: FieldValue.serverTimestamp(),
  });

  tx.set(checkpointRef, {
    sequenceNumber: ctx.nextSequence,
    eventId: ctx.eventId,
    entryHash,
    checkpointMac,
    anchoredAt: FieldValue.serverTimestamp(),
  });

  tx.set(chainHeadRef, {
    sequenceNumber: ctx.nextSequence,
    lastEventId: ctx.eventId,
    lastHash: entryHash,
    lastCheckpointMac: checkpointMac,
    updatedAt: FieldValue.serverTimestamp(),
  });

  return {
    eventId: ctx.eventId,
    sequenceNumber: ctx.nextSequence,
    entryHash,
    checkpointMac,
  };
}

/**
 * Standalone transaction-safe audit event recorder for read/access/login/denied events.
 */
export async function recordAuditEvent(input: AuditEventInput): Promise<{
  eventId: string;
  sequenceNumber: number;
  duplicate: boolean;
}> {
  return adminDb.runTransaction(async (tx) => {
    const ctx = await readAuditTxContext(tx, input.idempotencyKey);
    if (ctx.duplicate) {
      return {
        eventId: ctx.eventId,
        sequenceNumber: ctx.nextSequence,
        duplicate: true,
      };
    }
    const written = commitAuditTxWrite(tx, ctx, input);
    return {
      eventId: written.eventId,
      sequenceNumber: written.sequenceNumber,
      duplicate: false,
    };
  });
}
