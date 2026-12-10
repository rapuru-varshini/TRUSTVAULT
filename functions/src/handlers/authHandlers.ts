import crypto from 'node:crypto';
import type { Response } from 'express';
import type { Request } from 'firebase-functions/v2/https';
import { authenticateRequest } from '../middleware/auth';
import { recordAuditEvent } from '../services/auditService';
import { validateId } from '../utils/validation';

/**
 * POST /recordLoginAudit
 * Records an idempotent, server-timestamped LOGIN audit event derived strictly from the verified
 * Firebase ID token (UID, email, and auth_time). Any client-supplied UID or timestamp is ignored.
 *
 * DEDUPLICATION DESIGN:
 * - Unauthenticated callers are always rejected (HTTP 401) by verifyIdToken(token, true).
 * - To distinguish retries of the SAME sign-in from two separate sign-ins occurring within the
 *   same Unix second (decoded.auth_time has 1-second resolution), idempotency binds to the verified
 *   UID + auth_time + either the validated per-sign-in loginAttemptId or a SHA-256 digest of the
 *   verified Bearer ID token.
 *
 * ARCHITECTURE & FAILED LOGIN LIMITATION:
 * - Firebase client signInWithEmailAndPassword completes directly against Identity Platform before an
 *   ID token exists, so this audit endpoint executes post-authentication and cannot intercept failed
 *   passwords or block token issuance itself.
 * - Failed login attempts never receive an ID token and cannot be trusted from unauthenticated client
 *   calls; production visibility into failed password attempts requires enabling Google Cloud Audit
 *   Logs / Identity Platform activity logging on identitytoolkit.googleapis.com.
 */
export async function handleRecordLoginAudit(req: Request, res: Response): Promise<void> {
  const actor = await authenticateRequest(req, { allowUnverifiedEmail: true });

  const body = (req.body || {}) as Record<string, unknown>;
  const rawAttemptId = body.loginAttemptId;

  let discriminator: string;
  if (rawAttemptId !== undefined && rawAttemptId !== null && rawAttemptId !== '') {
    const validAttemptId = validateId(rawAttemptId, 'loginAttemptId');
    discriminator = `attempt:${validAttemptId}`;
  } else {
    const rawToken = String(req.headers.authorization || '').slice('Bearer '.length).trim();
    const tokenDigest = crypto.createHash('sha256').update(rawToken).digest('hex').slice(0, 24);
    discriminator = `token:${tokenDigest}`;
  }

  const idempotencyKey = `login:${actor.uid}:${actor.authTime}:${discriminator}`;

  const auditResult = await recordAuditEvent({
    actorUid: actor.uid,
    actorEmail: actor.email,
    ownerId: actor.uid,
    action: 'LOGIN',
    documentId: 'auth_session',
    documentName: 'Authentication Session',
    permission: 'NONE',
    result: 'SUCCESS',
    details: actor.emailVerified
      ? `Authenticated sign-in verified for ${actor.email}.`
      : `Authenticated sign-in recorded for ${actor.email} (email verification pending).`,
    idempotencyKey,
  });

  res.status(200).json({
    ok: true,
    auditEventId: auditResult.eventId,
    sequenceNumber: auditResult.sequenceNumber,
    duplicate: auditResult.duplicate,
    authTime: actor.authTime,
  });
}
