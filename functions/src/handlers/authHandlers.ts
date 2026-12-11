import crypto from 'node:crypto';
import type { Response } from 'express';
import type { Request } from 'firebase-functions/v2/https';
import { adminAuth } from '../config/firebase';
import { authenticateRequest, SESSION_COOKIE_NAME } from '../middleware/auth';
import {
  assertValidCsrfToken,
  createCsrfToken,
} from '../middleware/sessionSecurity';
import { recordAuditEvent } from '../services/auditService';
import { validateId } from '../utils/validation';
import { ApiError } from '../utils/errors';

const AUTH_SESSION_TTL_MS = 5 * 24 * 60 * 60 * 1000;
const AUTH_SESSION_MAX_AGE_SECONDS = Math.floor(AUTH_SESSION_TTL_MS / 1000);

function isSecureRequest(req: Request): boolean {
  const forwardedProto = String(req.headers['x-forwarded-proto'] || '')
    .split(',')[0]
    .trim()
    .toLowerCase();

  return req.secure || forwardedProto === 'https';
}

function getSessionCookie(req: Request): string | null {
  const cookieHeader = req.headers.cookie;
  if (typeof cookieHeader !== 'string') return null;

  for (const part of cookieHeader.split(';')) {
    const separator = part.indexOf('=');
    if (separator < 0) continue;

    if (part.slice(0, separator).trim() === SESSION_COOKIE_NAME) {
      return part.slice(separator + 1).trim() || null;
    }
  }

  return null;
}

function assertAllowedBrowserOrigin(req: Request): void {
  const origin = req.headers.origin;

  if (typeof origin !== 'string' || !origin) {
    throw new ApiError(403, 'ORIGIN_REQUIRED', 'A valid browser origin is required.');
  }

  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    throw new ApiError(403, 'ORIGIN_FORBIDDEN', 'Request origin is not permitted.');
  }

  const hostname = parsed.hostname;
  const isLocal =
    (hostname === 'localhost' || hostname === '127.0.0.1') &&
    parsed.protocol === 'http:';

  const projectId =
    process.env.GCLOUD_PROJECT ||
    process.env.FIREBASE_PROJECT_ID ||
    'gen-lang-client-0177273380';

  const allowed = new Set<string>([
    `https://${projectId}.web.app`,
    `https://${projectId}.firebaseapp.com`,
  ]);

  for (const raw of [
    process.env.APP_URL,
    process.env.ALLOWED_ORIGINS,
    process.env.RENDER_EXTERNAL_URL,
  ]) {
    if (!raw) continue;
    for (const item of raw.split(',')) {
      try {
        allowed.add(new URL(item.trim()).origin);
      } catch {
        // Ignore malformed configuration entries.
      }
    }
  }

  const isConfigured = allowed.has(parsed.origin);
  const isVercelPreview =
    process.env.ALLOW_VERCEL_PREVIEWS === 'true' &&
    hostname.endsWith('.vercel.app') &&
    parsed.protocol === 'https:';

  if (!isLocal && !isConfigured && !isVercelPreview) {
    throw new ApiError(403, 'ORIGIN_FORBIDDEN', 'Request origin is not permitted.');
  }
}

/**
 * POST /sessionLogin
 * Exchanges a verified Firebase ID token for a server-verified HttpOnly session cookie.
 */
export async function handleSessionLogin(req: Request, res: Response): Promise<void> {
  assertAllowedBrowserOrigin(req);

  const body = (req.body || {}) as Record<string, unknown>;
  const idToken = body.idToken;

  if (typeof idToken !== 'string' || !idToken.trim()) {
    throw new ApiError(400, 'ID_TOKEN_REQUIRED', 'A Firebase ID token is required.');
  }

  let decoded;
  try {
    decoded = await adminAuth.verifyIdToken(idToken, true);
  } catch {
    throw new ApiError(401, 'INVALID_ID_TOKEN', 'The Firebase sign-in token is invalid or expired.');
  }

  if (!decoded.uid || !decoded.email) {
    throw new ApiError(401, 'INVALID_ID_TOKEN', 'The Firebase token has no valid user identity.');
  }

  if (decoded.email_verified !== true) {
    throw new ApiError(
      403,
      'EMAIL_NOT_VERIFIED',
      'Verify your email address before opening your vault.'
    );
  }

  const sessionCookie = await adminAuth.createSessionCookie(idToken, {
    expiresIn: AUTH_SESSION_TTL_MS,
  });

  const secure = isSecureRequest(req);
  res.cookie(SESSION_COOKIE_NAME, sessionCookie, {
    httpOnly: true,
    secure,
    sameSite: 'lax',
    path: '/',
    maxAge: AUTH_SESSION_TTL_MS,
  });

  res.setHeader('Cache-Control', 'no-store');
  res.status(200).json({
    ok: true,
    csrfToken: createCsrfToken(sessionCookie),
    expiresIn: AUTH_SESSION_MAX_AGE_SECONDS,
  });
}

/**
 * GET /sessionStatus
 * Verifies the HttpOnly cookie and returns safe session metadata and a CSRF token.
 */
export async function handleSessionStatus(req: Request, res: Response): Promise<void> {
  const actor = await authenticateRequest(req);

  const sessionCookie = getSessionCookie(req);
  if (!sessionCookie) {
    throw new ApiError(401, 'UNAUTHENTICATED', 'A valid authentication session is required.');
  }

  res.setHeader('Cache-Control', 'no-store');
  res.status(200).json({
    ok: true,
    user: {
      uid: actor.uid,
      email: actor.email,
      name: actor.name,
      emailVerified: actor.emailVerified,
      isAdmin: actor.isAdmin,
    },
    csrfToken: createCsrfToken(sessionCookie),
  });
}

/**
 * POST /sessionLogout
 * Clears the current browser's session cookie after CSRF validation.
 */
export async function handleSessionLogout(req: Request, res: Response): Promise<void> {
  assertAllowedBrowserOrigin(req);

  const sessionCookie = getSessionCookie(req);
  if (sessionCookie) {
    assertValidCsrfToken(req, sessionCookie);
  }

  res.clearCookie(SESSION_COOKIE_NAME, {
    httpOnly: true,
    secure: isSecureRequest(req),
    sameSite: 'lax',
    path: '/',
  });

  res.setHeader('Cache-Control', 'no-store');
  res.status(200).json({ ok: true });
}

/**
 * POST /recordLoginAudit
 * Records an idempotent, server-timestamped LOGIN audit event from the verified session.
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
    const sessionCookie = getSessionCookie(req) || '';
    const cookieDigest = crypto
      .createHash('sha256')
      .update(sessionCookie)
      .digest('hex')
      .slice(0, 24);
    discriminator = `session:${cookieDigest}`;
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
