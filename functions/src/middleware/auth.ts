import type { Request } from 'firebase-functions/v2/https';
import { adminAuth, adminDb } from '../config/firebase';
import { ApiError, classifyFirebaseAdminError } from '../utils/errors';
import { assertValidCsrfToken } from './sessionSecurity';

export const SESSION_COOKIE_NAME = 'tv_session';

export interface AuthenticatedActor {
  uid: string;
  email: string;
  name: string;
  emailVerified: boolean;
  isAdmin: boolean;
  authTime: number;
}

export interface AuthenticateOptions {
  allowUnverifiedEmail?: boolean;
}

function getSessionCookie(req: Request): string | null {
  const cookieHeader = req.headers.cookie;
  if (typeof cookieHeader !== 'string') return null;

  for (const part of cookieHeader.split(';')) {
    const separator = part.indexOf('=');
    if (separator < 0) continue;

    const name = part.slice(0, separator).trim();
    if (name !== SESSION_COOKIE_NAME) continue;

    const value = part.slice(separator + 1).trim();
    return value || null;
  }

  return null;
}

export async function authenticateRequest(
  req: Request,
  options: AuthenticateOptions = {}
): Promise<AuthenticatedActor> {
  const sessionCookie = getSessionCookie(req);

  if (!sessionCookie) {
    throw new ApiError(
      401,
      'UNAUTHENTICATED',
      'A valid authentication session is required.'
    );
  }

  if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method.toUpperCase())) {
    assertValidCsrfToken(req, sessionCookie);
  }

  let decoded;
  try {
    decoded = await adminAuth.verifySessionCookie(sessionCookie, true);
  } catch (error: unknown) {
    const code =
      typeof error === 'object' && error !== null && 'code' in error
        ? String((error as { code: unknown }).code)
        : '';

    if (code === 'auth/session-cookie-revoked') {
      throw new ApiError(401, 'SESSION_REVOKED', 'Your authentication session has been revoked.');
    }

    if (code === 'auth/session-cookie-expired') {
      throw new ApiError(401, 'SESSION_EXPIRED', 'Your authentication session has expired.');
    }

    const adminBackendError = classifyFirebaseAdminError(error);
    if (adminBackendError) {
      console.error('Firebase Admin session verification failure:', {
        code: code || undefined,
        message: error instanceof Error ? error.message : String(error),
      });
      throw adminBackendError;
    }

    throw new ApiError(401, 'INVALID_SESSION', 'Invalid or expired authentication session.');
  }

  if (!decoded.uid || !decoded.email) {
    throw new ApiError(401, 'UNAUTHENTICATED', 'Session does not carry a valid user identity.');
  }

  const emailVerified = decoded.email_verified === true;
  if (!emailVerified && !options.allowUnverifiedEmail) {
    throw new ApiError(
      403,
      'EMAIL_NOT_VERIFIED',
      'Email verification is required before performing vault operations.'
    );
  }

  let adminSnap;
  try {
    adminSnap = await adminDb.collection('admins').doc(decoded.uid).get();
  } catch (error: unknown) {
    const adminBackendError = classifyFirebaseAdminError(error);
    if (adminBackendError) {
      console.error('Firebase Admin Firestore role lookup failure:', {
        uid: decoded.uid,
        message: error instanceof Error ? error.message : String(error),
      });
      throw adminBackendError;
    }
    throw error;
  }

  const isAdmin = adminSnap.exists && adminSnap.data()?.active === true;

  const displayName =
    typeof decoded.name === 'string' && decoded.name.trim()
      ? decoded.name.trim().slice(0, 120)
      : decoded.email.split('@')[0];

  const authTime =
    typeof decoded.auth_time === 'number' && Number.isFinite(decoded.auth_time)
      ? decoded.auth_time
      : Math.floor(Date.now() / 1000);

  return {
    uid: decoded.uid,
    email: decoded.email.toLowerCase(),
    name: displayName,
    emailVerified,
    isAdmin,
    authTime,
  };
}

export function assertOwnerOrAdmin(
  ownerId: string,
  actor: AuthenticatedActor,
  nonDisclosingNotFound = false
): void {
  if (ownerId !== actor.uid && !actor.isAdmin) {
    if (nonDisclosingNotFound) {
      throw new ApiError(404, 'DOCUMENT_NOT_FOUND', 'Document not found or inaccessible.');
    }
    throw new ApiError(
      403,
      'FORBIDDEN',
      'You do not have permission to perform this operation on the requested resource.'
    );
  }
}
