import type { Request } from 'firebase-functions/v2/https';
import { adminAuth, adminDb } from '../config/firebase';
import { ApiError, classifyFirebaseAdminError } from '../utils/errors';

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

export async function authenticateRequest(
  req: Request,
  options: AuthenticateOptions = {}
): Promise<AuthenticatedActor> {
  const authHeader = req.headers.authorization;
  if (!authHeader || typeof authHeader !== 'string' || !authHeader.startsWith('Bearer ')) {
    throw new ApiError(401, 'UNAUTHENTICATED', 'Missing or malformed Authorization Bearer token.');
  }

  const token = authHeader.slice('Bearer '.length).trim();
  if (!token) {
    throw new ApiError(401, 'UNAUTHENTICATED', 'Authorization token is empty.');
  }

  let decoded;
  try {
    decoded = await adminAuth.verifyIdToken(token, true);
  } catch (error: unknown) {
    const code =
      typeof error === 'object' && error !== null && 'code' in error
        ? String((error as { code: unknown }).code)
        : '';
    if (code === 'auth/id-token-revoked') {
      throw new ApiError(401, 'TOKEN_REVOKED', 'Authentication token has been revoked.');
    }

    const adminBackendError = classifyFirebaseAdminError(error);
    if (adminBackendError) {
      console.error('Firebase Admin Auth backend verification failure:', {
        code: code || undefined,
        message: error instanceof Error ? error.message : String(error),
      });
      throw adminBackendError;
    }

    throw new ApiError(401, 'INVALID_TOKEN', 'Invalid or expired Firebase ID token.');
  }

  if (!decoded.uid || !decoded.email) {
    throw new ApiError(401, 'UNAUTHENTICATED', 'Token does not carry a valid user identity.');
  }

  const emailVerified = decoded.email_verified === true;
  if (!emailVerified && !options.allowUnverifiedEmail) {
    throw new ApiError(
      403,
      'EMAIL_NOT_VERIFIED',
      'Email verification is required before performing vault operations.'
    );
  }

  // Admin status is resolved strictly from trusted server-side Firestore admins/{uid} document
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
