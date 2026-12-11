import cors from 'cors';
import type { Response } from 'express';
import type { Request } from 'firebase-functions/v2/https';

export type HttpStatusCode = 200 | 201 | 400 | 401 | 403 | 404 | 409 | 413 | 500;

export class ApiError extends Error {
  public readonly statusCode: HttpStatusCode;
  public readonly code: string;

  constructor(statusCode: HttpStatusCode, code: string, message: string) {
    super(message);
    this.name = 'ApiError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

export function classifyFirebaseAdminError(error: unknown): ApiError | null {
  if (!error || typeof error !== 'object') {
    return null;
  }

  const errObj = error as {
    code?: unknown;
    message?: unknown;
    details?: unknown;
  };
  const codeStr = errObj.code !== undefined && errObj.code !== null ? String(errObj.code) : '';
  const codeLower = codeStr.toLowerCase();
  const messageStr = typeof errObj.message === 'string' ? errObj.message : '';
  const detailsStr = typeof errObj.details === 'string' ? errObj.details : '';
  const combined = `${messageStr} ${detailsStr}`;

  const isIamPermissionError =
    errObj.code === 7 ||
    codeLower === '7' ||
    codeLower === 'permission-denied' ||
    codeLower === 'permission_denied' ||
    codeLower === 'auth/insufficient-permission' ||
    /\bPERMISSION_DENIED\b/i.test(combined) ||
    /Missing or insufficient permissions/i.test(combined);

  if (isIamPermissionError) {
    return new ApiError(
      500,
      'FIREBASE_ADMIN_PERMISSION_DENIED',
      'Backend Firebase Admin SDK lacks IAM permissions to access Firestore or Auth on this project.'
    );
  }

  const isBackendAuthConfigError =
    errObj.code === 16 ||
    codeLower === 'unauthenticated' ||
    codeLower === 'auth/internal-error' ||
    codeLower === 'auth/project-not-found' ||
    codeLower === 'app/invalid-credential' ||
    /identitytoolkit\.googleapis\.com/i.test(combined) ||
    /Could not load the default credentials/i.test(combined);

  if (isBackendAuthConfigError) {
    return new ApiError(
      500,
      'AUTH_BACKEND_MISCONFIGURED',
      'Firebase Admin authentication backend is not configured or lacks project API/IAM access.'
    );
  }

  return null;
}

export function sendErrorResponse(res: Response, error: unknown): void {
  if (res.headersSent) {
    return;
  }

  if (error instanceof ApiError) {
    res.status(error.statusCode).json({
      error: {
        code: error.code,
        message: error.message,
      },
    });
    return;
  }

  const classified = classifyFirebaseAdminError(error);
  if (classified) {
    const errSummary =
      error && typeof error === 'object'
        ? {
            code: (error as { code?: unknown }).code,
            message: error instanceof Error ? error.message : String(error),
          }
        : { message: String(error) };
    console.error('TrustVault Firebase Admin backend error:', errSummary);
    res.status(classified.statusCode).json({
      error: {
        code: classified.code,
        message: classified.message,
      },
    });
    return;
  }

  // Log unexpected server error internally without exposing stack traces or DB internals to clients
  console.error('Unhandled TrustVault backend error:', error);
  res.status(500).json({
    error: {
      code: 'INTERNAL_ERROR',
      message: 'An unexpected server error occurred. Please try again later.',
    },
  });
}

function getAllowedConfiguredOrigins(): Set<string> {
  const allowed = new Set<string>();
  const projectId =
    process.env.GCLOUD_PROJECT ||
    process.env.FIREBASE_PROJECT_ID ||
    'gen-lang-client-0177273380';
  allowed.add(`https://${projectId}.web.app`);
  allowed.add(`https://${projectId}.firebaseapp.com`);

  const rawLists = [
    process.env.APP_URL,
    process.env.ALLOWED_ORIGINS,
    process.env.RENDER_EXTERNAL_URL,
  ];
  for (const raw of rawLists) {
    if (!raw) continue;
    for (const candidate of raw.split(',')) {
      const trimmed = candidate.trim();
      if (!trimmed) continue;
      try {
        allowed.add(new URL(trimmed).origin);
      } catch {
        // Ignore malformed configured origin entries
      }
    }
  }
  return allowed;
}

function isAllowedOrigin(origin: string | undefined): boolean {
  if (!origin) return true; // Non-browser / server-to-server / emulator curl calls
  try {
    const parsed = new URL(origin);
    if (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1') {
      return true;
    }
    if (parsed.protocol !== 'https:') {
      return false;
    }

    const configuredOrigins = getAllowedConfiguredOrigins();
    if (configuredOrigins.has(parsed.origin)) {
      return true;
    }

    if (
      process.env.ALLOW_VERCEL_PREVIEWS === 'true' &&
      parsed.hostname.endsWith('.vercel.app')
    ) {
      return true;
    }

    return false;
  } catch {
    return false;
  }
}

export function applySecurityHeaders(req: Request, res: Response): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('X-DNS-Prefetch-Control', 'off');
  const forwardedProto = String(req.headers['x-forwarded-proto'] || '').toLowerCase();
  if (req.secure || forwardedProto === 'https') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
}

const corsMiddleware = cors({
  origin(origin, callback) {
    if (isAllowedOrigin(origin)) {
      callback(null, true);
    } else {
      callback(new ApiError(403, 'ORIGIN_FORBIDDEN', 'Request origin is not permitted.'));
    }
  },
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: [
    'Authorization',
    'Content-Type',
    'X-Upload-Session-Id',
    'X-Upload-Token',
    'X-CSRF-Token',
  ],
  exposedHeaders: ['Content-Disposition', 'Content-Type', 'Content-Length'],
  maxAge: 3600,
});

function runCors(req: Request, res: Response): Promise<void> {
  return new Promise((resolve, reject) => {
    corsMiddleware(req, res, (err) => {
      if (err) {
        reject(err);
      } else {
        resolve();
      }
    });
  });
}

export function withHttpHandler(
  allowedMethods: string[],
  handler: (req: Request, res: Response) => Promise<void>
): (req: Request, res: Response) => Promise<void> {
  return async (req: Request, res: Response): Promise<void> => {
    try {
      applySecurityHeaders(req, res);
      await runCors(req, res);

      if (req.method === 'OPTIONS') {
        res.status(204).send('');
        return;
      }

      if (!allowedMethods.includes(req.method)) {
        throw new ApiError(
          400,
          'METHOD_NOT_ALLOWED',
          `HTTP method ${req.method} is not supported for this endpoint.`
        );
      }

      await handler(req, res);
    } catch (error) {
      sendErrorResponse(res, error);
    }
  };
}
