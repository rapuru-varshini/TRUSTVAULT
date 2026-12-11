import { cert, getApp, getApps, initializeApp, type ServiceAccount } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { getFirestore } from 'firebase-admin/firestore';
import { defineSecret } from 'firebase-functions/params';
import { ApiError } from '../utils/errors';

const DEFAULT_PROJECT_ID = 'gen-lang-client-0177273380';
const DEFAULT_DATABASE_ID = 'ai-studio-f31c96ed-9931-4645-b0f3-c04ced823f86';

const projectId =
  process.env.GCLOUD_PROJECT ||
  process.env.FIREBASE_PROJECT_ID ||
  DEFAULT_PROJECT_ID;

function parseServiceAccountFromEnv(): ServiceAccount | null {
  const raw = process.env.FIREBASE_SERVICE_ACCOUNT;
  if (!raw || !raw.trim()) {
    return null;
  }
  try {
    const parsed = JSON.parse(raw) as ServiceAccount & { project_id?: string };
    return parsed;
  } catch {
    throw new Error('FIREBASE_SERVICE_ACCOUNT environment variable is not valid JSON.');
  }
}

const serviceAccount = parseServiceAccountFromEnv();

const app = getApps().length
  ? getApp()
  : serviceAccount
  ? initializeApp({
      credential: cert(serviceAccount),
      projectId:
        (serviceAccount as ServiceAccount & { project_id?: string }).project_id || projectId,
    })
  : initializeApp({
      projectId,
    });

const configuredDatabaseId =
  process.env.FIRESTORE_DATABASE_ID ||
  (process.env.FIRESTORE_EMULATOR_HOST ? '(default)' : DEFAULT_DATABASE_ID);

export const adminAuth = getAuth(app);
export const adminDb =
  configuredDatabaseId && configuredDatabaseId !== '(default)'
    ? getFirestore(app, configuredDatabaseId)
    : getFirestore(app);

// Configurable upload and session security bounds
const parsedMaxUploadBytes = Number.parseInt(
  process.env.MAX_UPLOAD_SIZE_BYTES || String(25 * 1024 * 1024),
  10
);
export const MAX_UPLOAD_SIZE_BYTES =
  Number.isFinite(parsedMaxUploadBytes) && parsedMaxUploadBytes > 0
    ? parsedMaxUploadBytes
    : 25 * 1024 * 1024; // Default 25 MB

const parsedSessionTtlMs = Number.parseInt(
  process.env.UPLOAD_SESSION_TTL_MS || String(5 * 60 * 1000),
  10
);
export const UPLOAD_SESSION_TTL_MS =
  Number.isFinite(parsedSessionTtlMs) && parsedSessionTtlMs > 0
    ? parsedSessionTtlMs
    : 5 * 60 * 1000; // Default 5 minutes

export const ALLOWED_MIME_TYPES = new Set<string>([
  'application/pdf',
  'text/plain',
  'text/csv',
  'application/json',
  'application/msword',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/vnd.ms-excel',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  'image/png',
  'image/jpeg',
  'image/webp',
]);

// Firebase Secret Manager bindings for audit signing and private Supabase Storage
export const auditHmacSecret = defineSecret('AUDIT_HMAC_SECRET');
export const supabaseServiceRoleKey = defineSecret('SUPABASE_SERVICE_ROLE_KEY');
export const MIN_AUDIT_HMAC_SECRET_LENGTH = 32;

const DISALLOWED_PLACEHOLDER_SECRETS = new Set([
  'my_audit_hmac_secret',
  'changeme',
  'replace_me',
  'secret',
  'default',
]);

export function validateAuditHmacSecretValue(candidate: string | undefined): string {
  const trimmed = typeof candidate === 'string' ? candidate.trim() : '';
  if (
    !trimmed ||
    trimmed.length < MIN_AUDIT_HMAC_SECRET_LENGTH ||
    DISALLOWED_PLACEHOLDER_SECRETS.has(trimmed.toLowerCase())
  ) {
    throw new ApiError(
      500,
      'AUDIT_SECRET_MISCONFIGURED',
      'Audit HMAC signing secret is missing or does not satisfy security requirements.'
    );
  }
  return trimmed;
}

/**
 * Resolves AUDIT_HMAC_SECRET from Firebase Secret Manager / process.env.
 * Always fails closed if missing or weak; never falls back to an ephemeral in-memory key.
 */
export function getAuditHmacSecret(): string {
  const envSecret = process.env.AUDIT_HMAC_SECRET;
  if (envSecret !== undefined) {
    return validateAuditHmacSecretValue(envSecret);
  }

  let paramSecret: string | undefined;
  try {
    paramSecret = auditHmacSecret.value();
  } catch {
    paramSecret = undefined;
  }
  return validateAuditHmacSecretValue(paramSecret);
}
