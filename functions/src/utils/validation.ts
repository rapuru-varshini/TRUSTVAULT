import { ALLOWED_MIME_TYPES, MAX_UPLOAD_SIZE_BYTES } from '../config/firebase';
import { ApiError } from './errors';

const VALID_ID_REGEX = /^[a-zA-Z0-9_-]{1,128}$/;
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export type PermissionLevel = 'VIEW' | 'DOWNLOAD';

export function validateId(value: unknown, fieldName: string): string {
  if (typeof value !== 'string' || !VALID_ID_REGEX.test(value.trim())) {
    throw new ApiError(400, 'INVALID_ID', `Invalid ${fieldName}.`);
  }
  return value.trim();
}

export function validateFileName(value: unknown): string {
  if (typeof value !== 'string') {
    throw new ApiError(400, 'INVALID_FILE_NAME', 'File name must be a string.');
  }
  const trimmed = value.trim();
  if (trimmed.length < 1 || trimmed.length > 255) {
    throw new ApiError(
      400,
      'INVALID_FILE_NAME',
      'File name must be between 1 and 255 characters.'
    );
  }
  if (trimmed.includes('..') || trimmed.includes('/') || trimmed.includes('\\') || trimmed.includes('\0')) {
    throw new ApiError(
      400,
      'INVALID_FILE_NAME',
      'File name contains prohibited path characters.'
    );
  }
  return trimmed;
}

export function sanitizeStorageFileName(fileName: string): string {
  const sanitized = fileName.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 120);
  return sanitized || 'document';
}

export function validateMimeType(value: unknown): string {
  if (typeof value !== 'string') {
    throw new ApiError(400, 'INVALID_MIME_TYPE', 'MIME type must be a string.');
  }
  const normalized = value.split(';')[0].trim().toLowerCase();
  if (!normalized || normalized.length > 128) {
    throw new ApiError(400, 'INVALID_MIME_TYPE', 'Invalid MIME type format.');
  }
  if (!ALLOWED_MIME_TYPES.has(normalized)) {
    throw new ApiError(
      400,
      'UNSUPPORTED_MIME_TYPE',
      `File type "${normalized}" is not permitted by TrustVault security policy.`
    );
  }
  return normalized;
}

export function validateFileSize(value: unknown): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value <= 0) {
    throw new ApiError(
      400,
      'INVALID_FILE_SIZE',
      'File size must be a positive integer in bytes.'
    );
  }
  if (value > MAX_UPLOAD_SIZE_BYTES) {
    throw new ApiError(
      413,
      'FILE_TOO_LARGE',
      `File size exceeds the maximum allowed limit of ${MAX_UPLOAD_SIZE_BYTES} bytes.`
    );
  }
  return value;
}

export function validateEmail(value: unknown): string {
  if (typeof value !== 'string') {
    throw new ApiError(400, 'INVALID_EMAIL', 'Email address must be a string.');
  }
  const normalized = value.trim().toLowerCase();
  if (normalized.length < 3 || normalized.length > 254 || !EMAIL_REGEX.test(normalized)) {
    throw new ApiError(400, 'INVALID_EMAIL', 'Enter a valid email address.');
  }
  return normalized;
}

export function validatePermission(value: unknown): PermissionLevel {
  if (value !== 'VIEW' && value !== 'DOWNLOAD') {
    throw new ApiError(
      400,
      'INVALID_PERMISSION',
      'Permission must be either VIEW or DOWNLOAD.'
    );
  }
  return value;
}

const PE_EXE_MAGIC = Buffer.from([0x4d, 0x5a]); // MZ
const ELF_MAGIC = Buffer.from([0x7f, 0x45, 0x4c, 0x46]); // \x7fELF
const PDF_MAGIC = Buffer.from('%PDF-', 'ascii');
const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const JPEG_MAGIC = Buffer.from([0xff, 0xd8, 0xff]);
const ZIP_MAGIC = Buffer.from([0x50, 0x4b, 0x03, 0x04]);
const ZIP_EMPTY_MAGIC = Buffer.from([0x50, 0x4b, 0x05, 0x06]);
const OLE2_MAGIC = Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);

/**
 * Verifies uploaded payload bytes match the declared MIME type and do not disguise
 * executables or active HTML/script payloads as safe document formats.
 */
export function validateFileSignature(payload: Buffer, expectedMimeType: string): void {
  if (payload.byteLength === 0) {
    throw new ApiError(400, 'EMPTY_PAYLOAD', 'Uploaded file payload cannot be empty.');
  }

  if (
    (payload.byteLength >= 2 && payload.subarray(0, 2).equals(PE_EXE_MAGIC)) ||
    (payload.byteLength >= 4 && payload.subarray(0, 4).equals(ELF_MAGIC))
  ) {
    throw new ApiError(
      400,
      'INVALID_FILE_CONTENT',
      'Executable binary payloads are not permitted.'
    );
  }

  switch (expectedMimeType) {
    case 'application/pdf': {
      if (payload.byteLength < PDF_MAGIC.length || !payload.subarray(0, 5).equals(PDF_MAGIC)) {
        throw new ApiError(
          400,
          'INVALID_FILE_CONTENT',
          'Uploaded bytes do not match a valid PDF document signature.'
        );
      }
      return;
    }
    case 'image/png': {
      if (payload.byteLength < PNG_MAGIC.length || !payload.subarray(0, 8).equals(PNG_MAGIC)) {
        throw new ApiError(
          400,
          'INVALID_FILE_CONTENT',
          'Uploaded bytes do not match a valid PNG image signature.'
        );
      }
      return;
    }
    case 'image/jpeg': {
      if (payload.byteLength < JPEG_MAGIC.length || !payload.subarray(0, 3).equals(JPEG_MAGIC)) {
        throw new ApiError(
          400,
          'INVALID_FILE_CONTENT',
          'Uploaded bytes do not match a valid JPEG image signature.'
        );
      }
      return;
    }
    case 'image/webp': {
      const isWebp =
        payload.byteLength >= 12 &&
        payload.subarray(0, 4).toString('ascii') === 'RIFF' &&
        payload.subarray(8, 12).toString('ascii') === 'WEBP';
      if (!isWebp) {
        throw new ApiError(
          400,
          'INVALID_FILE_CONTENT',
          'Uploaded bytes do not match a valid WebP image signature.'
        );
      }
      return;
    }
    case 'application/vnd.openxmlformats-officedocument.wordprocessingml.document':
    case 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet': {
      const isZip =
        payload.byteLength >= 4 &&
        (payload.subarray(0, 4).equals(ZIP_MAGIC) || payload.subarray(0, 4).equals(ZIP_EMPTY_MAGIC));
      if (!isZip) {
        throw new ApiError(
          400,
          'INVALID_FILE_CONTENT',
          'Uploaded bytes do not match a valid Office Open XML archive signature.'
        );
      }
      return;
    }
    case 'application/msword':
    case 'application/vnd.ms-excel': {
      const isOle2 = payload.byteLength >= 8 && payload.subarray(0, 8).equals(OLE2_MAGIC);
      if (!isOle2) {
        throw new ApiError(
          400,
          'INVALID_FILE_CONTENT',
          'Uploaded bytes do not match a valid legacy Office document signature.'
        );
      }
      return;
    }
    case 'application/json': {
      if (payload.includes(0x00)) {
        throw new ApiError(400, 'INVALID_FILE_CONTENT', 'JSON payload contains invalid binary bytes.');
      }
      try {
        const decoded = new TextDecoder('utf-8', { fatal: true }).decode(payload);
        JSON.parse(decoded);
      } catch {
        throw new ApiError(400, 'INVALID_FILE_CONTENT', 'Uploaded bytes are not valid UTF-8 JSON.');
      }
      return;
    }
    case 'text/plain':
    case 'text/csv': {
      if (payload.includes(0x00)) {
        throw new ApiError(
          400,
          'INVALID_FILE_CONTENT',
          'Text upload contains binary null bytes and was rejected.'
        );
      }
      try {
        new TextDecoder('utf-8', { fatal: true }).decode(payload);
      } catch {
        throw new ApiError(
          400,
          'INVALID_FILE_CONTENT',
          'Text upload must be valid UTF-8 encoded text.'
        );
      }
      return;
    }
    default:
      return;
  }
}
