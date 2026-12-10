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
