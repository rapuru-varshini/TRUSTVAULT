import crypto from 'node:crypto';
import { Readable } from 'node:stream';
import { createClient } from '@supabase/supabase-js';
import { supabaseServiceRoleKey } from '../config/firebase';
import type { DeliverableReadableStream } from '../handlers/accessHandlers';
import { ApiError } from '../utils/errors';

export interface SupabaseStorageConfig {
  url: string;
  serviceRoleKey: string;
  bucketName: string;
}

export interface StoredObjectMetadata {
  sizeBytes: number;
  contentType: string;
}

export interface PutPrivateObjectInput {
  key: string;
  body: Buffer;
  contentType: string;
  metadata?: Record<string, string>;
}

export interface PrivateStorageService {
  putObject(input: PutPrivateObjectInput): Promise<void>;
  headObject(key: string): Promise<StoredObjectMetadata | null>;
  getObjectStream(key: string): Promise<DeliverableReadableStream>;
  deleteObject(key: string): Promise<void>;
}

export interface SupabaseStorageErrorLike {
  message?: string;
  name?: string;
  status?: number;
  statusCode?: string | number;
  code?: string;
}

export interface SupabaseObjectInfoLike {
  size?: number;
  contentType?: string;
  metadata?: {
    size?: number;
    contentLength?: number;
    mimetype?: string;
    [key: string]: unknown;
  } | null;
}

export interface SupabaseBucketClientLike {
  upload(
    path: string,
    fileBody: Buffer,
    fileOptions?: {
      cacheControl?: string;
      contentType?: string;
      upsert?: boolean;
      metadata?: Record<string, unknown>;
    }
  ): Promise<{ data: unknown; error: SupabaseStorageErrorLike | null }>;
  info(path: string): Promise<{
    data: SupabaseObjectInfoLike | null;
    error: SupabaseStorageErrorLike | null;
  }>;
  download(path: string): {
    asStream(): Promise<{
      data: ReadableStream<Uint8Array> | DeliverableReadableStream | null;
      error: SupabaseStorageErrorLike | null;
    }>;
  };
  remove(paths: string[]): Promise<{
    data: unknown;
    error: SupabaseStorageErrorLike | null;
  }>;
}

const DISALLOWED_PLACEHOLDERS = new Set([
  'changeme',
  'replace_me',
  'your_supabase_url',
  'your_project_url',
  'https://your-project.supabase.co',
  'https://your-project-ref.supabase.co',
  'your_bucket_name',
  'your_supabase_bucket',
  'your_supabase_storage_bucket',
  'your_service_role_key',
  'your_supabase_service_role_key',
  'service_role_key',
  'anon_key',
  'public_anon_key',
]);

const MIN_SERVICE_ROLE_KEY_LENGTH = 20;

function requireConfigValue(name: string, raw: string | undefined): string {
  const trimmed = typeof raw === 'string' ? raw.trim() : '';
  if (!trimmed || DISALLOWED_PLACEHOLDERS.has(trimmed.toLowerCase())) {
    throw new ApiError(
      500,
      'PRIVATE_STORAGE_MISCONFIGURED',
      `Private storage configuration variable ${name} is missing or invalid.`
    );
  }
  return trimmed;
}

function resolveServiceRoleKeyRaw(env: NodeJS.ProcessEnv): string | undefined {
  if (env.SUPABASE_SERVICE_ROLE_KEY !== undefined) {
    return env.SUPABASE_SERVICE_ROLE_KEY;
  }
  if (env !== process.env) {
    return undefined;
  }
  try {
    return supabaseServiceRoleKey.value();
  } catch {
    return undefined;
  }
}

export function getSupabaseConfigFromEnv(
  env: NodeJS.ProcessEnv = process.env
): SupabaseStorageConfig {
  const rawUrl = requireConfigValue('SUPABASE_URL', env.SUPABASE_URL);
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(rawUrl);
  } catch {
    throw new ApiError(
      500,
      'PRIVATE_STORAGE_MISCONFIGURED',
      'Private storage configuration variable SUPABASE_URL is not a valid URL.'
    );
  }

  const isLocalhost = parsedUrl.hostname === 'localhost' || parsedUrl.hostname === '127.0.0.1';
  if (parsedUrl.protocol !== 'https:' && !(isLocalhost && parsedUrl.protocol === 'http:')) {
    throw new ApiError(
      500,
      'PRIVATE_STORAGE_MISCONFIGURED',
      'Private storage configuration variable SUPABASE_URL must use HTTPS.'
    );
  }

  const bucketName = requireConfigValue('SUPABASE_STORAGE_BUCKET', env.SUPABASE_STORAGE_BUCKET);
  if (!/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(bucketName)) {
    throw new ApiError(
      500,
      'PRIVATE_STORAGE_MISCONFIGURED',
      'Private storage configuration variable SUPABASE_STORAGE_BUCKET has an invalid bucket name.'
    );
  }

  const serviceRoleKey = requireConfigValue(
    'SUPABASE_SERVICE_ROLE_KEY',
    resolveServiceRoleKeyRaw(env)
  );
  if (serviceRoleKey.length < MIN_SERVICE_ROLE_KEY_LENGTH) {
    throw new ApiError(
      500,
      'PRIVATE_STORAGE_MISCONFIGURED',
      'Private storage configuration variable SUPABASE_SERVICE_ROLE_KEY is invalid.'
    );
  }

  const normalizedUrl = `${parsedUrl.origin}${parsedUrl.pathname.replace(/\/+$/, '')}`;
  return {
    url: normalizedUrl,
    serviceRoleKey,
    bucketName,
  };
}

export function createSupabaseStorageBucketClient(
  config: SupabaseStorageConfig
): SupabaseBucketClientLike {
  const client = createClient(config.url, config.serviceRoleKey, {
    auth: {
      persistSession: false,
      autoRefreshToken: false,
      detectSessionInUrl: false,
    },
  });
  return client.storage.from(config.bucketName) as unknown as SupabaseBucketClientLike;
}

function getStructuredErrorInfo(err: unknown): {
  status?: number;
  statusCode?: string;
  code?: string;
} {
  if (!err || typeof err !== 'object') {
    return {};
  }
  const errObj = err as SupabaseStorageErrorLike;
  const status =
    typeof errObj.status === 'number' && Number.isFinite(errObj.status)
      ? errObj.status
      : undefined;
  const statusCode =
    errObj.statusCode !== undefined && errObj.statusCode !== null
      ? String(errObj.statusCode).trim()
      : undefined;
  const code = typeof errObj.code === 'string' ? errObj.code.trim() : undefined;
  return { status, statusCode, code };
}

function isSupabaseNotFoundError(err: unknown): boolean {
  const { status, statusCode, code } = getStructuredErrorInfo(err);
  return (
    code === 'NoSuchKey' ||
    code === 'NotFound' ||
    code === 'OBJECT_NOT_FOUND' ||
    status === 404 ||
    statusCode === '404'
  );
}

function mapSupabaseStorageError(
  err: unknown,
  operation: 'upload' | 'head' | 'download' | 'delete'
): ApiError {
  if (err instanceof ApiError) {
    return err;
  }

  const { status, statusCode, code } = getStructuredErrorInfo(err);
  const originalError = err as SupabaseStorageErrorLike;

  console.error('[Supabase Storage Diagnostic]', {
    operation,
    status,
    statusCode,
    code,
    message: originalError.message || 'No error message provided',
    name: originalError.name,
  });

  if (
    status === 413 ||
    statusCode === '413' ||
    code === 'EntityTooLarge' ||
    code === 'PayloadTooLarge'
  ) {
    return new ApiError(
      413,
      'FILE_TOO_LARGE',
      'Uploaded file exceeds the private storage bucket size limit.'
    );
  }

  if (
    status === 401 ||
    status === 403 ||
    statusCode === '401' ||
    statusCode === '403' ||
    code === 'InvalidJWT' ||
    code === 'AccessDenied' ||
    code === 'Unauthorized' ||
    code === 'NoSuchBucket'
  ) {
    return new ApiError(
      500,
      'PRIVATE_STORAGE_MISCONFIGURED',
      'Private storage credentials or bucket configuration rejected the request.'
    );
  }

  if (status === 409 || statusCode === '409' || code === 'ResourceAlreadyExists') {
    return new ApiError(
      409,
      'STORAGE_OBJECT_CONFLICT',
      'Document binary object already exists at the target storage path.'
    );
  }

  if (status === 415 || statusCode === '415' || code === 'InvalidMimeType') {
    return new ApiError(
      400,
      'UNSUPPORTED_MIME_TYPE',
      'File MIME type was rejected by private storage policy.'
    );
  }

  switch (operation) {
    case 'upload':
      return new ApiError(
        500,
        'STORAGE_UPLOAD_ERROR',
        'Failed to write document bytes to private storage.'
      );
    case 'head':
      return new ApiError(
        500,
        'STORAGE_METADATA_ERROR',
        'Failed to inspect document metadata in private storage.'
      );
    case 'download':
      return new ApiError(
        500,
        'STREAM_FAILED',
        'Failed to open document stream from private storage.'
      );
    case 'delete':
      return new ApiError(
        500,
        'STORAGE_DELETE_ERROR',
        'Failed to delete document object from private storage.'
      );
  }
}

function toNodeReadableStream(body: unknown): DeliverableReadableStream {
  if (!body || typeof body !== 'object') {
    throw new ApiError(
      500,
      'STORAGE_STREAM_INVALID',
      'Private storage response did not include a readable stream.'
    );
  }

  if (
    typeof (body as { on?: unknown }).on === 'function' &&
    typeof (body as { once?: unknown }).once === 'function'
  ) {
    return body as DeliverableReadableStream;
  }

  if (typeof (body as { getReader?: unknown }).getReader === 'function') {
    return Readable.fromWeb(body as Parameters<typeof Readable.fromWeb>[0]);
  }

  throw new ApiError(
    500,
    'STORAGE_STREAM_INVALID',
    'Unsupported private storage response stream type.'
  );
}

/**
 * Private Supabase Storage service using the server-side service-role SDK.
 * Never creates public URLs or signed URLs; all object transfers stream
 * strictly through authenticated backend handlers.
 */
export class SupabaseStorageService implements PrivateStorageService {
  private readonly bucket: SupabaseBucketClientLike;

  constructor(config: SupabaseStorageConfig, bucketClient?: SupabaseBucketClientLike) {
    this.bucket = bucketClient || createSupabaseStorageBucketClient(config);
  }

  async putObject(input: PutPrivateObjectInput): Promise<void> {
    try {
      const { error } = await this.bucket.upload(input.key, input.body, {
        contentType: input.contentType,
        cacheControl: '0',
        upsert: false,
        metadata: input.metadata,
      });

      if (error) {
        throw mapSupabaseStorageError(error, 'upload');
      }
    } catch (err) {
      throw mapSupabaseStorageError(err, 'upload');
    }
  }

  async headObject(key: string): Promise<StoredObjectMetadata | null> {
    try {
      const { data, error } = await this.bucket.info(key);

      if (error) {
        if (isSupabaseNotFoundError(error)) {
          return null;
        }
        throw mapSupabaseStorageError(error, 'head');
      }

      if (!data) {
        return null;
      }

      const rawSize =
        typeof data.size === 'number'
          ? data.size
          : typeof data.metadata?.size === 'number'
            ? data.metadata.size
            : typeof data.metadata?.contentLength === 'number'
              ? data.metadata.contentLength
              : 0;
      const sizeBytes = Number.isFinite(rawSize) ? rawSize : 0;

      const rawContentType =
        data.contentType ||
        (typeof data.metadata?.mimetype === 'string' ? data.metadata.mimetype : '') ||
        '';
      const contentType = String(rawContentType).split(';')[0].trim().toLowerCase();

      return {
        sizeBytes,
        contentType,
      };
    } catch (err) {
      if (isSupabaseNotFoundError(err)) {
        return null;
      }
      throw mapSupabaseStorageError(err, 'head');
    }
  }

  async getObjectStream(key: string): Promise<DeliverableReadableStream> {
    try {
      const { data, error } = await this.bucket.download(key).asStream();

      if (error) {
        if (isSupabaseNotFoundError(error)) {
          throw new ApiError(404, 'STORAGE_OBJECT_MISSING', 'Document binary object not found.');
        }
        throw mapSupabaseStorageError(error, 'download');
      }

      return toNodeReadableStream(data);
    } catch (err) {
      if (isSupabaseNotFoundError(err)) {
        throw new ApiError(404, 'STORAGE_OBJECT_MISSING', 'Document binary object not found.');
      }
      throw mapSupabaseStorageError(err, 'download');
    }
  }

  async deleteObject(key: string): Promise<void> {
    try {
      const { error } = await this.bucket.remove([key]);

      if (error) {
        if (isSupabaseNotFoundError(error)) {
          return;
        }
        throw mapSupabaseStorageError(error, 'delete');
      }
    } catch (err) {
      if (isSupabaseNotFoundError(err)) {
        return;
      }
      throw mapSupabaseStorageError(err, 'delete');
    }
  }
}

let cachedService: PrivateStorageService | null = null;
let cachedSignature: string | null = null;
let testOverrideService: PrivateStorageService | null = null;

export function setPrivateStorageServiceForTests(service: PrivateStorageService | null): void {
  testOverrideService = service;
}

export function getPrivateStorageService(): PrivateStorageService {
  if (testOverrideService) {
    return testOverrideService;
  }

  const config = getSupabaseConfigFromEnv();
  const signature = crypto
    .createHash('sha256')
    .update(`${config.url}\0${config.bucketName}\0${config.serviceRoleKey}`)
    .digest('hex');

  if (!cachedService || cachedSignature !== signature) {
    cachedService = new SupabaseStorageService(config);
    cachedSignature = signature;
  }
  return cachedService;
}
