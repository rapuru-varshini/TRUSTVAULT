import { Readable } from 'node:stream';
import {
  DeleteObjectCommand,
  GetObjectCommand,
  HeadObjectCommand,
  PutObjectCommand,
  S3Client,
} from '@aws-sdk/client-s3';
import type { DeliverableReadableStream } from '../handlers/accessHandlers';
import { ApiError } from '../utils/errors';

export interface R2Config {
  accountId: string;
  accessKeyId: string;
  secretAccessKey: string;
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

export interface S3ClientLike {
  send(command: unknown): Promise<unknown>;
}

const DISALLOWED_R2_PLACEHOLDERS = new Set([
  'changeme',
  'replace_me',
  'your_account_id',
  'your_r2_account_id',
  'your_access_key_id',
  'your_r2_access_key_id',
  'your_secret_access_key',
  'your_r2_secret_access_key',
  'your_bucket_name',
  'your_r2_bucket_name',
]);

function requireR2EnvValue(name: string, raw: string | undefined): string {
  const trimmed = typeof raw === 'string' ? raw.trim() : '';
  if (!trimmed || DISALLOWED_R2_PLACEHOLDERS.has(trimmed.toLowerCase())) {
    throw new ApiError(
      500,
      'R2_STORAGE_MISCONFIGURED',
      `Cloudflare R2 configuration variable ${name} is missing or invalid.`
    );
  }
  return trimmed;
}

export function getR2ConfigFromEnv(env: NodeJS.ProcessEnv = process.env): R2Config {
  const accountId = requireR2EnvValue('R2_ACCOUNT_ID', env.R2_ACCOUNT_ID);
  if (!/^[a-zA-Z0-9_-]{8,128}$/.test(accountId)) {
    throw new ApiError(
      500,
      'R2_STORAGE_MISCONFIGURED',
      'Cloudflare R2 configuration variable R2_ACCOUNT_ID has an invalid format.'
    );
  }

  const accessKeyId = requireR2EnvValue('R2_ACCESS_KEY_ID', env.R2_ACCESS_KEY_ID);
  const secretAccessKey = requireR2EnvValue('R2_SECRET_ACCESS_KEY', env.R2_SECRET_ACCESS_KEY);
  const bucketName = requireR2EnvValue('R2_BUCKET_NAME', env.R2_BUCKET_NAME);
  if (!/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(bucketName)) {
    throw new ApiError(
      500,
      'R2_STORAGE_MISCONFIGURED',
      'Cloudflare R2 configuration variable R2_BUCKET_NAME has an invalid bucket name.'
    );
  }

  return {
    accountId,
    accessKeyId,
    secretAccessKey,
    bucketName,
  };
}

export function createR2S3Client(config: R2Config): S3Client {
  return new S3Client({
    region: 'auto',
    endpoint: `https://${config.accountId}.r2.cloudflarestorage.com`,
    credentials: {
      accessKeyId: config.accessKeyId,
      secretAccessKey: config.secretAccessKey,
    },
    requestChecksumCalculation: 'WHEN_REQUIRED',
    responseChecksumValidation: 'WHEN_REQUIRED',
  });
}

function isS3NotFoundError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const errObj = err as {
    name?: string;
    Code?: string;
    $metadata?: { httpStatusCode?: number };
  };
  return (
    errObj.name === 'NotFound' ||
    errObj.name === 'NoSuchKey' ||
    errObj.Code === 'NotFound' ||
    errObj.Code === 'NoSuchKey' ||
    errObj.$metadata?.httpStatusCode === 404
  );
}

function toNodeReadableStream(body: unknown): DeliverableReadableStream {
  if (!body || typeof body !== 'object') {
    throw new ApiError(500, 'STORAGE_STREAM_INVALID', 'R2 object response did not include a readable stream.');
  }

  // Standard Node.js Readable / IncomingMessage stream returned by @aws-sdk/client-s3 in Node
  if (typeof (body as { on?: unknown }).on === 'function' && typeof (body as { once?: unknown }).once === 'function') {
    return body as DeliverableReadableStream;
  }

  // Fallback for Web ReadableStream if present
  if (typeof (body as { getReader?: unknown }).getReader === 'function') {
    return Readable.fromWeb(body as Parameters<typeof Readable.fromWeb>[0]);
  }

  throw new ApiError(500, 'STORAGE_STREAM_INVALID', 'Unsupported R2 response body stream type.');
}

/**
 * Private Cloudflare R2 storage service using the official S3-compatible AWS SDK.
 * Never exposes public bucket URLs or presigned URLs; all object transfers stream
 * strictly through authenticated server-side handlers.
 */
export class R2StorageService implements PrivateStorageService {
  private readonly bucketName: string;
  private readonly client: S3ClientLike;

  constructor(config: R2Config, client?: S3ClientLike) {
    this.bucketName = config.bucketName;
    this.client = client || createR2S3Client(config);
  }

  async putObject(input: PutPrivateObjectInput): Promise<void> {
    await this.client.send(
      new PutObjectCommand({
        Bucket: this.bucketName,
        Key: input.key,
        Body: input.body,
        ContentType: input.contentType,
        CacheControl: 'no-store, private',
        Metadata: input.metadata,
      })
    );
  }

  async headObject(key: string): Promise<StoredObjectMetadata | null> {
    try {
      const response = (await this.client.send(
        new HeadObjectCommand({
          Bucket: this.bucketName,
          Key: key,
        })
      )) as { ContentLength?: number; ContentType?: string };

      const sizeBytes =
        typeof response.ContentLength === 'number' && Number.isFinite(response.ContentLength)
          ? response.ContentLength
          : 0;
      const contentType = String(response.ContentType || '')
        .split(';')[0]
        .trim()
        .toLowerCase();

      return {
        sizeBytes,
        contentType,
      };
    } catch (err) {
      if (isS3NotFoundError(err)) {
        return null;
      }
      throw err;
    }
  }

  async getObjectStream(key: string): Promise<DeliverableReadableStream> {
    try {
      const response = (await this.client.send(
        new GetObjectCommand({
          Bucket: this.bucketName,
          Key: key,
        })
      )) as { Body?: unknown };
      return toNodeReadableStream(response.Body);
    } catch (err) {
      if (isS3NotFoundError(err)) {
        throw new ApiError(404, 'STORAGE_OBJECT_MISSING', 'Document binary object not found.');
      }
      throw err;
    }
  }

  async deleteObject(key: string): Promise<void> {
    try {
      await this.client.send(
        new DeleteObjectCommand({
          Bucket: this.bucketName,
          Key: key,
        })
      );
    } catch (err) {
      if (isS3NotFoundError(err)) {
        return;
      }
      throw err;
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

  const config = getR2ConfigFromEnv();
  const signature = `${config.accountId}:${config.accessKeyId}:${config.bucketName}`;
  if (!cachedService || cachedSignature !== signature) {
    cachedService = new R2StorageService(config);
    cachedSignature = signature;
  }
  return cachedService;
}
