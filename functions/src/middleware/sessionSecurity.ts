import crypto from 'node:crypto';
import type { Request } from 'firebase-functions/v2/https';
import { getAuditHmacSecret } from '../config/firebase';
import { ApiError } from '../utils/errors';

export const CSRF_HEADER_NAME = 'x-csrf-token';

function getCsrfSigningKey(): Buffer {
  const secret = Buffer.from(getAuditHmacSecret(), 'utf8');
  const salt = Buffer.from('TrustVault-CSRF-Key-Derivation-v1', 'utf8');
  const info = Buffer.from('TrustVault-Session-CSRF-Token-v1', 'utf8');

  return Buffer.from(crypto.hkdfSync('sha256', secret, salt, info, 32));
}

export function createCsrfToken(sessionCookie: string): string {
  const signature = crypto
    .createHmac('sha256', getCsrfSigningKey())
    .update(sessionCookie, 'utf8')
    .digest('base64url');

  return `tv1.${signature}`;
}

export function assertValidCsrfToken(
  req: Request,
  sessionCookie: string
): void {
  const supplied = req.headers[CSRF_HEADER_NAME];

  if (typeof supplied !== 'string' || !supplied) {
    throw new ApiError(
      403,
      'CSRF_TOKEN_REQUIRED',
      'A valid CSRF protection token is required.'
    );
  }

  const expected = createCsrfToken(sessionCookie);
  const suppliedBuffer = Buffer.from(supplied, 'utf8');
  const expectedBuffer = Buffer.from(expected, 'utf8');

  if (
    suppliedBuffer.length !== expectedBuffer.length ||
    !crypto.timingSafeEqual(suppliedBuffer, expectedBuffer)
  ) {
    throw new ApiError(
      403,
      'CSRF_TOKEN_INVALID',
      'The CSRF protection token is invalid.'
    );
  }
}
