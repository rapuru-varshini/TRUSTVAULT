/**
 * TrustVault – Secure Document Sharing System
 * Firebase Cloud Functions (2nd Generation)
 */

import { onRequest } from 'firebase-functions/v2/https';
import { auditHmacSecret, supabaseServiceRoleKey } from './config/firebase';
import { handleGetAuthorizedDocumentAccess } from './handlers/accessHandlers';
import { handleGetAuditLogs, handleVerifyAuditIntegrity } from './handlers/auditHandlers';
import { handleRecordLoginAudit } from './handlers/authHandlers';
import { handleDeleteDocumentSecure } from './handlers/deleteHandlers';
import { handleGrantDocumentAccess, handleRevokeDocumentAccess } from './handlers/sharingHandlers';
import {
  handleConfirmDocumentUpload,
  handleRequestDocumentUpload,
  handleUploadDocumentBytes,
} from './handlers/uploadHandlers';
import { withHttpHandler } from './utils/errors';

const FUNCTION_OPTIONS = {
  region: 'us-central1',
  cors: false,
  secrets: [auditHmacSecret],
};

const STORAGE_FUNCTION_OPTIONS = {
  region: 'us-central1',
  cors: false,
  secrets: [auditHmacSecret, supabaseServiceRoleKey],
};

type CloudRequestHandler = Parameters<typeof onRequest>[0];

function cloudEndpoint(
  methods: string[],
  handler: Parameters<typeof withHttpHandler>[1]
): CloudRequestHandler {
  return withHttpHandler(methods, handler) as unknown as CloudRequestHandler;
}

export const recordLoginAudit = onRequest(
  FUNCTION_OPTIONS,
  cloudEndpoint(['POST'], handleRecordLoginAudit)
);

export const requestDocumentUpload = onRequest(
  FUNCTION_OPTIONS,
  cloudEndpoint(['POST'], handleRequestDocumentUpload)
);

export const uploadDocumentBytes = onRequest(
  STORAGE_FUNCTION_OPTIONS,
  cloudEndpoint(['PUT', 'POST'], handleUploadDocumentBytes)
);

export const confirmDocumentUpload = onRequest(
  STORAGE_FUNCTION_OPTIONS,
  cloudEndpoint(['POST'], handleConfirmDocumentUpload)
);

export const grantDocumentAccess = onRequest(
  FUNCTION_OPTIONS,
  cloudEndpoint(['POST'], handleGrantDocumentAccess)
);

export const revokeDocumentAccess = onRequest(
  FUNCTION_OPTIONS,
  cloudEndpoint(['POST'], handleRevokeDocumentAccess)
);

export const getAuthorizedDocumentAccess = onRequest(
  STORAGE_FUNCTION_OPTIONS,
  cloudEndpoint(['GET', 'POST'], handleGetAuthorizedDocumentAccess)
);

export const deleteDocumentSecure = onRequest(
  STORAGE_FUNCTION_OPTIONS,
  cloudEndpoint(['POST', 'DELETE'], handleDeleteDocumentSecure)
);

export const getAuditLogs = onRequest(
  FUNCTION_OPTIONS,
  cloudEndpoint(['GET'], handleGetAuditLogs)
);

export const verifyAuditIntegrity = onRequest(
  FUNCTION_OPTIONS,
  cloudEndpoint(['GET'], handleVerifyAuditIntegrity)
);
