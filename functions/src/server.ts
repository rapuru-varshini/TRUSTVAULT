
import express, { type RequestHandler } from 'express';
import { MAX_UPLOAD_SIZE_BYTES } from './config/firebase';
import {
  handleGetAuthorizedDocumentAccess,
} from './handlers/accessHandlers';
import { handleRecordLoginAudit } from './handlers/authHandlers';
import { handleDeleteDocumentSecure } from './handlers/deleteHandlers';
import {
  handleGrantDocumentAccess,
  handleRevokeDocumentAccess,
} from './handlers/sharingHandlers';
import {
  handleConfirmDocumentUpload,
  handleRequestDocumentUpload,
  handleUploadDocumentBytes,
} from './handlers/uploadHandlers';
import { withHttpHandler } from './utils/errors';

const app = express();

app.disable('x-powered-by');

// Binary upload route: preserve the original file bytes and MIME type.
app.use(
  '/uploadDocumentBytes',
  express.raw({
    type: () => true,
    limit: MAX_UPLOAD_SIZE_BYTES,
  })
);

// All other endpoints receive JSON.
app.use(express.json({ limit: '1mb' }));

function endpoint(
  methods: string[],
  handler: Parameters<typeof withHttpHandler>[1]
): RequestHandler {
  return withHttpHandler(methods, handler) as unknown as RequestHandler;
}

// Health check for the hosting provider.
app.get('/health', (_req, res) => {
  res.status(200).json({ status: 'ok', service: 'TrustVault API' });
});

// Existing security handlers are reused without rewriting their logic.
app.all(
  '/recordLoginAudit',
  endpoint(['POST'], handleRecordLoginAudit)
);

app.all(
  '/requestDocumentUpload',
  endpoint(['POST'], handleRequestDocumentUpload)
);

app.all(
  '/uploadDocumentBytes',
  endpoint(['PUT', 'POST'], handleUploadDocumentBytes)
);

app.all(
  '/confirmDocumentUpload',
  endpoint(['POST'], handleConfirmDocumentUpload)
);

app.all(
  '/grantDocumentAccess',
  endpoint(['POST'], handleGrantDocumentAccess)
);

app.all(
  '/revokeDocumentAccess',
  endpoint(['POST'], handleRevokeDocumentAccess)
);

app.all(
  '/getAuthorizedDocumentAccess',
  endpoint(['GET', 'POST'], handleGetAuthorizedDocumentAccess)
);

app.all(
  '/deleteDocumentSecure',
  endpoint(['POST', 'DELETE'], handleDeleteDocumentSecure)
);

const port = Number(process.env.PORT || 10000);

app.listen(port, '0.0.0.0', () => {
  console.log(`TrustVault API listening on port ${port}`);
});
