import fs from 'node:fs';
import path from 'node:path';
import express, {
  type Express,
  type NextFunction,
  type Request,
  type RequestHandler,
  type Response,
} from 'express';
import { MAX_UPLOAD_SIZE_BYTES } from './config/firebase';
import { handleGetAuthorizedDocumentAccess } from './handlers/accessHandlers';
import { handleGetAuditLogs, handleVerifyAuditIntegrity } from './handlers/auditHandlers';
import { handleRecordLoginAudit, handleSessionLogin, handleSessionLogout, handleSessionStatus } from './handlers/authHandlers';
import { handleDeleteDocumentSecure } from './handlers/deleteHandlers';
import { handleGrantDocumentAccess, handleRevokeDocumentAccess } from './handlers/sharingHandlers';
import {
  handleConfirmDocumentUpload,
  handleRequestDocumentUpload,
  handleUploadDocumentBytes,
} from './handlers/uploadHandlers';
import { ApiError, applySecurityHeaders, sendErrorResponse, withHttpHandler } from './utils/errors';

function loadOptionalEnvFile(): void {
  const candidates = [path.resolve(process.cwd(), '.env'), path.resolve(process.cwd(), '../.env')];
  const loadEnvFile = (process as unknown as { loadEnvFile?: (filePath: string) => void }).loadEnvFile;
  if (typeof loadEnvFile !== 'function') return;
  for (const envPath of candidates) {
    if (fs.existsSync(envPath)) {
      try {
        loadEnvFile(envPath);
      } catch {
        // Ignore unreadable optional .env files; process.env remains authoritative
      }
      break;
    }
  }
}

loadOptionalEnvFile();

function endpoint(
  methods: string[],
  handler: Parameters<typeof withHttpHandler>[1]
): RequestHandler {
  return withHttpHandler(methods, handler) as unknown as RequestHandler;
}

function parseBodyErrorHandler(err: unknown, _req: Request, res: Response, next: NextFunction): void {
  if (!err) {
    next();
    return;
  }
  const errObj = err as { type?: string; status?: number };
  if (errObj.type === 'entity.too.large' || errObj.status === 413) {
    sendErrorResponse(
      res,
      new ApiError(413, 'FILE_TOO_LARGE', 'Request payload exceeds maximum allowed size.')
    );
    return;
  }
  if (errObj.type === 'entity.parse.failed' || err instanceof SyntaxError) {
    sendErrorResponse(res, new ApiError(400, 'INVALID_JSON', 'Malformed JSON request body.'));
    return;
  }
  sendErrorResponse(res, err);
}

export function createApiRouter(): express.Router {
  const router = express.Router();
  const jsonParser = express.json({ limit: '1mb' });
  const binaryLimit = Number.isFinite(MAX_UPLOAD_SIZE_BYTES)
    ? MAX_UPLOAD_SIZE_BYTES + 1024 * 1024
    : 26 * 1024 * 1024;
  const binaryParser = express.raw({
    type: () => true,
    limit: binaryLimit,
  });

  router.get('/health', (_req, res) => {
    res.status(200).json({ ok: true, status: 'ok', service: 'TrustVault API' });
  });

  router.all('/sessionLogin', jsonParser, parseBodyErrorHandler, endpoint(['POST'], handleSessionLogin));
  router.all('/sessionStatus', endpoint(['GET'], handleSessionStatus));
  router.all('/sessionLogout', jsonParser, parseBodyErrorHandler, endpoint(['POST'], handleSessionLogout));
  router.all('/recordLoginAudit', jsonParser, parseBodyErrorHandler, endpoint(['POST'], handleRecordLoginAudit));
  router.all(
    '/requestDocumentUpload',
    jsonParser,
    parseBodyErrorHandler,
    endpoint(['POST'], handleRequestDocumentUpload)
  );
  router.all(
    '/uploadDocumentBytes',
    binaryParser,
    parseBodyErrorHandler,
    (req: Request, res: Response, next: NextFunction) => {
      if (Buffer.isBuffer(req.body)) {
        (req as Request & { rawBody?: Buffer }).rawBody = req.body;
      }
      next();
    },
    endpoint(['PUT', 'POST'], handleUploadDocumentBytes)
  );
  router.all(
    '/confirmDocumentUpload',
    jsonParser,
    parseBodyErrorHandler,
    endpoint(['POST'], handleConfirmDocumentUpload)
  );
  router.all(
    '/grantDocumentAccess',
    jsonParser,
    parseBodyErrorHandler,
    endpoint(['POST'], handleGrantDocumentAccess)
  );
  router.all(
    '/revokeDocumentAccess',
    jsonParser,
    parseBodyErrorHandler,
    endpoint(['POST'], handleRevokeDocumentAccess)
  );
  router.all(
    '/getAuthorizedDocumentAccess',
    jsonParser,
    parseBodyErrorHandler,
    endpoint(['GET', 'POST'], handleGetAuthorizedDocumentAccess)
  );
  router.all(
    '/deleteDocumentSecure',
    jsonParser,
    parseBodyErrorHandler,
    endpoint(['POST', 'DELETE'], handleDeleteDocumentSecure)
  );
  router.all('/getAuditLogs', jsonParser, parseBodyErrorHandler, endpoint(['GET'], handleGetAuditLogs));
  router.all(
    '/verifyAuditIntegrity',
    jsonParser,
    parseBodyErrorHandler,
    endpoint(['GET'], handleVerifyAuditIntegrity)
  );

  return router;
}

export function createApiApp(): Express {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);

  app.use((req, res, next) => {
    applySecurityHeaders(req as never, res);
    next();
  });

  const apiRouter = createApiRouter();
  // Mount at both /api and / so deployments on Render work with either base URL convention
  app.use('/api', apiRouter);
  app.use('/', apiRouter);

  app.use((_req, res) => {
    res.status(404).json({
      error: {
        code: 'ENDPOINT_NOT_FOUND',
        message: 'Requested TrustVault API endpoint does not exist.',
      },
    });
  });

  return app;
}

if (require.main === module) {
  const port = Number(process.env.PORT || 10000);
  const app = createApiApp();
  app.listen(port, '0.0.0.0', () => {
    console.log(`TrustVault API listening on port ${port}`);
  });
}
