import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import express, { type NextFunction, type Request, type Response } from 'express';

const require = createRequire(import.meta.url);

const { MAX_UPLOAD_SIZE_BYTES } = require('./functions/lib/config/firebase.js') as {
  MAX_UPLOAD_SIZE_BYTES: number;
};

// Reuse the exact compiled Stage 2 Cloud Functions handlers and security middleware
// without duplicating authentication, authorization, storage streaming, or audit logic.
const { ApiError, applySecurityHeaders, sendErrorResponse, withHttpHandler } = require('./functions/lib/utils/errors.js') as {
  ApiError: new (statusCode: 200 | 201 | 400 | 401 | 403 | 404 | 409 | 413 | 500, code: string, message: string) => Error;
  applySecurityHeaders: (req: Request, res: Response) => void;
  sendErrorResponse: (res: Response, error: unknown) => void;
  withHttpHandler: (
    allowedMethods: string[],
    handler: (req: Request, res: Response) => Promise<void>
  ) => (req: Request, res: Response) => Promise<void>;
};

const {
  handleSessionLogin,
  handleSessionStatus,
  handleSessionLogout,
  handleRecordLoginAudit,
} = require('./functions/lib/handlers/authHandlers.js') as {
  handleSessionLogin: (req: Request, res: Response) => Promise<void>;
  handleSessionStatus: (req: Request, res: Response) => Promise<void>;
  handleSessionLogout: (req: Request, res: Response) => Promise<void>;
  handleRecordLoginAudit: (req: Request, res: Response) => Promise<void>;
};
const {
  handleRequestDocumentUpload,
  handleUploadDocumentBytes,
  handleConfirmDocumentUpload,
} = require('./functions/lib/handlers/uploadHandlers.js') as {
  handleRequestDocumentUpload: (req: Request, res: Response) => Promise<void>;
  handleUploadDocumentBytes: (req: Request, res: Response) => Promise<void>;
  handleConfirmDocumentUpload: (req: Request, res: Response) => Promise<void>;
};
const {
  handleGrantDocumentAccess,
  handleRevokeDocumentAccess,
} = require('./functions/lib/handlers/sharingHandlers.js') as {
  handleGrantDocumentAccess: (req: Request, res: Response) => Promise<void>;
  handleRevokeDocumentAccess: (req: Request, res: Response) => Promise<void>;
};
const { handleGetAuthorizedDocumentAccess } = require('./functions/lib/handlers/accessHandlers.js') as {
  handleGetAuthorizedDocumentAccess: (req: Request, res: Response) => Promise<void>;
};
const { handleDeleteDocumentSecure } = require('./functions/lib/handlers/deleteHandlers.js') as {
  handleDeleteDocumentSecure: (req: Request, res: Response) => Promise<void>;
};
const { handleGetAuditLogs, handleVerifyAuditIntegrity } = require('./functions/lib/handlers/auditHandlers.js') as {
  handleGetAuditLogs: (req: Request, res: Response) => Promise<void>;
  handleVerifyAuditIntegrity: (req: Request, res: Response) => Promise<void>;
};

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
const PORT = Number.parseInt(process.env.PORT || '3000', 10);

const jsonParser = express.json({ limit: '1mb' });
const binaryLimit = Number.isFinite(MAX_UPLOAD_SIZE_BYTES)
  ? MAX_UPLOAD_SIZE_BYTES + 1024 * 1024
  : 26 * 1024 * 1024;
const binaryParser = express.raw({ type: '*/*', limit: binaryLimit });

app.use((req: Request, res: Response, next: NextFunction) => {
  applySecurityHeaders(req, res);
  next();
});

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

app.get('/api/health', (_req: Request, res: Response) => {
  res.status(200).json({
    ok: true,
    service: 'trustvault-express-adapter',
  });
});

app.all('/api/sessionLogin', jsonParser, parseBodyErrorHandler, (req: Request, res: Response) => {
  void withHttpHandler(['POST'], handleSessionLogin)(req, res);
});

app.all('/api/sessionStatus', (req: Request, res: Response) => {
  void withHttpHandler(['GET'], handleSessionStatus)(req, res);
});

app.all('/api/sessionLogout', jsonParser, parseBodyErrorHandler, (req: Request, res: Response) => {
  void withHttpHandler(['POST'], handleSessionLogout)(req, res);
});
app.all('/api/recordLoginAudit', jsonParser, parseBodyErrorHandler, (req: Request, res: Response) => {
  void withHttpHandler(['POST'], handleRecordLoginAudit)(req, res);
});

app.all('/api/requestDocumentUpload', jsonParser, parseBodyErrorHandler, (req: Request, res: Response) => {
  void withHttpHandler(['POST'], handleRequestDocumentUpload)(req, res);
});

app.all(
  '/api/uploadDocumentBytes',
  binaryParser,
  parseBodyErrorHandler,
  (req: Request, res: Response) => {
    if (Buffer.isBuffer(req.body)) {
      (req as Request & { rawBody?: Buffer }).rawBody = req.body;
    }
    void withHttpHandler(['PUT', 'POST'], handleUploadDocumentBytes)(req, res);
  }
);

app.all('/api/confirmDocumentUpload', jsonParser, parseBodyErrorHandler, (req: Request, res: Response) => {
  void withHttpHandler(['POST'], handleConfirmDocumentUpload)(req, res);
});

app.all('/api/grantDocumentAccess', jsonParser, parseBodyErrorHandler, (req: Request, res: Response) => {
  void withHttpHandler(['POST'], handleGrantDocumentAccess)(req, res);
});

app.all('/api/revokeDocumentAccess', jsonParser, parseBodyErrorHandler, (req: Request, res: Response) => {
  void withHttpHandler(['POST'], handleRevokeDocumentAccess)(req, res);
});

app.all('/api/getAuthorizedDocumentAccess', jsonParser, parseBodyErrorHandler, (req: Request, res: Response) => {
  void withHttpHandler(['GET', 'POST'], handleGetAuthorizedDocumentAccess)(req, res);
});

app.all('/api/deleteDocumentSecure', jsonParser, parseBodyErrorHandler, (req: Request, res: Response) => {
  void withHttpHandler(['POST', 'DELETE'], handleDeleteDocumentSecure)(req, res);
});

app.all('/api/getAuditLogs', jsonParser, parseBodyErrorHandler, (req: Request, res: Response) => {
  void withHttpHandler(['GET'], handleGetAuditLogs)(req, res);
});

app.all('/api/verifyAuditIntegrity', jsonParser, parseBodyErrorHandler, (req: Request, res: Response) => {
  void withHttpHandler(['GET'], handleVerifyAuditIntegrity)(req, res);
});

// Return JSON 404 for unknown /api routes rather than falling through to SPA index.html
app.use('/api', (_req: Request, res: Response) => {
  res.status(404).json({
    error: {
      code: 'ENDPOINT_NOT_FOUND',
      message: 'Requested TrustVault API endpoint does not exist.',
    },
  });
});

async function startServer(): Promise<void> {
  const isProduction = process.env.NODE_ENV === 'production';
  const distDir = path.resolve(process.cwd(), 'dist');

  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else if (fs.existsSync(distDir)) {
    app.use(express.static(distDir));
    app.use((_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`TrustVault server listening on http://0.0.0.0:${PORT}`);
  });
}

void startServer();
