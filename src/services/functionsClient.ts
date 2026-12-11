import { firebaseProjectConfig } from '../firebase/config';
import { PermissionLevel } from '../types/trustvault';

let csrfToken: string | null = null;

export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

function getCsrfHeaders(): Record<string, string> {
  return csrfToken ? { 'X-CSRF-Token': csrfToken } : {};
}

export interface BackendOperationResult<T = undefined> {
  ok: boolean;
  pendingBackend: boolean;
  statusCode?: number;
  errorCode?: string;
  functionName: string;
  message: string;
  data?: T;
}

export type UploadProgressStage = 'requesting' | 'uploading' | 'confirming';

export interface BackendEndpointDescriptor {
  functionName: string;
  method: string;
  purpose: string;
  requiredPrivilege: string;
  stage: string;
}

export const BACKEND_ENDPOINTS: BackendEndpointDescriptor[] = [
  {
    functionName: 'recordLoginAudit',
    method: 'POST',
    purpose: 'Verifies Firebase ID token and idempotently records one server-timestamped LOGIN audit event per sign-in session.',
    requiredPrivilege: 'Admin SDK ID token verification + idempotent audit transaction',
    stage: 'Handler implemented (requires active backend / emulator)',
  },
  {
    functionName: 'requestDocumentUpload',
    method: 'POST',
    purpose: 'Validates filename/MIME/size, reserves PENDING_UPLOAD metadata, and issues short-lived single-use upload session.',
    requiredPrivilege: 'Admin SDK Firestore transaction + SHA-256 session token',
    stage: 'Handler implemented (requires active backend / emulator)',
  },
  {
    functionName: 'uploadDocumentBytes',
    method: 'PUT',
    purpose: 'Authenticated server-side upload proxy streaming binary file directly into private Supabase Storage without signed URLs.',
    requiredPrivilege: 'Admin SDK ID token verification + private storage write',
    stage: 'Handler implemented (Express / Cloud backend)',
  },
  {
    functionName: 'confirmDocumentUpload',
    method: 'POST',
    purpose: 'Verifies session expiry, private storage object existence/size/MIME, activates document, and logs one UPLOAD event.',
    requiredPrivilege: 'Admin SDK + storage metadata verification + idempotent audit transaction',
    stage: 'Handler implemented (Express / Cloud backend)',
  },
  {
    functionName: 'grantDocumentAccess',
    method: 'POST',
    purpose: 'Resolves recipient via Admin Auth, enforces VIEW/DOWNLOAD, prevents duplicate active shares, and logs SHARE_GRANTED.',
    requiredPrivilege: 'Admin Auth lookup + Firestore share transaction',
    stage: 'Handler implemented (Express / Cloud backend)',
  },
  {
    functionName: 'revokeDocumentAccess',
    method: 'POST',
    purpose: 'Marks active share REVOKED immediately and idempotently emits one SHARE_REVOKED audit log.',
    requiredPrivilege: 'Admin SDK Firestore transaction + audit checkpoint',
    stage: 'Handler implemented (Express / Cloud backend)',
  },
  {
    functionName: 'getAuthorizedDocumentAccess',
    method: 'GET',
    purpose: 'Verifies live permission immediately before streaming private storage bytes directly (no public or signed URLs).',
    requiredPrivilege: 'Admin SDK permission recheck + server-side byte stream',
    stage: 'Handler implemented (Express / Cloud backend)',
  },
  {
    functionName: 'deleteDocumentSecure',
    method: 'POST',
    purpose: 'Atomically locks document, revokes active shares, removes private storage object, and logs one DELETE event.',
    requiredPrivilege: 'Admin SDK + private storage delete + retry-safe transactions',
    stage: 'Handler implemented (Express / Cloud backend)',
  },
  {
    functionName: 'getAuditLogs',
    method: 'GET',
    purpose: 'Returns server-scoped audit history for owners/actors or global audit logs for active administrators.',
    requiredPrivilege: 'Admin SDK ID token verification + role-scoped query',
    stage: 'Handler implemented (Express / Cloud backend)',
  },
  {
    functionName: 'verifyAuditIntegrity',
    method: 'GET',
    purpose: 'Admin-only cryptographic verification of the SHA-256 audit hash chain and HMAC-SHA256 checkpoints.',
    requiredPrivilege: 'Active admins/{uid} verification + HMAC chain check',
    stage: 'Handler implemented (Express / Cloud backend)',
  },
];

const EXTENSION_MIME_FALLBACKS: Record<string, string> = {
  pdf: 'application/pdf',
  txt: 'text/plain',
  csv: 'text/csv',
  json: 'application/json',
  doc: 'application/msword',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  xls: 'application/vnd.ms-excel',
  xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  png: 'image/png',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  webp: 'image/webp',
};

function resolveUploadMimeType(file: File): string {
  const reported = (file.type || '').split(';')[0].trim().toLowerCase();
  if (reported && reported !== 'application/octet-stream') {
    return reported;
  }
  const ext = file.name.includes('.') ? file.name.split('.').pop()?.toLowerCase() || '' : '';
  return EXTENSION_MIME_FALLBACKS[ext] || reported || 'application/octet-stream';
}

function getFunctionsBaseUrl(): string {
  const configured = import.meta.env.VITE_FUNCTIONS_BASE_URL as string | undefined;
  if (configured && configured.trim()) {
    return configured.trim().replace(/\/+$/, '');
  }
  if (import.meta.env.VITE_USE_EMULATOR === 'true') {
    return `http://127.0.0.1:5001/${firebaseProjectConfig.projectId}/us-central1`;
  }
  return '/api';
}

export interface ServerSession {
  user: {
    uid: string;
    email: string;
    name: string;
    emailVerified: boolean;
    isAdmin: boolean;
  };
  csrfToken: string;
}

export async function createServerSession(idToken: string): Promise<boolean> {
  const response = await fetch(`${getFunctionsBaseUrl()}/sessionLogin`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ idToken }),
  });

  const result = (await response.json().catch(() => ({}))) as {
    csrfToken?: string;
  };

  if (!response.ok || typeof result.csrfToken !== 'string') {
    setCsrfToken(null);
    throw new Error('Unable to establish a secure server session.');
  }

  setCsrfToken(result.csrfToken);
  return true;
}

export async function getServerSession(): Promise<ServerSession | null> {
  const response = await fetch(`${getFunctionsBaseUrl()}/sessionStatus`, {
    method: 'GET',
    credentials: 'include',
    cache: 'no-store',
  });

  if (response.status === 401) {
    setCsrfToken(null);
    return null;
  }

  const result = (await response.json().catch(() => ({}))) as {
    user?: ServerSession['user'];
    csrfToken?: string;
  };

  if (!response.ok || !result.user || typeof result.csrfToken !== 'string') {
    setCsrfToken(null);
    throw new Error('Unable to verify the server session.');
  }

  setCsrfToken(result.csrfToken);
  return { user: result.user, csrfToken: result.csrfToken };
}

export async function clearServerSession(): Promise<void> {
  try {
    await fetch(`${getFunctionsBaseUrl()}/sessionLogout`, {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        ...getCsrfHeaders(),
      },
      body: JSON.stringify({}),
    });
  } finally {
    setCsrfToken(null);
  }
}
async function callJsonEndpoint<TRes>(
  functionName: string,
  method: 'POST' | 'DELETE',
  body: Record<string, unknown>
): Promise<BackendOperationResult<TRes>> {
  const url = `${getFunctionsBaseUrl()}/${functionName}`;

  try {
    const response = await fetch(url, {
      method,
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        ...getCsrfHeaders(),
      },
      body: JSON.stringify(body),
    });

    let parsed: Record<string, unknown> = {};
    let parsedIsJson = false;
    try {
      parsed = (await response.json()) as Record<string, unknown>;
      parsedIsJson = typeof parsed === 'object' && parsed !== null;
    } catch {
      // Non-JSON response
    }

    if (!response.ok) {
      const errObj = parsed.error as { code?: string; message?: string } | undefined;
      if (response.status === 404 && !errObj?.code) {
        return {
          ok: false,
          pendingBackend: true,
          statusCode: 404,
          functionName,
          message: `Backend endpoint (${functionName}) is not deployed or reachable.`,
        };
      }
      return {
        ok: false,
        pendingBackend: false,
        statusCode: response.status,
        errorCode: errObj?.code,
        functionName,
        message: errObj?.message || `Request failed with HTTP ${response.status}.`,
      };
    }

    if (!parsedIsJson) {
      return {
        ok: false,
        pendingBackend: true,
        statusCode: response.status,
        functionName,
        message: `Backend endpoint (${functionName}) returned non-JSON HTML instead of an API response.`,
      };
    }

    return {
      ok: true,
      pendingBackend: false,
      statusCode: response.status,
      functionName,
      message: 'Operation completed successfully.',
      data: parsed as unknown as TRes,
    };
  } catch {
    return {
      ok: false,
      pendingBackend: true,
      functionName,
      message: `Unable to reach backend endpoint (${functionName}).`,
    };
  }
}
export async function uploadDocumentSecure(
  file: File,
  onProgress?: (stage: UploadProgressStage) => void
): Promise<
  BackendOperationResult<{ documentId: string; status: string }>
> {
  const mimeType = resolveUploadMimeType(file);

  onProgress?.('requesting');
  const reqResult = await callJsonEndpoint<{
    documentId: string;
    sessionId: string;
    uploadToken: string;
    expiresAt: string;
  }>('requestDocumentUpload', 'POST', {
    fileName: file.name,
    mimeType,
    sizeBytes: file.size,
  });

  if (!reqResult.ok || !reqResult.data) {
    return {
      ok: false,
      pendingBackend: reqResult.pendingBackend,
      statusCode: reqResult.statusCode,
      errorCode: reqResult.errorCode,
      functionName: 'requestDocumentUpload',
      message: reqResult.message,
    };
  }

  onProgress?.('uploading');
  try {
    const uploadResponse = await fetch(`${getFunctionsBaseUrl()}/uploadDocumentBytes`, {
      method: 'PUT',
      credentials: 'include',
      headers: {
        'Content-Type': mimeType,
        'X-Upload-Session-Id': reqResult.data.sessionId,
        'X-Upload-Token': reqResult.data.uploadToken,
        ...getCsrfHeaders(),
      },
      body: file,
    });

    if (!uploadResponse.ok) {
      let message = `Upload transfer failed with HTTP ${uploadResponse.status}.`;
      let errorCode: string | undefined;
      try {
        const errBody = (await uploadResponse.json()) as {
          error?: { code?: string; message?: string };
        };
        if (errBody.error?.code) errorCode = errBody.error.code;
        if (errBody.error?.message) message = errBody.error.message;
      } catch {
        // Ignore parse failure
      }
      if (uploadResponse.status === 404 && !errorCode) {
        return {
          ok: false,
          pendingBackend: true,
          statusCode: 404,
          functionName: 'uploadDocumentBytes',
          message: 'Backend endpoint (uploadDocumentBytes) is not deployed or reachable.',
        };
      }
      return {
        ok: false,
        pendingBackend: false,
        statusCode: uploadResponse.status,
        errorCode,
        functionName: 'uploadDocumentBytes',
        message,
      };
    }
  } catch {
    return {
      ok: false,
      pendingBackend: true,
      functionName: 'uploadDocumentBytes',
      message: 'Unable to reach uploadDocumentBytes backend endpoint.',
    };
  }

  onProgress?.('confirming');
  const confirmResult = await callJsonEndpoint<{
    documentId: string;
    status: string;
  }>('confirmDocumentUpload', 'POST', {
    sessionId: reqResult.data.sessionId,
  });

  if (!confirmResult.ok) {
    return {
      ok: false,
      pendingBackend: confirmResult.pendingBackend,
      statusCode: confirmResult.statusCode,
      errorCode: confirmResult.errorCode,
      functionName: 'confirmDocumentUpload',
      message: confirmResult.message,
    };
  }

  return {
    ok: true,
    pendingBackend: false,
    statusCode: 200,
    functionName: 'confirmDocumentUpload',
    message: `"${file.name}" was verified, stored privately, and logged in the audit trail.`,
    data: confirmResult.data,
  };
}

export async function deleteDocumentSecure(params: {
  documentId: string;
}): Promise<BackendOperationResult> {
  const result = await callJsonEndpoint<undefined>('deleteDocumentSecure', 'POST', params);
  if (result.ok) {
    return {
      ...result,
      message: 'Document and all active share permissions were permanently deleted.',
    };
  }
  return result;
}

export async function grantDocumentAccess(params: {
  documentId: string;
  recipientEmail: string;
  permission: PermissionLevel;
}): Promise<BackendOperationResult<{ shareId: string; permission: PermissionLevel }>> {
  const result = await callJsonEndpoint<{ shareId: string; permission: PermissionLevel }>(
    'grantDocumentAccess',
    'POST',
    params
  );
  if (result.ok) {
    return {
      ...result,
      message: `Granted ${params.permission} permission to ${params.recipientEmail}.`,
    };
  }
  return result;
}

export async function revokeDocumentAccess(params: {
  shareId: string;
}): Promise<BackendOperationResult> {
  const result = await callJsonEndpoint<undefined>('revokeDocumentAccess', 'POST', params);
  if (result.ok) {
    return {
      ...result,
      message: 'Share permission was immediately revoked and recorded in the audit trail.',
    };
  }
  return result;
}

/**
 * Triggers server-side LOGIN audit logging using the verified Firebase ID token.
 * Note: Firebase client authentication occurs prior to this backend audit call.
 */
export async function recordLoginAudit(params?: {
  loginAttemptId?: string;
}): Promise<BackendOperationResult<{ auditEventId: string; duplicate: boolean }>> {
  return callJsonEndpoint<{ auditEventId: string; duplicate: boolean }>(
    'recordLoginAudit',
    'POST',
    params?.loginAttemptId ? { loginAttemptId: params.loginAttemptId } : {}
  );
}

export interface AuditIntegrityReport {
  valid: boolean;
  verifiedCount: number;
  headSequence: number;
  errors: string[];
}

export async function verifyAuditChainIntegrity(): Promise<
  BackendOperationResult<AuditIntegrityReport>
> {
  try {
    const response = await fetch(`${getFunctionsBaseUrl()}/verifyAuditIntegrity`, {
      method: 'GET',
      credentials: 'include',
      cache: 'no-store',
    });
    const parsed = (await response.json().catch(() => ({}))) as Record<string, unknown>;
    if (!response.ok) {
      const errObj = parsed.error as { code?: string; message?: string } | undefined;
      return {
        ok: false,
        pendingBackend: response.status === 404 && !errObj?.code,
        statusCode: response.status,
        errorCode: errObj?.code,
        functionName: 'verifyAuditIntegrity',
        message: errObj?.message || `Verification request failed with HTTP ${response.status}.`,
      };
    }
    return {
      ok: true,
      pendingBackend: false,
      statusCode: 200,
      functionName: 'verifyAuditIntegrity',
      message: 'Audit chain integrity verification completed.',
      data: parsed as unknown as AuditIntegrityReport,
    };
  } catch {
    return {
      ok: false,
      pendingBackend: true,
      functionName: 'verifyAuditIntegrity',
      message: 'Unable to reach verifyAuditIntegrity backend endpoint.',
    };
  }
}

export async function fetchAuthorizedDocumentStream(params: {
  documentId: string;
  mode: PermissionLevel;
}): Promise<
  BackendOperationResult<{ blob: Blob; contentType: string; fileName: string }>
> {
  const query = new URLSearchParams({
    documentId: params.documentId,
    mode: params.mode,
  });

  try {
    const response = await fetch(
      `${getFunctionsBaseUrl()}/getAuthorizedDocumentAccess?${query.toString()}`,
      {
        method: 'GET',
        credentials: 'include',
        cache: 'no-store',
      }
    );

    if (!response.ok) {
      let message = `Access failed with HTTP ${response.status}.`;
      let hasApiCode = false;
      let errorCode: string | undefined;
      try {
        const errBody = (await response.json()) as { error?: { code?: string; message?: string } };
        if (errBody.error?.code) {
          hasApiCode = true;
          errorCode = errBody.error.code;
        }
        if (errBody.error?.message) message = errBody.error.message;
      } catch {
        // Not JSON
      }

      if (response.status === 404 && !hasApiCode) {
        return {
          ok: false,
          pendingBackend: true,
          statusCode: 404,
          functionName: 'getAuthorizedDocumentAccess',
          message: 'Cloud Function endpoint (getAuthorizedDocumentAccess) is not yet deployed to this Firebase project.',
        };
      }

      return {
        ok: false,
        pendingBackend: false,
        statusCode: response.status,
        errorCode,
        functionName: 'getAuthorizedDocumentAccess',
        message,
      };
    }

    const contentType = response.headers.get('Content-Type') || '';
    const disposition = response.headers.get('Content-Disposition') || '';
    if (contentType.toLowerCase().includes('text/html') && !disposition) {
      return {
        ok: false,
        pendingBackend: true,
        statusCode: response.status,
        functionName: 'getAuthorizedDocumentAccess',
        message: 'Backend endpoint (getAuthorizedDocumentAccess) is not deployed or returned HTML instead of document bytes.',
      };
    }

    const blob = await response.blob();
    const resolvedType = contentType || blob.type || 'application/octet-stream';
    const match = /filename="([^"]+)"/.exec(disposition);
    const fileName = match?.[1] || 'document';

    return {
      ok: true,
      pendingBackend: false,
      statusCode: 200,
      functionName: 'getAuthorizedDocumentAccess',
      message: `Authorized ${params.mode} stream delivered.`,
      data: { blob, contentType: resolvedType, fileName },
    };
  } catch {
    return {
      ok: false,
      pendingBackend: true,
      functionName: 'getAuthorizedDocumentAccess',
      message: 'Unable to reach getAuthorizedDocumentAccess Cloud Function endpoint.',
    };
  }
}
