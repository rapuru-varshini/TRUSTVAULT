export type NavPage =
  | 'dashboard'
  | 'my-documents'
  | 'shared-with-me'
  | 'sharing'
  | 'audit-trail'
  | 'profile';

export type AuthView = 'login' | 'register';

export type PermissionLevel = 'VIEW' | 'DOWNLOAD';

export type ShareStatus = 'ACTIVE' | 'REVOKED';

export type DocumentStatus = 'ACTIVE' | 'PENDING_UPLOAD' | 'DELETING' | 'DELETED';

export type AuditAction =
  | 'LOGIN'
  | 'UPLOAD'
  | 'SHARE_GRANTED'
  | 'SHARE_REVOKED'
  | 'ACCESS_STARTED'
  | 'ACCESS_FAILED'
  | 'VIEW'
  | 'DOWNLOAD'
  | 'DELETE'
  | 'ACCESS_DENIED';

export type AuditResult = 'SUCCESS' | 'DENIED' | 'ERROR';

export interface UserProfile {
  uid: string;
  fullName: string;
  email: string;
  createdAt: unknown;
  updatedAt: unknown;
}

export interface DocumentRecord {
  id: string;
  ownerId: string;
  ownerEmail: string;
  ownerName: string;
  fileName: string;
  mimeType: string;
  sizeBytes: number;
  storagePath: string;
  status: DocumentStatus;
  shareCount: number;
  createdAt: unknown;
  updatedAt: unknown;
}

export interface SharePermission {
  id: string;
  documentId: string;
  documentName: string;
  mimeType: string;
  sizeBytes: number;
  ownerId: string;
  ownerEmail: string;
  ownerName: string;
  recipientEmail: string;
  recipientUid?: string;
  permission: PermissionLevel;
  status: ShareStatus;
  createdAt: unknown;
  updatedAt: unknown;
}

export interface AuditLogEntry {
  id: string;
  actorUid: string;
  actorEmail: string;
  ownerId: string;
  action: AuditAction;
  documentId: string;
  documentName: string;
  targetEmail?: string;
  permission?: PermissionLevel | 'NONE';
  result: AuditResult;
  details: string;
  sequenceNumber?: number;
  prevHash?: string;
  entryHash: string;
  checkpointMac?: string;
  timestamp: unknown;
}

// Validation constants synchronized with firebase-blueprint.json & firestore.rules
export const BLUEPRINT_LIMITS = {
  MAX_ID_LENGTH: 128,
  MAX_FULL_NAME_LENGTH: 120,
  MAX_EMAIL_LENGTH: 254,
  MAX_FILE_NAME_LENGTH: 255,
  MAX_MIME_LENGTH: 128,
  MAX_DETAILS_LENGTH: 500,
  VALID_ID_REGEX: /^[a-zA-Z0-9_-]+$/,
} as const;
