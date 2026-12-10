# TrustVault Security Specification (Stage 1)

## 1. Data Invariants
1. **Zero-Trust Client Writes for Privileged Entities**: Clients cannot directly create, update, or delete `/documents/{documentId}`, `/shares/{shareId}`, or `/auditLogs/{logId}`. All privileged document, permission, and audit trail writes are reserved strictly for 2nd-generation Cloud Functions via Firebase Admin SDK.
2. **Private Profile Isolation**: `/users/{userId}` stores PII (`email`, `fullName`) and is readable/writable strictly by the verified owner (`request.auth.uid == userId`). Directory listing (`allow list`) on `/users` is disabled.
3. **Scoped List Queries**: Every `allow list` rule evaluates `resource.data` against `request.auth.uid` or `request.auth.token.email` (`email_verified == true`).
4. **Private Storage Isolation**: `storage.rules` denies all direct client reads/writes (`allow read, write: if false;`). Confidential files may only be accessed via short-lived server-issued operations in Cloud Functions.
5. **Immutable Audit Trail**: `/auditLogs/{logId}` is strictly read-only on the client (`allow create, update, delete: if false;`).

## 2. Dirty Dozen Attack Payloads (Expected: `PERMISSION_DENIED`)
1. **Unauthenticated read on `/documents/{id}`**: Request without `request.auth` -> Denied.
2. **Unverified email write on `/users/{uid}`**: `email_verified == false` -> Denied.
3. **User directory enumeration**: `list` on `/users` -> Denied.
4. **Shadow role injection on `/users/{uid}`**: Payload includes `role: "admin"` or `isAdmin: true` -> Denied by `hasOnly(...)`.
5. **Identity spoofing on `/users/{uid}`**: `uid != request.auth.uid` or `email != request.auth.token.email` -> Denied.
6. **Timestamp spoofing on `/users/{uid}`**: `createdAt != request.time` -> Denied.
7. **Direct client document creation**: `create` on `/documents/{id}` -> Denied (`if false`).
8. **Cross-tenant document list**: `list` on `/documents` without `where('ownerId', '==', uid)` -> Denied.
9. **Direct client permission escalation**: `create` or `update` on `/shares/{id}` -> Denied (`if false`).
10. **Reading revoked share**: `get` on `/shares/{id}` where `recipientEmail == caller` and `status == 'REVOKED'` -> Denied.
11. **Forging or deleting audit log entries**: `create`, `update`, or `delete` on `/auditLogs/{id}` -> Denied (`if false`).
12. **ID poisoning**: Document ID exceeding 128 chars or containing invalid characters (`../`) -> Denied by `isValidId()`.
