# TrustVault — Threat Model

## 1. System Overview

TrustVault is a secure document-sharing application built with React 19, TypeScript, Firebase Authentication, Cloud Firestore (named database `ai-studio-f31c96ed-9931-4645-b0f3-c04ced823f86`), Private Supabase Storage (`@supabase/supabase-js`, private bucket `trustvault-documents`), and server-side TypeScript handlers deployable via Node.js Express (`functions/src/server.ts` on Render / `server.ts` locally) or 2nd-generation Firebase Cloud Functions (`functions/src/index.ts`).

The browser is treated as a completely untrusted client. Authentication, authorization, document lifecycle transitions, sharing permissions, binary streaming, and tamper-evident audit logging are enforced exclusively on the server.

## 2. Assets to Protect

- Confidential document contents stored in private Supabase Storage (`trustvault-documents`, object path `vault/{ownerUid}/{documentId}/{safeFileName}`).
- Document metadata and ownership records in Cloud Firestore (`/documents/{documentId}`).
- User identities and verified email addresses in Firebase Auth and `/users/{userId}`.
- Granular `VIEW` and `DOWNLOAD` sharing permissions in `/shares/{shareId}`.
- Single-use upload session tokens and lifecycle state in `/uploadSessions/{sessionId}`.
- Audit events, SHA-256 hash chain head, and HMAC-SHA256 checkpoints (`/auditLogs`, `/auditChain`, `/auditCheckpoints`).
- Server-only secrets (`AUDIT_HMAC_SECRET`, `FIREBASE_SERVICE_ACCOUNT`, `SUPABASE_URL`, `SUPABASE_STORAGE_BUCKET`, `SUPABASE_SERVICE_ROLE_KEY`).

## 3. Trust Boundaries

1. **Untrusted Browser Client <-> Firebase Authentication**: Client signs in with Firebase Auth and obtains short-lived signed ID tokens.
2. **Untrusted Browser Client <-> Express / Cloud Functions Backend**: Every protected operation passes `Authorization: Bearer <ID_TOKEN>` over HTTPS; server verifies signature, revocation, and `email_verified`.
3. **Backend <-> Cloud Firestore**: Admin SDK performs serializable transactions for uploads, sharing, revocation, access linearization, deletion, and audit chaining; Firestore security rules deny all direct client writes to privileged collections.
4. **Backend <-> Private Supabase Storage**: Backend authenticates with server-only `SUPABASE_SERVICE_ROLE_KEY`; bucket `trustvault-documents` is private (`public = false`) with no permissive client RLS policies, and no public or signed URLs are generated.
5. **Cloud Infrastructure Administrators <-> Database & Secret Store**: Project/host administrators with IAM access to both Firestore and `AUDIT_HMAC_SECRET` sit inside the trusted computing base.

---

## 4. Detailed Threat Analysis

### T1 — Insecure Direct Object Reference (IDOR)
1. **Attack scenario:** Authenticated User B modifies `documentId`, `sessionId`, or `shareId` in API payloads or query parameters to read, download, confirm, share, revoke, or delete User A's documents or upload sessions.
2. **Potential impact:** Cross-tenant exposure or destruction of confidential documents.
3. **Implemented protection:** Server derives `actor.uid` and `actor.email` exclusively from `adminAuth.verifyIdToken(token, true)` (ignoring any frontend-supplied `uid` or `ownerId`). Every handler queries Firestore and checks `ownerId === actor.uid`, `actor.isAdmin`, or an `ACTIVE` share matching both `recipientUid === actor.uid` and `recipientEmail === actor.email`.
4. **Relevant source files:** `functions/src/middleware/auth.ts`, `functions/src/handlers/accessHandlers.ts`, `functions/src/handlers/uploadHandlers.ts`, `functions/src/handlers/sharingHandlers.ts`, `functions/src/handlers/deleteHandlers.ts`, `firestore.rules`.
5. **Test proving the protection:** `functions/test/express.security.test.ts` (Test 2), `functions/test/supabase.security.test.ts` (Test 4), `functions/test/trustvault.emulator.test.ts` (Tests 4, 10, 12), `functions/test/rules.emulator.test.ts`.
6. **Remaining limitations:** Active administrators in `admins/{uid}` (`active === true`) can intentionally access documents for administrative support/incident response; compromise of an admin account grants cross-tenant access.

### T2 — Document ID Guessing & Enumeration
1. **Attack scenario:** An attacker brute-forces or probes sequential/predictable document IDs or uses invalid path characters (`../`) to discover whether specific documents exist or traverse paths.
2. **Potential impact:** Unauthorized document existence disclosure (oracle) or path traversal.
3. **Implemented protection:** Document IDs use 128-bit CSPRNG UUIDs (`doc_<uuid>`). `validateId` rejects invalid characters or oversized IDs (`400 INVALID_ID`). Unauthorized callers receive non-disclosing `404 DOCUMENT_NOT_FOUND` before storage existence is probed. `grantDocumentAccess` also verifies document ownership before `getUserByEmail` to prevent email-existence probing.
4. **Relevant source files:** `functions/src/utils/validation.ts`, `functions/src/handlers/uploadHandlers.ts`, `functions/src/handlers/accessHandlers.ts`, `functions/src/handlers/sharingHandlers.ts`.
5. **Test proving the protection:** `functions/test/unit.security.test.ts` (Validation test 1), `functions/test/express.security.test.ts` (Test 2).
6. **Remaining limitations:** Once a share is granted and later revoked, calling `getAuthorizedDocumentAccess` returns `403 ACCESS_REVOKED` (distinguishable from `404` for a never-shared document). Application-level rate limiting relies on upstream reverse proxy/WAF controls (e.g., Render/Cloudflare).

### T3 — Direct API Access & Frontend Bypass
1. **Attack scenario:** An attacker ignores UI button visibility, crafts direct `curl`/`fetch` HTTP calls to backend endpoints or directly invokes the Firestore/Storage client SDKs with forged payloads (`ownerId`, `isAdmin`, `timestamp`).
2. **Potential impact:** Privilege escalation or bypassing UI-only restrictions.
3. **Implemented protection:** All authorization, ownership, permission (`VIEW` vs `DOWNLOAD`), and admin role checks (`admins/{uid}`) run on the server. Firestore rules enforce `allow create, update, delete: if false` on `/documents`, `/shares`, `/auditLogs`, `/admins`, `/uploadSessions`, `/auditChain`, and `/auditCheckpoints`. `storage.rules` denies all direct client reads/writes (`allow read, write: if false`).
4. **Relevant source files:** `functions/src/middleware/auth.ts`, `functions/src/server.ts`, `server.ts`, `firestore.rules`, `storage.rules`.
5. **Test proving the protection:** `functions/test/express.security.test.ts` (Tests 2, 3), `functions/test/rules.emulator.test.ts`, `functions/test/trustvault.emulator.test.ts` (Tests 9, 12, 13).
6. **Remaining limitations:** `POST /recordLoginAudit` runs after client-side Firebase Authentication succeeds; failed password attempts are not captured by `recordLoginAudit` and require Google Cloud Identity Platform audit logs.

### T4 — Unauthorized Downloads (`VIEW` vs `DOWNLOAD` Bypass)
1. **Attack scenario:** A recipient granted `VIEW`-only access invokes `GET /getAuthorizedDocumentAccess?documentId=...&mode=DOWNLOAD` directly via API or inspects `SharedWithMePage` requests.
2. **Potential impact:** Unauthorized download of restricted files via API download endpoint.
3. **Implemented protection:** `evaluateShareAccess` enforces `mode === 'DOWNLOAD' && shareData.permission === 'VIEW'` inside both Phase 1 and Phase 3 transactions, rejecting with `HTTP 403 DOWNLOAD_FORBIDDEN`, logging `ACCESS_DENIED`, and never opening a private storage read stream.
4. **Relevant source files:** `functions/src/handlers/accessHandlers.ts`.
5. **Test proving the protection:** `functions/test/express.security.test.ts` (Test 2), `functions/test/supabase.security.test.ts` (Test 4), `functions/test/trustvault.emulator.test.ts` (Test 4).
6. **Remaining limitations:** Fundamental browser limitation: to render a document inline for `VIEW`, the browser must receive the document bytes (e.g., into an ephemeral Blob URL for PDF/image/text rendering). A technical user can inspect browser memory/network responses or use browser PDF toolbar controls on bytes already rendered for viewing.

### T5 — Stale Access Tokens & Revoked Sessions
1. **Attack scenario:** A user's Firebase ID token is revoked (e.g., password reset, account disabled, admin revocation) or an unverified email user attempts to call vault endpoints using a valid token.
2. **Potential impact:** Continued access after account compromise or before email ownership verification.
3. **Implemented protection:** `authenticateRequest` calls `adminAuth.verifyIdToken(token, true)` (with `checkRevoked: true`), rejecting revoked tokens with `401 TOKEN_REVOKED` and rejecting unverified emails with `403 EMAIL_NOT_VERIFIED` on all vault endpoints.
4. **Relevant source files:** `functions/src/middleware/auth.ts`.
5. **Test proving the protection:** `functions/test/supabase.security.test.ts` (Tests 4, 5), `functions/test/trustvault.emulator.test.ts` (Test 9).
6. **Remaining limitations:** Firebase ID token revocation checks depend on Firebase Auth backend reachability (fails closed with `500 AUTH_BACKEND_MISCONFIGURED` if Admin Auth is unreachable).

### T6 — Revocation Bypass & Concurrent Access Races
1. **Attack scenario:** User B keeps accessing a document immediately after User A revokes sharing, or triggers a `VIEW`/`DOWNLOAD` request concurrently with `revokeDocumentAccess`.
2. **Potential impact:** Window of unauthorized access after revocation.
3. **Implemented protection:** Every access request re-reads the live `documents/{id}` and `shares/{docId}__${uid}` records inside a serializable Firestore transaction (`Phase 3` in `accessHandlers.ts`) immediately before opening the private storage stream, and sets `Cache-Control: no-store, no-cache, must-revalidate, private`. No authorization decisions are cached.
4. **Relevant source files:** `functions/src/handlers/accessHandlers.ts`, `functions/src/handlers/sharingHandlers.ts`.
5. **Test proving the protection:** `functions/test/express.security.test.ts` (Test 2), `functions/test/supabase.security.test.ts` (Test 4), `functions/test/trustvault.emulator.test.ts` (Tests 4, 5, 8).
6. **Remaining limitations:** Already downloaded or previously transmitted bytes (including an HTTP stream already flushing over TCP before revocation committed) cannot be recalled once delivered to the client.

### T7 — Signed URL Abuse & Direct Storage Access
1. **Attack scenario:** An attacker saves or shares a storage URL or signed download URL to continue downloading a document after access is revoked or deleted, or directly queries the Supabase Storage bucket from the browser.
2. **Potential impact:** Complete bypass of application authorization and revocation controls.
3. **Implemented protection:** TrustVault uses a private Supabase Storage bucket (`trustvault-documents`, `public = false` in `supabase/migrations/20261211000000_create_trustvault_private_bucket.sql`) with no permissive `anon`/`authenticated` RLS policies on `storage.objects`, passes `cacheControl: '0'` on upload, and **never** calls `getPublicUrl()`, `createSignedUrl()`, or `createSignedUploadUrl()`. All reads stream exclusively through `getAuthorizedDocumentAccess`.
4. **Relevant source files:** `functions/src/services/supabaseStorageService.ts`, `functions/src/handlers/accessHandlers.ts`, `supabase/migrations/20261211000000_create_trustvault_private_bucket.sql`, `storage.rules`.
5. **Test proving the protection:** `functions/test/supabase.security.test.ts` (Tests 2, 3, 4), `functions/test/rules.emulator.test.ts`.
6. **Remaining limitations:** Proxying bytes through the Node.js Express server consumes server bandwidth and memory proportional to concurrent streams (bounded by `MAX_UPLOAD_SIZE_BYTES = 25 MB`).

### T8 — Unauthorized Sharing & Privilege Escalation
1. **Attack scenario:** A recipient or outsider calls `POST /grantDocumentAccess` or `POST /revokeDocumentAccess` to share User A's document, escalate `VIEW` to `DOWNLOAD`, assign themselves admin claims, or revoke someone else's share.
2. **Potential impact:** Unauthorized data dissemination or denial of legitimate access.
3. **Implemented protection:** `grantDocumentAccess` and `revokeDocumentAccess` enforce `assertOwnerOrAdmin(docData.ownerId, actor)`. Admin status is resolved solely from Firestore `admins/{uid}` (`active === true`), ignoring forged Firebase custom claims. `validatePermission` restricts grants to `'VIEW' | 'DOWNLOAD'`.
4. **Relevant source files:** `functions/src/handlers/sharingHandlers.ts`, `functions/src/middleware/auth.ts`, `functions/src/utils/validation.ts`, `firestore.rules`.
5. **Test proving the protection:** `functions/test/express.security.test.ts` (Test 2), `functions/test/trustvault.emulator.test.ts` (Tests 4, 9).
6. **Remaining limitations:** Active admins in `admins/{uid}` can manage shares across documents as part of administrative privilege.

### T9 — Unauthorized Deletion & Incomplete Cleanup
1. **Attack scenario:** A non-owner calls `POST /deleteDocumentSecure`, or deletion crashes mid-way leaving active shares or orphaned Supabase Storage objects.
2. **Potential impact:** Unauthorized data destruction or stale access to partially deleted objects.
3. **Implemented protection:** `deleteDocumentSecure` enforces `assertOwnerOrAdmin` inside a Firestore transaction, locks `status: 'DELETING'`, revokes active shares in bounded batches (`<= 400` per transaction), deletes the Supabase Storage object (`deleteObject`, idempotent on 404/`NoSuchKey`), and verifies zero active shares remain before marking `DELETED` and writing one `DELETE` audit entry.
4. **Relevant source files:** `functions/src/handlers/deleteHandlers.ts`.
5. **Test proving the protection:** `functions/test/supabase.security.test.ts` (Test 4), `functions/test/trustvault.emulator.test.ts` (Tests 6, 11).
6. **Remaining limitations:** Firestore and Supabase Storage do not share an atomic distributed 2PC transaction; if storage deletion fails transiently, the document stays `DELETING` (inaccessible) until retried.

### T10 — Audit Log Tampering (Modification, Deletion, Forgery)
1. **Attack scenario:** A user attempts to alter, forge, reorder, or delete audit entries in Firestore or via API to hide unauthorized actions.
2. **Potential impact:** Loss of forensic accountability and undetected unauthorized access.
3. **Implemented protection:** Firestore rules enforce `allow create, update, delete: if false` for all clients (including owners and admins). Express exposes no audit mutation routes. Every audit entry is linked via `prevHash` -> `entryHash` (SHA-256 over all canonical entry fields) and signed with `checkpointMac` (`HMAC-SHA256(sequenceNumber:entryHash, AUDIT_HMAC_SECRET)`) plus mirrored in `/auditCheckpoints`. `GET /verifyAuditIntegrity` (admin-only) verifies the entire chain.
4. **Relevant source files:** `functions/src/services/auditService.ts`, `functions/src/handlers/auditHandlers.ts`, `firestore.rules`.
5. **Test proving the protection:** `functions/test/unit.security.test.ts` (Tests 5, 6), `functions/test/express.security.test.ts` (Test 3), `functions/test/rules.emulator.test.ts` (Test 3), `functions/test/trustvault.emulator.test.ts` (Test 13).
6. **Remaining limitations:** **Privileged Database Administrator Limitation:** A malicious cloud administrator with direct write access to Cloud Firestore AND read access to `AUDIT_HMAC_SECRET` could rewrite and re-sign the entire chain. True immutability against privileged DB admins requires streaming audit checkpoints to external WORM / append-only object lock storage.

### T11 — Replay Attacks (Upload Tokens, Confirmations, Login/Delete Retries)
1. **Attack scenario:** An attacker or buggy client replays a single-use `uploadToken`, repeats `confirmDocumentUpload`, or retries `recordLoginAudit`, `revokeDocumentAccess`, or `deleteDocumentSecure` to overwrite files or emit duplicate audit records.
2. **Potential impact:** Integrity corruption, inflated audit sequences, or duplicate charges/state transitions.
3. **Implemented protection:** `uploadDocumentBytes` atomically transitions `uploadSessions/{id}` from `ISSUED -> UPLOADING` inside a Firestore transaction (verifying SHA-256 token hash with `crypto.timingSafeEqual` and 5-minute `expiresAt`) before writing to Supabase Storage. `confirmDocumentUpload`, `recordLoginAudit`, `grantDocumentAccess`, `revokeDocumentAccess`, and `deleteDocumentSecure` all pass deterministic `idempotencyKey`s to `readAuditTxContext` / `commitAuditTxWrite`.
4. **Relevant source files:** `functions/src/handlers/uploadHandlers.ts`, `functions/src/handlers/authHandlers.ts`, `functions/src/services/auditService.ts`.
5. **Test proving the protection:** `functions/test/supabase.security.test.ts` (Test 4), `functions/test/express.security.test.ts` (Test 3), `functions/test/trustvault.emulator.test.ts` (Tests 2, 7, 8).
6. **Remaining limitations:** Distinct `GET /getAuthorizedDocumentAccess` calls intentionally record distinct `VIEW`/`DOWNLOAD` events when bytes are delivered.

### T12 — Concurrent Audit Writes & Sequence Corruption
1. **Attack scenario:** Multiple users perform simultaneous logins, uploads, shares, revocations, and views, causing race conditions that duplicate `sequenceNumber` values or fork `prevHash`.
2. **Potential impact:** Broken audit hash chain (`verifyAuditChain` failure) or lost audit records.
3. **Implemented protection:** Every audit write reads and updates the singleton `/auditChain/head` document inside a Firestore `runTransaction`. Firestore serializes conflicting writes and retries transactions automatically, guaranteeing monotonic `1..N` sequence numbering and linear `prevHash` chaining. Audit failures abort the operation rather than silently proceeding.
4. **Relevant source files:** `functions/src/services/auditService.ts`.
5. **Test proving the protection:** `functions/test/express.security.test.ts` (Test 3), `functions/test/trustvault.emulator.test.ts` (Tests 5, 8, 13).
6. **Remaining limitations:** Because all audit writes serialize on `/auditChain/head`, extreme write throughput (> ~10–20 audit writes/sec sustained) could encounter Firestore transaction contention and require sharded or batched merkle-tree anchoring at high scale.

### T13 — Credential & Secret Leakage
1. **Attack scenario:** `AUDIT_HMAC_SECRET`, `FIREBASE_SERVICE_ACCOUNT`, or Supabase service-role credentials (`SUPABASE_SERVICE_ROLE_KEY`) leak into the frontend bundle, error responses, or Git history.
2. **Potential impact:** Complete compromise of storage bucket, Firestore database, and audit HMAC forging.
3. **Implemented protection:** `.gitignore` excludes `.env*` (except `.env.example`) and `functions/.secret.local`. `getAuditHmacSecret()` and `getSupabaseConfigFromEnv()` fail closed (`500`) on missing/weak/placeholder secrets (never falling back to ephemeral keys). `SUPABASE_SERVICE_ROLE_KEY` is bound via Firebase Secret Manager only on the four storage Cloud Functions (`uploadDocumentBytes`, `confirmDocumentUpload`, `getAuthorizedDocumentAccess`, `deleteDocumentSecure`). `sendErrorResponse` strips raw stack traces and internal project numbers. Automated tests assert `src/` never imports `@supabase/supabase-js` or references `SUPABASE_*` or legacy `R2_*` credentials.
4. **Relevant source files:** `functions/src/config/firebase.ts`, `functions/src/index.ts`, `functions/src/services/supabaseStorageService.ts`, `functions/src/utils/errors.ts`, `.gitignore`.
5. **Test proving the protection:** `functions/test/unit.security.test.ts` (Tests 4, 5), `functions/test/supabase.security.test.ts` (Tests 1, 3, 5, 6).
6. **Remaining limitations:** Secrets must still be securely populated and rotated by the operator in Render / Vercel / Firebase / Supabase dashboards.

### T14 — File Upload Abuse (Oversized, Disallowed Types, Spoofed Magic Bytes)
1. **Attack scenario:** A user uploads an executable (`MZ` / `ELF`), malicious HTML/script disguised with `Content-Type: application/pdf` or `image/png`, a path-traversal filename (`../../evil.pdf`), or an oversized file (>25 MB).
2. **Potential impact:** Malicious payload hosting, stored XSS if served improperly, or storage/memory exhaustion.
3. **Implemented protection:** Server enforces `MAX_UPLOAD_SIZE_BYTES` (25 MB, `413 FILE_TOO_LARGE`), `ALLOWED_MIME_TYPES` allowlist, filename sanitization (`sanitizeStorageFileName`), and `validateFileSignature` inspecting magic bytes / UTF-8 / JSON structure before writing to Supabase Storage (which also enforces the 25 MB limit and MIME allowlist at the bucket level). Downloads and previews include `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.
4. **Relevant source files:** `functions/src/utils/validation.ts`, `functions/src/handlers/uploadHandlers.ts`, `functions/src/server.ts`.
5. **Test proving the protection:** `functions/test/unit.security.test.ts` (Tests 1, 2, 10), `functions/test/express.security.test.ts` (Test 4), `functions/test/trustvault.emulator.test.ts` (Tests 3, 10).
6. **Remaining limitations:** Magic-byte validation verifies container signatures (e.g., `%PDF-`, `PK\x03\x04`, PNG/JPEG/WebP headers) rather than performing deep antivirus scanning or active-content sanitization inside PDFs/Office macros.

### T15 — CORS Abuse & Missing Security Headers
1. **Attack scenario:** A malicious third-party website (including another tenant's `*.vercel.app` or `*.onrender.com` app) triggers cross-origin browser requests to the TrustVault API.
2. **Potential impact:** Unauthorized cross-origin interaction or clickjacking/MIME-sniffing.
3. **Implemented protection:** `withHttpHandler` and Express apps enforce strict origin allowlisting (`APP_URL`, `ALLOWED_ORIGINS`, `RENDER_EXTERNAL_URL`, the project's own Firebase Hosting origins, and `localhost`/`127.0.0.1` for dev — removing broad multi-tenant `*.onrender.com` / `*.run.app` wildcards) and emit `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Strict-Transport-Security` over HTTPS.
4. **Relevant source files:** `functions/src/utils/errors.ts`, `functions/src/server.ts`, `server.ts`, `vercel.json`.
5. **Test proving the protection:** `functions/test/express.security.test.ts` (Test 1), `functions/test/trustvault.emulator.test.ts` (Test 12).
6. **Remaining limitations:** CORS is a browser-only control and does not restrict non-browser API clients (which are gated by Bearer ID token authentication and server-side authorization).
