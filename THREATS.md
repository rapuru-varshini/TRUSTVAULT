# TrustVault — Threat Model

## 1. System Overview

TrustVault is a secure document-sharing application built with React, TypeScript, Firebase Authentication, Cloud Firestore (named database `ai-studio-f31c96ed-9931-4645-b0f3-c04ced823f86`), Cloud Storage, and second-generation Firebase Cloud Functions handlers (also mountable through the Spark-compatible Express adapter `server.ts`).

The client is treated as untrusted. Authentication, authorization, document lifecycle changes, permission changes, and audit writes are enforced by server-side functions.

## 2. Assets to Protect

- Private document contents stored in Cloud Storage.
- Document metadata and ownership records.
- User identities and verified email addresses.
- VIEW and DOWNLOAD sharing permissions.
- Upload session tokens and temporary upload state.
- Audit events, HMAC signatures, and checkpoints.
- Administrative authorization records.

## 3. Trust Boundaries

1. Browser/client to Firebase Authentication.
2. Browser/client to authenticated HTTPS backend endpoints (Cloud Functions or Express adapter).
3. Backend handlers to Firestore (named database `ai-studio-f31c96ed-9931-4645-b0f3-c04ced823f86`).
4. Backend handlers to private Cloud Storage.
5. Administrators and Google Cloud project-level IAM to backend resources.

The browser must never be trusted to decide ownership, permission level, administrator status, or audit event integrity.

## 4. Threats, Controls, and Evidence

### T1 — Unauthenticated or forged identity
**Threat:** An attacker calls an endpoint without a valid identity token or attempts to impersonate another user.

**Controls:** Backend handlers verify Firebase ID tokens using the Admin SDK, including revocation checks. The server derives the caller UID from the verified token. Verified email is required for protected operations.

**Evidence:** Emulator tests 1 and 9.

### T2 — Insecure Direct Object Reference (IDOR)
**Threat:** A user changes a document ID or upload session ID to access another user's document.

**Controls:** Ownership and recipient permissions are checked server-side. Upload sessions are bound to their authenticated owner. Firestore client rules deny privileged document and sharing writes.

**Evidence:** Emulator tests 4, 8, 9, 10, and 12.

### T3 — Unauthorized sharing or privilege escalation
**Threat:** A recipient or unrelated user grants themselves access, changes permissions, or shares a document they do not own.

**Controls:** Only an authorized owner or active administrator can perform protected sharing operations. The backend validates VIEW and DOWNLOAD permissions and recipient identity.

**Evidence:** Emulator tests 4 and 9.

### T4 — VIEW permission used to download
**Threat:** A VIEW-only recipient attempts to retrieve document bytes through a download operation.

**Controls:** The backend checks the active permission for every access request and does not rely on client-side controls.

**Evidence:** Emulator test 4.

### T5 — Revoked access remains usable
**Threat:** A recipient continues accessing a document after the owner revokes permission.

**Controls:** Access authorization checks current permission state. Share and revoke operations use Firestore transactions to preserve consistency during concurrent requests.

**Evidence:** Emulator tests 4, 5, and 8.

**Limitation:** Bytes already delivered to a recipient cannot be recalled. A request authorized before revocation commits may already be in progress.

### T6 — Upload replay, tampering, and invalid files
**Threat:** An attacker reuses an upload token, uploads oversized or disallowed content, or confirms an upload without successfully transferring bytes.

**Controls:** Upload sessions use a state lifecycle, are bound to the owner, and are validated for token, file size, MIME type, and completion state. Duplicate confirmation is rejected.

**Evidence:** Emulator tests 2, 3, 8, and 10.

### T7 — Unauthorized storage access
**Threat:** A user bypasses the application and accesses private objects directly through Firebase Storage.

**Controls:** Storage rules deny direct client reads and writes. Document bytes are accessed through authenticated server-side functions.

**Evidence:** Emulator test 13.

### T8 — Unauthorized deletion and incomplete cleanup
**Threat:** A non-owner deletes a document, or a failed deletion leaves active shares or partially deleted data.

**Controls:** Deletion is owner/admin restricted and uses a resumable deletion lifecycle with bounded share batches, Storage cleanup, and final state verification.

**Evidence:** Emulator tests 6 and 11.

### T9 — Audit forgery, modification, or replay
**Threat:** A client creates, edits, deletes, reorders, or replays audit events.

**Controls:** Client audit writes are denied. Server audit events use HMAC signatures and chain verification. HMAC secrets are configured server-side and fail closed when missing, weak, or placeholder values.

**Evidence:** Unit tests (`unit.security.test.ts` #4–6) and emulator test 13.

### T10 — Audit falsely records successful access or login
**Threat:** A document stream fails or a backend endpoint is undeployed, yet the audit trail or UI falsely reports success.

**Controls:** Access lifecycle events distinguish authorization start (`ACCESS_STARTED`), successful completion (`VIEW`/`DOWNLOAD`), and failure (`ACCESS_FAILED`). Successful delivery is recorded only after stream completion; stream errors are not treated as successful completion. Non-JSON HTML fallback responses from undeployed endpoints are rejected as `pendingBackend`, and missing `LOGIN` audit recording triggers a visible UI warning banner rather than silently claiming success.

**Evidence:** Unit tests (`unit.security.test.ts` #7–9) and emulator test 12.

### T11 — CORS abuse
**Threat:** An untrusted browser origin attempts to call protected endpoints.

**Controls:** Backend CORS configuration restricts allowed origins (`withHttpHandler`). CORS is an additional browser control, not a replacement for authentication and authorization.

**Evidence:** Emulator test 12.

### T12 — Oversized or malicious identifiers
**Threat:** Invalid IDs or path traversal strings are used to manipulate document or storage paths.

**Controls:** Server-side input validation enforces identifier, MIME type, size, email, and permission constraints.

**Evidence:** Unit tests (`unit.security.test.ts` #1–3).

## 5. Security Test Results

- Unit security tests (`functions/test/unit.security.test.ts`): 9 passed, 0 failed.
- Cloud Functions TypeScript build (`npm --prefix functions run build`): passed.
- Frontend TypeScript lint & production build (`npm run lint`, `npm run build`): passed.
- Firestore rules ESLint (`npx eslint firestore.rules`): passed.
- Emulator integration tests (`functions/test/trustvault.emulator.test.ts`, 13 suites using `demo-trustvault`): requires Java 21 on `PATH` (`java: not found` in this headless sandbox, so not re-executed here; previously passed 13/13 in local Java 21 emulator environment).

These results demonstrate the tested local/unit scenarios; they are not a third-party penetration test or proof of live production deployment.

## 6. Residual Risks and Limitations

1. Failed password attempts and unknown-account login attempts are not fully represented by the post-authentication LOGIN audit endpoint. Identity Platform or Google Cloud audit monitoring is needed for that coverage.
2. A privileged Google Cloud project administrator who can modify Firestore data and access the HMAC secret may be able to rewrite the audit chain. Stronger protection requires independently controlled immutable/WORM storage or an external audit destination.
3. Bytes already delivered before a revocation or deletion cannot be recalled.
4. Firestore and Cloud Storage do not share a distributed transaction. The application uses explicit lifecycle states and recovery logic, but operational monitoring and recovery procedures remain important.
5. **Firebase Spark (Free) Deployment Limitation:** Cloud Functions 2nd Gen and Firebase Secret Manager cannot be deployed on the Firebase Spark (free) tier. On Spark without a separate Node.js Express runtime (`server.ts` configured with `VITE_FUNCTIONS_BASE_URL=/api`, server-side `AUDIT_HMAC_SECRET`, and server-side Firebase Admin credentials) or local Firebase Emulators (`VITE_USE_EMULATOR=true`), protected server endpoints remain undeployed and fail closed.
6. Emulator tests do not prove deployed IAM, production secrets, or live infrastructure security.

## 7. Deployment Security Checklist

- [ ] Provision backend runtime (Express server `server.ts` or Cloud Functions) with a strong `AUDIT_HMAC_SECRET` (>= 32 chars) configured strictly server-side.
- [ ] Never commit `.secret.local`, service-account keys, or production credentials, and never put Admin credentials or `AUDIT_HMAC_SECRET` in `VITE_*` variables.
- [ ] Verify Firebase Authentication Email/Password configuration.
- [ ] Review and deploy `firestore.rules`, `firestore.indexes.json` (targeting named database `ai-studio-f31c96ed-9931-4645-b0f3-c04ced823f86`), and `storage.rules`.
- [ ] Configure production CORS origins (`APP_URL`).
- [ ] Verify IAM and least-privilege access for any service account used by the backend.
- [ ] Configure monitoring, backups, and incident recovery.
- [ ] Verify audit-chain continuity after deployment.
- [ ] Perform manual owner, recipient, VIEW, DOWNLOAD, revoke, delete, and LOGIN-audit tests against the deployed application.
