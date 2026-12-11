# AI Development Prompt Log — TrustVault

## AI Tools Used

- **ChatGPT & Google AI Studio (2026-12-08):** Initial application scaffolding, Firebase Auth/Firestore integration, Stage 1/Stage 2 security handlers, and Cloudflare R2 migration planning.
- **Antigravity (2026-12-10):** Full codebase security audit, authorization/upload/audit hardening, Express API unification, automated HTTP & Firebase Emulator security testing, deployment configuration (`render.yaml`, `vercel.json`), and documentation updates.

---

## Development & Security Remediation Entries

### Entry 1 — Initial Project & Security Baseline (Historical Summary)
- **Date:** 2026-12-08
- **Prompt / Task Given to AI:** Build TrustVault with React 19, Firebase Authentication, Cloud Firestore, server-side upload/share/access/delete handlers, private Cloudflare R2 storage (`r2StorageService.ts`), and SHA-256/HMAC audit chaining (`auditService.ts`), plus an Express adapter (`server.ts`).
- **What AI Generated / Recommended:** Generated the 8 core handlers (`authHandlers.ts`, `uploadHandlers.ts`, `sharingHandlers.ts`, `accessHandlers.ts`, `deleteHandlers.ts`), Firestore/Storage rules, `r2StorageService.ts`, `auditService.ts`, and initial unit/R2/emulator tests.
- **What Was Wrong, Incomplete, or Potentially Dangerous:**
  - `functions/src/server.ts` lacked JSON body-error handling (`413`/`400`), `dotenv` loading, and `/api/*` route parity with `server.ts`.
  - Broad CORS wildcarding (`*.onrender.com`, `*.run.app`) allowed any third-party tenant on those PaaS hosts to make cross-origin requests.
  - `THREATS.md` and `README.md` still referenced Firebase Cloud Storage after the R2 migration, and no `.git` history or Render/Vercel deployment manifests existed.
- **What Was Changed Manually / Through Investigation:** Preserved the working baseline in commit `7c66204` after installing dependencies and running the baseline `tsc`, `vite build`, `eslint`, and 16 unit/R2 tests to establish verified ground truth before modifying code.
- **Relevant Git Commit:** `7c66204` (`chore: initial TrustVault project baseline`)

---

### Entry 2 — CORS Hardening, Security Headers, and Express Production Parity
- **Date:** 2026-12-10
- **Prompt / Task Given to AI:** Audit `functions/src/utils/errors.ts`, `functions/src/server.ts`, `server.ts`, and `functions/src/handlers/accessHandlers.ts` for production security headers, strict CORS origin validation, and Render/Vercel API alignment.
- **What AI Generated / Recommended:** Replaced multi-tenant `*.onrender.com`/`*.run.app` wildcards with strict origin allowlisting (`APP_URL`, `ALLOWED_ORIGINS`, `RENDER_EXTERNAL_URL`, and the project's own `.web.app`/`.firebaseapp.com` origins), added HTTP security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Strict-Transport-Security`), unified `/api/*` and `/*` mounting on `functions/src/server.ts`, and added JSON `parseBodyErrorHandler` for `413`/`400` errors.
- **What Was Wrong, Incomplete, or Potentially Dangerous:** Initial `functions/src/server.ts` edit omitted explicit TypeScript parameter types on the raw-body middleware (`req`, `res`, `next`), causing `tsc` compilation (`TS7006`) to fail. Also initially considered `Cross-Origin-Resource-Policy: same-origin` on document stream responses, which would have broken cross-origin `fetch()` from Vercel to Render.
- **What Was Changed Manually / Through Investigation:** Added explicit Express types (`Request`, `Response`, `NextFunction`), omitted restrictive `CORP` so CORS governs cross-origin `fetch()` cleanly, and verified with `npm --prefix functions run build` and `express.security.test.ts` Test 1.
- **Relevant Git Commit:** `06ab34f` (`security: harden CORS allowlist, security headers, and Express API adapters`)

---

### Entry 3 — Authorization Ordering in Sharing & File Magic-Byte Validation
- **Date:** 2026-12-10
- **Prompt / Task Given to AI:** Verify G1/G3/G4 authorization enforcement in `sharingHandlers.ts` (including non-owner sharing/self-grant attempts) and server-side file upload validation in `uploadHandlers.ts` / `validation.ts`.
- **What AI Generated / Recommended:** Added `validateFileSignature` in `functions/src/utils/validation.ts` to inspect magic bytes (`%PDF-`, PNG, JPEG, WebP, ZIP/OOXML, OLE2, UTF-8/JSON, and reject `MZ`/`ELF` executables) inside `handleUploadDocumentBytes`. Also wrote HTTP integration tests for unauthorized sharing.
- **What Was Wrong, Incomplete, or Potentially Dangerous:** Writing the HTTP security test (`express.security.test.ts` Test 2) uncovered a genuine authorization ordering flaw in `functions/src/handlers/sharingHandlers.ts`: `handleGrantDocumentAccess` called `adminAuth.getUserByEmail(recipientEmail)` and checked `recipientUser.uid === actor.uid` (`400 INVALID_RECIPIENT`) *before* checking document existence and `assertOwnerOrAdmin(docData.ownerId, actor)` (`403 FORBIDDEN`). As a result, a non-owner attempting to share User A's document with themselves received `400` instead of `403`, and an attacker could probe whether arbitrary emails had registered TrustVault accounts (`404 RECIPIENT_NOT_FOUND`).
- **What Was Changed Manually / Through Investigation:** Refactored `handleGrantDocumentAccess` to fetch `documents/{documentId}`, verify `assertOwnerOrAdmin(preDocData.ownerId, actor)`, and confirm `status === 'ACTIVE'` *before* calling `adminAuth.getUserByEmail(recipientEmail)`. Re-ran `npm --prefix functions test` and confirmed `403 FORBIDDEN` and all 21 tests pass.
- **Relevant Git Commit:** `8df3538` (`security: enforce ownership before recipient lookup and validate upload signatures`)

---

### Entry 4 — Audit Trail Scoping, Admin Access Rules, and Cryptographic Chain Verification (G5)
- **Date:** 2026-12-10
- **Prompt / Task Given to AI:** Inspect `auditService.ts`, `firestore.rules`, and audit endpoints against G5 requirements (append-only enforcement, owner and administrator read access, duplicate prevention, concurrent sequence integrity, and tamper detection).
- **What AI Generated / Recommended:** Added `functions/src/handlers/auditHandlers.ts` with `GET /getAuditLogs` (user-scoped for ordinary users, global for active admins) and `GET /verifyAuditIntegrity` (admin-only verification of `auditLogs`, `auditCheckpoints`, and `auditChain/head` via `verifyAuditChain`), plus `isActiveAdmin()` read access on `/auditLogs` in `firestore.rules` while preserving `allow create, update, delete: if false`.
- **What Was Wrong, Incomplete, or Potentially Dangerous:** Initially considered exposing `verifyAuditIntegrity` to document owners, which would leak cross-tenant audit entry hashes/counts because the global hash chain links events across all users. Also verified that `firestore.rules` still blocks all client `create`/`update`/`delete` on `/auditLogs` even for active admins.
- **What Was Changed Manually / Through Investigation:** Restricted `verifyAuditIntegrity` strictly to active admins (`403 FORBIDDEN` for ordinary users), validated `firestore.rules` with `eslint firestore.rules`, and proved tamper detection in both `express.security.test.ts` and `emulator.express.test.ts`.
- **Relevant Git Commit:** `31ce1f4` (`security: add scoped audit endpoints, admin integrity check, and admin read rules`)

---

### Entry 5 — Functional Completion in UI & Client MIME Handling
- **Date:** 2026-12-10
- **Prompt / Task Given to AI:** Complete remaining functional UI workflows (`MyDocumentsPage`, `SharedWithMePage`, `SharingManagementPage`, `AuditTrailPage`, `firestoreService.ts`, `functionsClient.ts`) without redesigning existing TrustVault branding.
- **What AI Generated / Recommended:** Added Document Details modals to `MyDocumentsPage.tsx` and `SharedWithMePage.tsx`, search filtering to `SharingManagementPage.tsx`, an admin-gated "Verify Chain (Admin)" action on `AuditTrailPage.tsx`, deterministic sequence sorting + lowercase email normalization in `firestoreService.ts`, and extension-based MIME fallback in `functionsClient.ts` when browsers report empty `file.type`.
- **What Was Wrong, Incomplete, or Potentially Dangerous:** Client MIME inference alone cannot be trusted for security; server-side `ALLOWED_MIME_TYPES` + `validateFileSignature` remains the authoritative enforcement boundary.
- **What Was Changed Manually / Through Investigation:** Verified frontend TypeScript compilation (`npm run lint`) and production bundle (`npm run build`).
- **Relevant Git Commit:** `043e9de` (`feat: add document details modals, share filtering, MIME fallback, and audit UI`)

---

### Entry 6 — Live Firebase Emulator & HTTP Express Security Verification
- **Date:** 2026-12-10
- **Prompt / Task Given to AI:** Execute comprehensive security tests across all 15 required test categories using both real HTTP requests against the Express server and live Firebase Emulators (Auth, Firestore, Storage).
- **What AI Generated / Recommended:** Created `functions/test/express.security.test.ts`, `functions/test/rules.emulator.test.ts`, and `functions/test/emulator.express.test.ts`, plus signature-spoofing tests in `functions/test/unit.security.test.ts`.
- **What Was Wrong, Incomplete, or Potentially Dangerous:**
  1. First run of `rules.emulator.test.ts` failed because `Timestamp.now()` from `firebase-admin/firestore` was passed into the web client Firestore SDK (`withSecurityRulesDisabled`).
  2. First combined emulator run failed in `emulator.express.test.ts` because `rules.emulator.test.ts` had seeded a dummy `auditLogs/evt_1` record that `verifyAuditIntegrity` flagged as tampered!
  3. Token revocation test initially slept 1.1s *after* `revokeRefreshTokens`, failing when `signInWithPassword` and `revokeRefreshTokens` fell within the same Unix second (`auth_time === tokensValidAfterTime`).
- **What Was Changed Manually / Through Investigation:** Switched `rules.emulator.test.ts` to client `Date`/`serverTimestamp()`, added emulator Firestore state reset in `before()`, moved the 1.1s clock advance *before* `revokeRefreshTokens`, and ran all tests under `firebase emulators:exec` with Java 21 (passing 3/3 rules tests + 1/1 end-to-end emulator Express test, and 21/21 unit/R2/HTTP tests).
- **Relevant Git Commit:** `d91e736` (`test: add HTTP Express security suite and Firebase Emulator integration tests`)

---

### Entry 7 — Deployment Manifests & Threat Model Alignment
- **Date:** 2026-12-10
- **Prompt / Task Given to AI:** Prepare Render (`render.yaml`) and Vercel (`vercel.json`) deployment configurations and bring `THREATS.md`, `README.md`, and `PROMPTS.md` up to date with accurate architecture and honest limitations.
- **What AI Generated / Recommended:** Created `render.yaml` and `vercel.json`, updated `.env.example` and `.gitignore`, rewrote `THREATS.md` to cover all 15 threats with attack scenarios, impacts, protections, source files, test evidence, and honest limitations, and updated `README.md` with accurate R2/Render/Vercel setup and test commands.
- **What Was Wrong, Incomplete, or Potentially Dangerous:** Live production deployment to Render, Vercel, and Cloudflare R2 cannot be completed autonomously without the user's account credentials and secrets (`FIREBASE_SERVICE_ACCOUNT`, `R2_*`, `AUDIT_HMAC_SECRET`, GitHub remote).
- **What Was Changed Manually / Through Investigation:** Kept all secrets out of Git, documented exact manual steps for Render, Vercel, R2, and Firebase, and labeled live public deployment as `UNVERIFIED` until credentials are configured and deployed.
- **Relevant Git Commit:** `064d3d4` (`chore: add Render/Vercel deployment configs and update THREATS/README docs`)

---

### Entry 8 — Migration from Cloudflare R2 to Private Supabase Storage & Build Fixes
- **Date:** 2026-12-11
- **Prompt / Task Given to AI:** Remove Cloudflare R2 and `@aws-sdk/client-s3`, implement private Supabase Storage (`trustvault-documents`) using `@supabase/supabase-js` v2.120.0 while preserving Firebase Auth, Firestore, and all security/audit invariants, fix Vite config and build/lint/test issues, and update tests and documentation.
- **What AI Generated / Recommended:**
  - Implemented `functions/src/services/supabaseStorageService.ts` (`SupabaseStorageService`, `getSupabaseConfigFromEnv`) preserving `PrivateStorageService` (`putObject`, `headObject`, `getObjectStream`, `deleteObject`), converting Web `ReadableStream` from `download(path).asStream()` via `Readable.fromWeb(...)`, and handling structured Supabase storage errors (`status`, `statusCode`, `code`) without creating public or signed URLs.
  - Added `supabaseServiceRoleKey` (`defineSecret('SUPABASE_SERVICE_ROLE_KEY')`) in `functions/src/config/firebase.ts` and bound it in `functions/src/index.ts` strictly to the four storage functions (`uploadDocumentBytes`, `confirmDocumentUpload`, `getAuthorizedDocumentAccess`, `deleteDocumentSecure`).
  - Created non-destructive bucket configuration migration `supabase/migrations/20261211000000_create_trustvault_private_bucket.sql` (`trustvault-documents`, `public = false`, 25 MB limit, matching MIME allowlist, no permissive client RLS policies) and aligned `MAX_UPLOAD_SIZE_BYTES` to 25 MB across backend, Express parsers, `.env.example`, `render.yaml`, and `UploadDocumentModal.tsx`.
  - Replaced `r2StorageService.ts` / `r2.security.test.ts` with `supabaseStorageService.ts` / `supabase.security.test.ts`, updated `express.security.test.ts`, `emulator.express.test.ts`, `trustvault.emulator.test.ts`, frontend UI labels, `README.md`, and `THREATS.md`, fixed `__dirname` -> `import.meta.dirname` in `vite.config.ts`, and uninstalled `@aws-sdk/client-s3`.
- **What Was Wrong, Incomplete, or Potentially Dangerous:**
  - Live Supabase Storage integration, Render/Vercel production deployment, and Firebase Emulator suite execution cannot run in this session without live Supabase credentials/deployment and a globally installed `firebase` CLI (`npm --prefix functions run test:emulator:express` reported `'firebase' is not recognized`).
  - `functions/package.json` still reports 8 moderate `npm audit` findings in transitive `uuid < 11.1.1` under `firebase-admin@13` (not exploited by TrustVault; skipped `npm audit fix --force` to avoid breaking `firebase-admin` major upgrade).
- **What Was Changed Manually / Through Investigation:** Verified `npm.cmd run lint`, `npm.cmd run build` (zero Vite config warnings), `npx.cmd eslint firestore.rules`, `npm.cmd --prefix functions run build`, and `npm.cmd --prefix functions test` (21/21 passing using mocked Supabase `StorageFileApi` and in-memory harnesses), leaving live Supabase bucket provisioning and deployment marked for manual operator completion.
- **Relevant Git Commit:** Pending commit on `main` following verification.
