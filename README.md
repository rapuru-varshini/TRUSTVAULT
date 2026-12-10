# TrustVault — Secure Document Sharing System

TrustVault is a secure confidential document-sharing application built around zero-trust client assumptions: authentication, ownership checks, `VIEW` vs `DOWNLOAD` permission enforcement, immediate revocation, private object storage streaming, and SHA-256/HMAC tamper-evident audit logging are all enforced server-side.

## Features

- **Authentication & Verification:** Firebase Authentication (Email/Password) with mandatory verified email enforcement before protected vault operations.
- **Private Document Storage:** Files are stored in a private Cloudflare R2 bucket via `@aws-sdk/client-s3` with zero public URLs and zero presigned URLs.
- **Controlled Sharing:** Owners can share documents with registered users under explicit `VIEW` (inline preview only, API download blocked) or `DOWNLOAD` permissions.
- **Immediate Revocation:** Revoking a share updates Firestore transactionally; every subsequent view/download re-verifies live permission before opening any R2 stream.
- **Secure Resumable Deletion:** Locks document state (`DELETING`), revokes active shares in bounded batches, deletes the R2 object, and writes one `DELETE` audit record.
- **Tamper-Evident Audit Trail:** Append-only audit logs with monotonic sequence numbers, SHA-256 hash chaining, HMAC-SHA256 checkpoints, and an admin-only chain integrity verification endpoint (`GET /verifyAuditIntegrity`).
- **Full Document Management UI:** Responsive React 19 interface with Dashboard, My Documents (Details, View, Download, Share, Delete), Shared With Me, Sharing Management, Audit Trail, and Profile pages.

## Architecture

```text
Browser (React 19 SPA on Vercel)
  │
  ├──► Firebase Authentication (Email/Password + ID Tokens)
  ├──► Cloud Firestore (Read-only scoped listeners; client writes to privileged collections blocked)
  └──► Node.js Express Backend on Render (or Cloud Functions 2nd Gen)
         ├── Verifies ID tokens + revocation (Firebase Admin SDK)
         ├── Enforces ownership, VIEW/DOWNLOAD, and immediate revocation in Firestore transactions
         ├── Streams private bytes to/from Cloudflare R2 (never exposes R2 keys or presigned URLs)
         └── Appends SHA-256 hash-chained & HMAC-signed audit events
```

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React 19, TypeScript, Tailwind CSS v4, Vite (Vercel-ready via `vercel.json`) |
| Backend | Node.js 22, Express (`functions/src/server.ts`), Firebase Cloud Functions 2nd Gen (`functions/src/index.ts`) |
| Authentication | Firebase Authentication (`firebase` / `firebase-admin`) |
| Database | Cloud Firestore (named database `ai-studio-f31c96ed-9931-4645-b0f3-c04ced823f86`) |
| Private Storage | Cloudflare R2 (`@aws-sdk/client-s3`) |
| Security Testing | Node.js `tsx --test` unit, HTTP Express integration, and Firebase Emulator rules tests |

## Installation

```powershell
# 1. Install frontend/root dependencies
npm.cmd install --legacy-peer-deps

# 2. Install and build backend handlers
npm.cmd --prefix functions install --legacy-peer-deps
npm.cmd --prefix functions run build
```

## Environment Variables

Copy `.env.example` to `.env` for local backend execution (never commit `.env`, `functions/.secret.local`, or service account JSON files).

| Variable | Side | Purpose |
|---|---|---|
| `AUDIT_HMAC_SECRET` | Server-only | Minimum 32-character random secret for HMAC-SHA256 audit checkpoints |
| `FIREBASE_PROJECT_ID` | Server-only | Firebase project ID (`gen-lang-client-0177273380`) |
| `FIRESTORE_DATABASE_ID` | Server-only | Named Firestore database ID (`ai-studio-f31c96ed-9931-4645-b0f3-c04ced823f86`) |
| `FIREBASE_SERVICE_ACCOUNT` | Server-only | Single-line JSON Firebase service account key (for Render/local Node) |
| `R2_ACCOUNT_ID` | Server-only | Cloudflare R2 account ID |
| `R2_ACCESS_KEY_ID` | Server-only | Scoped Cloudflare R2 S3 access key ID |
| `R2_SECRET_ACCESS_KEY` | Server-only | Scoped Cloudflare R2 S3 secret access key |
| `R2_BUCKET_NAME` | Server-only | Private Cloudflare R2 bucket name |
| `APP_URL` / `ALLOWED_ORIGINS` | Server-only | Allowed browser origin(s) for CORS (e.g., your Vercel URL) |
| `MAX_UPLOAD_SIZE_BYTES` | Server-only | Max upload size in bytes (default `52428800` / 50 MB) |
| `UPLOAD_SESSION_TTL_MS` | Server-only | Single-use upload session TTL in ms (default `300000` / 5 min) |
| `VITE_FUNCTIONS_BASE_URL` | Frontend (public) | Backend API base URL (`/api` locally, or `https://<render-service>.onrender.com/api`) |
| `VITE_USE_EMULATOR` | Frontend (public) | Set `true` only when connecting to local Firebase Emulators |

## Local Development

```powershell
# Build backend handlers and start Express + Vite dev middleware on http://localhost:3000
npm.cmd --prefix functions run build
npm.cmd run dev
```

## Testing

```powershell
# Frontend typecheck & production build
npm.cmd run lint
npm.cmd run build

# Firestore rules static lint
npx.cmd eslint firestore.rules

# Backend TypeScript build + unit, R2, and HTTP Express security test suites
npm.cmd --prefix functions run build
npm.cmd --prefix functions test

# Firestore & Storage rules tests against local Firebase Emulators (requires Java 21)
npx.cmd firebase-tools emulators:exec --project demo-trustvault --only auth,firestore,storage "functions\node_modules\.bin\tsx.cmd --test functions/test/rules.emulator.test.ts"
```

## Deployment Instructions (Render Backend + Vercel Frontend)

Because Firebase Cloud Functions 2nd Gen requires the Blaze billing plan, TrustVault is preconfigured for free-tier deployment on **Render** (backend API) + **Vercel** (frontend SPA) with **Firebase Spark** (Auth + Firestore) and **Cloudflare R2** (private object storage):

1. **Firebase Setup**:
   - Enable **Email/Password** under Firebase Authentication -> Sign-in method.
   - Deploy `firestore.rules`, `firestore.indexes.json` (on database `ai-studio-f31c96ed-9931-4645-b0f3-c04ced823f86`), and `storage.rules`.
   - Generate a Firebase Admin Service Account key JSON under Project Settings -> Service Accounts.
2. **Cloudflare R2 Setup**:
   - Create a private Standard R2 bucket (no public `r2.dev` domain).
   - Create an R2 API token scoped with Object Read & Write for that bucket only.
3. **Deploy Backend on Render (`render.yaml`)**:
   - Connect the private GitHub repository to Render (Blueprint / Web Service using `render.yaml`).
   - Set secret environment variables in Render Dashboard: `AUDIT_HMAC_SECRET`, `FIREBASE_SERVICE_ACCOUNT`, `R2_ACCOUNT_ID`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, `R2_BUCKET_NAME`, and `APP_URL` (your Vercel URL).
   - Verify health endpoint: `GET https://<your-render-service>.onrender.com/api/health`.
4. **Deploy Frontend on Vercel (`vercel.json`)**:
   - Import the private GitHub repository in Vercel (`npm run build`, output `dist`).
   - Set `VITE_FUNCTIONS_BASE_URL=https://<your-render-service>.onrender.com/api` and `VITE_USE_EMULATOR=false`.
   - Update `APP_URL` on Render if your final Vercel domain differs, and add your Vercel domain to Firebase Authentication -> Authorized domains.

## Security Design & Limitations

See [THREATS.md](THREATS.md) for the complete 15-threat model, implemented server-side controls, test evidence, and honest residual limitations (including unrecallable previously downloaded bytes, post-authentication `LOGIN` auditing, and privileged cloud-admin database access).

## Demo Account Usage

No hardcoded demo credentials are shipped in this repository. To evaluate the application, register two independent accounts (e.g., Owner and Recipient) on the registration screen, verify their email addresses, and test upload, `VIEW`, `DOWNLOAD`, immediate revocation, deletion, and audit trail isolation end-to-end.
