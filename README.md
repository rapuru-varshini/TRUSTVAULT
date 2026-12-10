# TrustVault — Secure Document Sharing System

TrustVault is a secure document-sharing application designed to protect private documents through server-side authentication, authorization, controlled sharing permissions, secure revocation, and tamper-evident audit logging.

## Features

- **Authentication:** Firebase Authentication with email and password.
- **Private document storage:** Documents remain private by default.
- **Controlled sharing:** Share documents with specific users using VIEW or DOWNLOAD permissions.
- **Server-side authorization:** Every protected document operation is validated by server-side handlers.
- **Immediate revocation:** Revoked permissions are checked against current server-side access records.
- **Secure deletion:** Owner-authorized deletion with recovery-aware lifecycle handling.
- **Audit trail:** Records document uploads, sharing, revocation, access and deletion, with HMAC-based integrity verification.
- **Document management:** My Documents (with owner View, Download, Share, and Delete actions) and Shared With Me views.
- **Security testing:** Firebase Emulator integration tests and unit security tests.

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React 19, TypeScript |
| Build tool | Vite |
| Authentication | Firebase Authentication |
| Database | Cloud Firestore (named database `ai-studio-f31c96ed-9931-4645-b0f3-c04ced823f86`) |
| File storage | Firebase Cloud Storage |
| Backend | Firebase Cloud Functions 2nd Gen (with optional Spark-compatible Express adapter `server.ts` reusing `functions/lib/handlers/*`) |
| Backend runtime | Node.js 22 |
| Security testing | Firebase Emulator Suite & Node.js unit security suite |
| Language | TypeScript |

## Architecture

The browser is treated as an untrusted client. It does not determine document ownership, administrator privileges, or sharing permissions.

Protected operations follow this flow:

1. The user authenticates through Firebase Authentication.
2. The frontend sends an authenticated request with a Firebase ID token to the backend endpoints (`/api/*` when using the Express adapter with `VITE_FUNCTIONS_BASE_URL=/api`, local emulators when `VITE_USE_EMULATOR=true`, or Cloud Functions URLs when deployed).
3. The backend verifies the Firebase ID token.
4. The backend checks ownership, recipient permissions and document state.
5. Authorized operations interact with Firestore and private Cloud Storage.
6. Security-relevant operations are recorded in the audit trail.

Direct client access to private document storage is denied by the Storage security rules.

## Project Structure

```text
TrustVault/
├── src/
│   ├── components/
│   ├── context/
│   ├── firebase/
│   ├── pages/
│   ├── services/
│   └── types/
├── functions/
│   ├── src/
│   │   ├── config/
│   │   ├── handlers/
│   │   ├── middleware/
│   │   ├── services/
│   │   └── utils/
│   ├── test/
│   └── package.json
├── server.ts
├── firestore.rules
├── firestore.indexes.json
├── storage.rules
├── firebase.json
├── THREATS.md
├── PROMPTS.md
└── README.md
```

## Prerequisites

- Node.js 22
- Java 21 (required to run the Firebase Emulator Suite locally)
- npm
- Firebase project configuration

## Local Setup

### 1. Install frontend dependencies

From the project root:

```powershell
npm.cmd install --legacy-peer-deps
```

### 2. Install and build backend handlers

```powershell
cd functions
npm.cmd install --legacy-peer-deps
npm.cmd run build
cd ..
```

### 3. Configure Firebase

Configure Firebase Authentication with the Email/Password provider.

Verify that `firebase-applet-config.json` points to the intended Firebase project and named Firestore database (`ai-studio-f31c96ed-9931-4645-b0f3-c04ced823f86`).

Never commit service-account credentials, production secrets, or local secret files, and never place Firebase Admin credentials or `AUDIT_HMAC_SECRET` in frontend code or `VITE_*` variables.

### 4. Configure the local audit secret

Create a local `functions/.secret.local` file (or server environment variable for `server.ts`) containing:

```text
AUDIT_HMAC_SECRET=YOUR_RANDOM_SECRET_OF_AT_LEAST_32_CHARACTERS
```

Use a cryptographically random secret. This file is excluded by `.gitignore`.

For Cloud Functions deployment (if using a plan that supports Cloud Functions), configure the secret through Firebase Secret Manager rather than committing it to the repository.

### 5. Start the application

From the project root:

```powershell
npm.cmd run dev
```

`server.ts` starts on port `3000`, mounts Vite middleware for the React frontend, and exposes the `/api/*` backend routes reusing the compiled handlers in `functions/lib/`.

```text
http://localhost:3000
```

## Build and Test

### Frontend typecheck and production build

From the project root:

```powershell
npm.cmd run lint
npm.cmd run build
```

### Backend TypeScript build and unit security tests

From the `functions` directory (or via `--prefix functions` from root):

```powershell
npm.cmd --prefix functions run build
./functions/node_modules/.bin/tsx --test functions/test/unit.security.test.ts
```

### Run emulator integration tests

From the `functions` directory, configure the local test environment:

```powershell
$env:GCLOUD_PROJECT = "demo-trustvault"

$secretLine = Get-Content .\.secret.local
$env:AUDIT_HMAC_SECRET = ($secretLine -replace '^AUDIT_HMAC_SECRET=', '')
```

Execute the Firebase Emulator integration tests (requires Java 21 installed on `PATH`):

```powershell
.\node_modules\.bin\firebase.cmd emulators:exec --project demo-trustvault --only auth,firestore,storage,functions "node_modules\.bin\tsx.cmd --test test/trustvault.emulator.test.ts"
```

The emulator tests cover authentication, ownership checks, sharing permissions, revocation, upload validation, deletion, audit integrity, concurrent requests, and direct client access restrictions.

## Security Documentation

See [THREATS.md](THREATS.md) for the threat model, security controls, test evidence, residual risks, and deployment checklist.

See [PROMPTS.md](PROMPTS.md) for the AI-assisted development workflow and corrections.

## Local Verification Results

**Verification date:** 8 December 2026

| Verification | Result | Notes |
|---|---|---|
| Frontend TypeScript check (`npm run lint`) | Passed | Executed cleanly |
| Frontend production build (`npm run build`) | Passed | Built `dist/` |
| Firestore rules lint (`npx eslint firestore.rules`) | Passed | No rule lint errors |
| Cloud Functions TypeScript build (`npm --prefix functions run build`) | Passed | Compiled `functions/lib/` |
| Unit security tests (`unit.security.test.ts`) | 9 passed, 0 failed | Verified validation, fail-closed HMAC secret, audit chain, stream delivery audit accuracy |
| Emulator integration tests (`trustvault.emulator.test.ts`) | Requires Java 21 locally | Previously passed 13/13 in local Java 21 emulator environment; cannot spawn `java` inside this headless Linux sandbox (`java: not found`) |

These are local development and test results. They are not a third-party penetration-test certification or proof of production deployment.

## Firebase Spark (Free) Plan Limitation & Deployment Reality

- **Cloud Functions 2nd Gen and Firebase Secret Manager are NOT available on the Firebase Spark (free) plan.** Deploying only Firebase Hosting and Firestore/Storage rules on Spark does **not** deploy the 8 privileged backend endpoints (`recordLoginAudit`, `requestDocumentUpload`, `uploadDocumentBytes`, `confirmDocumentUpload`, `grantDocumentAccess`, `revokeDocumentAccess`, `getAuthorizedDocumentAccess`, `deleteDocumentSecure`).
- When the backend endpoints are not deployed or reachable, TrustVault fails closed rather than bypassing security checks or fabricating fake local operations:
  - Protected document uploads, owner/recipient View & Download streams, sharing, revocation, and secure deletion show an explicit backend-unavailable warning.
  - Client sign-in via Firebase Authentication displays an explicit warning banner (`LOGIN Audit Event Not Recorded`) whenever `recordLoginAudit` cannot be recorded.
- **Options without enabling Firebase Blaze billing:**
  1. **Local Firebase Emulator Suite**: Run Auth, Firestore, Storage, and Functions emulators locally with `VITE_USE_EMULATOR=true`.
  2. **Express Backend Adapter (`server.ts`)**: Run `server.ts` on a Node.js host with server-side `AUDIT_HMAC_SECRET`, server-side Firebase Admin credentials (`GOOGLE_APPLICATION_CREDENTIALS` or ADC), and `VITE_FUNCTIONS_BASE_URL=/api`. Never expose Admin credentials or `AUDIT_HMAC_SECRET` in `VITE_*` variables.
- **Composite Indexes (`firestore.indexes.json`)**: Deploy `firestore.indexes.json` to the named Firestore database `ai-studio-f31c96ed-9931-4645-b0f3-c04ced823f86` so active `shares` queries (`recipientEmail + status`, `documentId + status`) succeed in Cloud Firestore.

## Security Considerations and Limitations

- Previously delivered document bytes cannot be recalled after access is revoked.
- Failed login attempts are not fully covered by the post-authentication LOGIN audit endpoint.
- A privileged cloud administrator with access to both Firestore and the HMAC secret could potentially rewrite the audit chain.
- Firestore and Cloud Storage do not provide a shared distributed transaction.
- Production IAM, secrets, monitoring, and deployment configuration require separate verification.

## Deployment Checklist

Before production deployment:

1. Configure Firebase Authentication (Email/Password provider).
2. Review and deploy `firestore.rules`, `firestore.indexes.json` (on named database `ai-studio-f31c96ed-9931-4645-b0f3-c04ced823f86`), and `storage.rules`.
3. Provision the backend runtime (Express server with server-side `AUDIT_HMAC_SECRET` & Firebase Admin credentials, or Cloud Functions with Firebase Secret Manager if using a Functions-capable environment).
4. Configure allowed CORS origins (`APP_URL` on backend if using a custom domain).
5. Perform manual owner, recipient, VIEW, DOWNLOAD, revoke, and delete tests against the deployed environment, and verify `LOGIN` audit events are recorded.

Production deployment must be verified separately; successful local builds do not establish that the backend is live-deployed.

## Project Purpose

TrustVault demonstrates secure document sharing through server-side access control, controlled permissions, revocation, private storage, and tamper-evident audit logging.
