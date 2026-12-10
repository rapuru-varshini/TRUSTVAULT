# AI Development Prompt Log — TrustVault

## AI Tools Used

- ChatGPT: Used to develop, refine and troubleshoot prompts, security requirements, implementation instructions and testing steps.
- Google AI Studio: Used to apply the prompts, generate and modify application code, and develop the TrustVault application.
- VS Code and PowerShell: Used to inspect files, configure the local environment, run builds and execute security tests.

## Development History

### 1. Initial Project Development
**Date:** 2026-12-08  
**Tools:** ChatGPT and Google AI Studio

ChatGPT helped prepare prompts describing the TrustVault secure document-sharing requirements. These prompts were pasted into Google AI Studio to build the initial application structure, authentication screens, document pages and Firebase integration.

### 2. Server-Side Security Implementation
**Date:** 2026-12-08  
**Tools:** ChatGPT and Google AI Studio

Prompts were prepared to implement server-side authentication and authorization, ownership checks, secure document sharing, VIEW and DOWNLOAD permissions, and access-control enforcement. Google AI Studio was used to apply the implementation instructions.

### 3. Upload and Sharing Security
**Date:** 2026-12-08  
**Tools:** ChatGPT and Google AI Studio

Prompts focused on private document uploads, upload-session validation, replay protection, permission checks, sharing and revocation. The implementation was refined to prevent unauthorized access and repeated upload confirmation.

### 4. Security Review and Remediation
**Date:** 2026-12-08  
**Tools:** ChatGPT and Google AI Studio

ChatGPT helped identify security weaknesses and prepare corrective prompts. These included audit HMAC secret handling, login auditing, concurrent access and revocation, secure deletion, upload recovery and audit integrity. The resulting changes were applied through Google AI Studio.

### 5. Security Testing and Debugging
**Date:** 2026-12-08  
**Tools:** ChatGPT, Google AI Studio, VS Code and PowerShell

ChatGPT guided local environment setup and emulator testing. Java and Node.js 22 were configured, and the Firebase emulators were used to execute the security test suite. Test failures were investigated and corrected before the final successful run.

### 6. Final Verification and Documentation
**Date:** 2026-12-08  
**Tools:** ChatGPT, VS Code and PowerShell

The Functions TypeScript build and frontend production build completed successfully. The security threat model was documented in THREATS.md, and the emulator security suite completed with 13 passing tests and zero failures.

### 7. Completion Fixes & Spark Compatibility Refinement
**Date:** 2026-12-08  
**Tools:** Google AI Studio

Added `firestore.indexes.json` for active `shares` queries on the named Firestore database (`ai-studio-f31c96ed-9931-4645-b0f3-c04ced823f86`), fixed frontend state bugs (`SharingManagementPage` stale ID, `ProfilePage` async profile sync, `MyDocumentsPage` owner View/Download actions, `AuthContext` visible `LOGIN` audit failure notice, removed blocked `test/connection` probe), added a Spark-compatible Express server (`server.ts`) reusing existing compiled handlers from `functions/lib/`, and restored root documentation (`README.md`, `THREATS.md`, `PROMPTS.md`) with honest Firebase Spark deployment notes.

## AI Limitations and Corrections

- Initial generated code required additional security review before it was suitable for the intended requirements.
- Some backend operations needed stronger server-side authorization and transaction handling.
- Audit logging and upload lifecycle handling required additional safeguards.
- Local emulator configuration required troubleshooting before tests could run successfully.
- Generated code and AI suggestions were checked through builds, emulator tests and source inspection rather than being accepted without verification.

## Verification Note

This log describes the actual workflow at a high level. It does not claim that every entry is a verbatim prompt transcript. Git commit links will be added after the corresponding commits are created.
