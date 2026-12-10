# Security Summary

**Reviewed Files**: 26
**Issues Resolved**: 7

### Issues Resolved
| Area | File | Line | What Was Happening | Impact | Status | How It Was Fixed |
|---|---|---|---|---|---|---|
| Audit Signing Secret Fallback | `functions/src/config/firebase.ts` | 67 | Audit checkpoint signatures fell back to a random in-memory key when `AUDIT_HMAC_SECRET` was missing or short, breaking verification across function restarts and allowing fail-open behavior. | High | Fixed | Removed the ephemeral key fallback, bound Firebase Secret Manager (`defineSecret('AUDIT_HMAC_SECRET')`), attached it to every Cloud Function, and enforced fail-closed validation requiring at least 32 characters. |
| Missing & Same-Second Login Auditing | `functions/src/handlers/authHandlers.ts` | 1 | Successful sign-ins did not emit server-verified `LOGIN` audit events, and `auth_time`-only deduplication could collapse distinct sign-ins within the same Unix second. | Medium | Fixed | Added `POST /recordLoginAudit` deriving identity and `auth_time` exclusively from verified Firebase ID tokens, using server timestamps and `loginAttemptId` / token-digest scoped idempotency to prevent duplicates, same-second collisions, or client forgery. |
| Concurrent Upload Token Replay | `functions/src/handlers/uploadHandlers.ts` | 134 | `uploadDocumentBytes` checked and updated the session status outside a transaction around the Storage write, allowing concurrent replay of a single-use upload token. | High | Fixed | Wrapped session claim (`ISSUED` -> `UPLOADING`) in a Firestore transaction prior to Storage writes, added `UPLOAD_FAILED` recovery, and required `BYTES_UPLOADED` and `PENDING_UPLOAD` inside `confirmDocumentUpload`. |
| Non-Atomic Access, Stream Failure & Revocation Window | `functions/src/handlers/accessHandlers.ts` | 124 | Permission verification and `VIEW`/`DOWNLOAD` audit logging occurred before stream delivery began, creating a race with concurrent revocation and logging false `SUCCESS` events if Storage failed pre-delivery. | High | Fixed | Split access auditing into `ACCESS_STARTED` (written atomically inside the Phase 3 linearization transaction), `VIEW`/`DOWNLOAD` `SUCCESS` (written only after clean stream completion), and `ACCESS_FAILED` (written on Storage errors or aborted streams), while deferring HTTP `200` headers until the first bytes arrive. |
| Document Deletion Race & >450-Share Limit | `functions/src/handlers/deleteHandlers.ts` | 22 | Concurrent delete calls could overwrite completion metadata during Phase 3, and revoking more than ~498 shares in one transaction could exceed Firestore's 500-write transaction limit. | Medium | Fixed | Revokes active shares in bounded, resumable transactions (`DELETE_SHARE_BATCH_LIMIT = 400`), deletes Storage bytes before Phase 3, re-verifies zero remaining `ACTIVE` shares inside Phase 3, and keeps concurrent retries idempotent. |
| Partial Audit Field Hashing | `functions/src/services/auditService.ts` | 47 | `computeEntryHash` omitted `actorEmail`, `ownerId`, `targetEmail`, `permission`, and `details`, leaving those fields outside the hash chain; no end-to-end chain verifier existed. | Medium | Fixed | Expanded canonical hashing to cover all audit fields and added `verifyAuditChain` to detect missing, reordered, modified, duplicate, or invalid-secret entries. |
| Implicit Internal Collection Denials | `firestore.rules` | 106 | Privileged backend collections (`admins`, `uploadSessions`, `auditChain`, `auditCheckpoints`) relied only on the global fallback rule. | Low | Fixed | Added explicit `allow read, write: if false;` rules for all four backend-only collections and redeployed `firestore.rules`. |

### Safeguards Verified
| Area | File | How It's Protected |
|---|---|---|
| Token & Identity Verification | `functions/src/middleware/auth.ts` | Every backend endpoint verifies the Firebase ID token (`verifyIdToken(token, true)`) with revocation checking and derives `uid`, `email`, and `authTime` strictly from the verified token. |
| Role & Ownership Enforcement | `functions/src/middleware/auth.ts` | Document share, revoke, and delete endpoints check ownership or trusted server-side `admins/{uid}` membership (`active === true`), rejecting self-assigned admin writes and client-supplied roles. |
| Private File Storage Isolation | `storage.rules` | Denies all direct client reads and writes (`allow read, write: if false;`), ensuring confidential files never receive public URLs or permanent download tokens and stream only through authenticated Cloud Functions. |
| Permission Granularity | `functions/src/handlers/accessHandlers.ts` | Enforces `VIEW` vs `DOWNLOAD` strictly on the server, returning HTTP `403` and logging `ACCESS_DENIED` whenever a `VIEW` recipient requests `DOWNLOAD` or access is revoked. |
| Client Secret Isolation | `src/services/functionsClient.ts` | No admin SDK credentials or HMAC secrets are present in `src/` or frontend environment variables; `AUDIT_HMAC_SECRET` remains strictly server-side via Firebase Secret Manager. |

## PoC Verification

### Ephemeral Audit Secret Fallback (Fail-Closed Enforcement)

#### Summary
| Field | Value |
|---|---|
| Issue Type | Insecure Secret Fallback |
| Impact | High |
| Affected File | `functions/src/config/firebase.ts:67` |
| Test Scenario | Call `getAuditHmacSecret()` with `AUDIT_HMAC_SECRET` unset, shorter than 32 characters, or set to a placeholder (`MY_AUDIT_HMAC_SECRET`), then verify cross-restart and wrong-secret behavior. |

#### How It Was Fixed
Removed the `crypto.randomBytes(32)` ephemeral fallback and bound `defineSecret('AUDIT_HMAC_SECRET')` via Firebase Secret Manager. Any missing, placeholder, or sub-32-character secret now fails closed with an `AUDIT_SECRET_MISCONFIGURED` error (`HTTP 500`).

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `computeCheckpointMac` or `verifyAuditChain` calls `getAuditHmacSecret()`. | Enters secret resolver in `functions/src/config/firebase.ts:96`. |
| 2 | `validateAuditHmacSecretValue` checks non-empty string, length >= 32, and disallow list (`functions/src/config/firebase.ts:76`). | Missing or weak secret immediately throws `ApiError(500, 'AUDIT_SECRET_MISCONFIGURED')`. |
| 3 | When a valid >=32-character secret is restored after a simulated restart, `verifyCheckpointMac` passes; an incorrect secret returns `false`. | **Handled Safely** |

#### Conclusion
**Fix Verified** - Audit checkpoint signing and verification cannot silently fall back to an ephemeral key and fail closed whenever `AUDIT_HMAC_SECRET` is absent or invalid.

---

### Concurrent Revocation vs Document Access Race

#### Summary
| Field | Value |
|---|---|
| Issue Type | Authorization Check Race Condition |
| Impact | High |
| Affected File | `functions/src/handlers/accessHandlers.ts:144` |
| Test Scenario | Recipient triggers `GET /getAuthorizedDocumentAccess` concurrently with owner calling `POST /revokeDocumentAccess` for the active share. |

#### How It Was Fixed
Moved the live document/share permission recheck and `ACCESS_STARTED` audit write into one serializable Firestore transaction right before `deliverAuthorizedStream(...)`, deferring HTTP `200` headers until the first bytes arrive and logging `VIEW`/`DOWNLOAD` `SUCCESS` only on clean stream completion (or `ACCESS_FAILED` on Storage failure/abort).

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | `handleGetAuthorizedDocumentAccess` runs Phase 1 pre-check and Phase 2 Storage existence check (`functions/src/handlers/accessHandlers.ts:140`). | Missing Storage objects log `ACCESS_FAILED` and return `404` before authorization completes. |
| 2 | Phase 3 opens `adminDb.runTransaction` reading `documents/{id}` and `shares/{docId}__${uid}` (`functions/src/handlers/accessHandlers.ts:190`). | Serializes directly against `revokeDocumentAccess` and `deleteDocumentSecure` transactions on the same documents. |
| 3 | If `revokeDocumentAccess` committed first, `evaluateShareAccess` sees `status: 'REVOKED'`, commits `ACCESS_DENIED`, and returns `403 ACCESS_REVOKED` without opening the Storage stream; if Storage errors before first byte, `deliverAuthorizedStream` emits `500 STREAM_FAILED` and `ACCESS_FAILED` instead of `SUCCESS`. | **Handled Safely** |

#### Conclusion
**Fix Verified** - No new Storage stream or `ACCESS_STARTED`/`VIEW`/`DOWNLOAD` record is initiated after `revokeDocumentAccess` commits, and pre-delivery Storage failures record `ACCESS_FAILED` rather than `SUCCESS`. Note that bytes already delivered to the TCP socket on an earlier authorized stream cannot be recalled once transmitted.

---

### Single-Use Upload Token Concurrent Replay

#### Summary
| Field | Value |
|---|---|
| Issue Type | Replay / Race Condition |
| Impact | High |
| Affected File | `functions/src/handlers/uploadHandlers.ts:154` |
| Test Scenario | Two concurrent `PUT /uploadDocumentBytes` requests submit the same valid `sessionId` and `uploadToken`. |

#### How It Was Fixed
`handleUploadDocumentBytes` now locks the session inside `adminDb.runTransaction` (`ISSUED` -> `UPLOADING`) after verifying ownership, token hash (`timingSafeEqual`), expiry, size, and MIME type before writing bytes to Storage.

#### Step-by-Step Trace
| Step | What Happens in the Code | Outcome |
|---|---|---|
| 1 | Both concurrent requests arrive at `handleUploadDocumentBytes` (`functions/src/handlers/uploadHandlers.ts:110`). | Both enter the `ISSUED` -> `UPLOADING` claim transaction. |
| 2 | Firestore serializes the conflicting writes: Request A updates `status: 'UPLOADING'`; Request B retries and observes `session.status !== 'ISSUED'` (`functions/src/handlers/uploadHandlers.ts:192`). | Request B fails with `HTTP 409 UPLOAD_SESSION_ALREADY_USED`; only Request A writes to Storage and advances to `BYTES_UPLOADED`. |

#### Conclusion
**Fix Verified** - Only a single authenticated `uploadDocumentBytes` invocation can claim an upload session and write to private Cloud Storage.
