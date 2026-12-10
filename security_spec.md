# Vigilys Security Specification (Payload-First Security TDD)

## 1. Data Invariants
1. **Strict Ownership Isolation (PII & Vault)**: All collections live under `/users/{userId}/...`. No authenticated user can read, list, create, update, or delete another user's workspace, private profile, data broker records, connected services, breach alerts, social audits, or encrypted vault items.
2. **Master Gate Workspace Sync**: Subcollection writes require an existing parent workspace document `/users/{userId}` whose `ownerId == request.auth.uid`.
3. **Verified Email Identity**: All read and write operations require `request.auth != null && request.auth.token.email_verified == true`.
4. **Immutable Ownership & Timestamps**: `ownerId` and `createdAt` can never be mutated on update. `createdAt == request.time` on create; `updatedAt == request.time` on create and update.
5. **Strict Keys & Volumetric Bounds**: Every entity enforces `keys().hasAll(...)` and `keys().hasOnly(...)`, string `.size()` ceilings, array `.size()` ceilings, and `isValidId()` on single-document operations.
6. **Terminal State Locking**: A resolved `SecurityAlert` (`status == 'resolved'`) or fully removed `BrokerRequest` (`status == 'removed'`) is locked from unauthorized tampering unless reopened/updated through explicit allowlisted actions; specifically, terminal resolved alerts cannot be altered once `status == 'resolved'`.

## 2. The "Dirty Dozen" Malicious Payloads
1. **Cross-Tenant Read**: User B attempts `get` on `/users/userA/private/profile`. -> `PERMISSION_DENIED`.
2. **Cross-Tenant List**: User B attempts `list` on `/users/userA/vault`. -> `PERMISSION_DENIED`.
3. **Unverified Email Write**: User A with `email_verified: false` attempts `create` on `/users/userA/brokers/b1`. -> `PERMISSION_DENIED`.
4. **Identity Spoofing**: User A attempts `create` on `/users/userA/alerts/a1` with `ownerId: "userB"`. -> `PERMISSION_DENIED`.
5. **Shadow Field Injection**: User A attempts `create` on `/users/userA/services/s1` including `"isAdmin": true`. -> `PERMISSION_DENIED`.
6. **ID Poisoning**: User A attempts `create` with a 200-char or invalid-character document ID `/users/userA/brokers/../../evil`. -> `PERMISSION_DENIED`.
7. **Timestamp Forgery**: User A attempts `create` with client-forged `createdAt` not equal to `request.time`. -> `PERMISSION_DENIED`.
8. **Immutable Field Mutation**: User A attempts `update` changing `ownerId` or `createdAt` on an existing broker. -> `PERMISSION_DENIED`.
9. **Value Poisoning on Update**: User A attempts `update` on `services/s1` setting `privacyScore: 999` or `passwordStrength: "hacked"`. -> `PERMISSION_DENIED`.
10. **Array Flood (Denial of Wallet)**: User A attempts `create` on `brokers/b1` with 25 items in `exposedFields` (limit 10). -> `PERMISSION_DENIED`.
11. **Terminal State Violation**: User A attempts `update` on a `SecurityAlert` whose existing `status == 'resolved'`. -> `PERMISSION_DENIED`.
12. **Vault Cipher Bypass**: User A attempts `create` on `vault/v1` with `cipher: "PLAINTEXT"` instead of `"AES-256-GCM"`. -> `PERMISSION_DENIED`.
