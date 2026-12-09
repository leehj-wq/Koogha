# Security Specification — 분실물 보관·반환 관리

## 1. Data Invariants
1. **Verified Google Auth Required for Writes**: Creating (`create`) and returning (`update`) `lostItems` require `request.auth != null && request.auth.token.email_verified == true`. On creation, `createdByUid` must equal `request.auth.uid`.
2. **No PII Policy**: `lostItems` documents strictly forbid PII fields (`name`, `phone`, `email`, `studentId`, etc.) via `keys().hasOnly(...)`.
3. **Valid Initial State**: Newly created `lostItems` documents must start with `status == '보관중'` and use server timestamps (`createdAt == request.time`, `updatedAt == request.time`).
4. **Immutable Metadata**: `itemName`, `category`, `location`, `createdByUid`, and `createdAt` cannot be modified after creation.
5. **One-Way Terminal State Lock**: Updates are strictly limited to transitioning `status` from `'보관중'` to `'반환 완료'` along with updating `updatedAt == request.time`. Once `status == '반환 완료'`, no further updates are permitted.
6. **Bounded Strings & Path IDs**: All document IDs (`isValidId`) and string fields (`itemName` 1..80, `category` 1..40, `location` 1..80) have strict size bounds.
7. **No Client Deletes**: `allow delete: if false` prevents unauthorized removal of records.

## 2. Adversarial Payloads Blocked
1. **Shadow Field Injection (Create)**: `{ itemName: "우산", category: "잡화", location: "도서관", status: "보관중", phone: "010-0000-0000", ... }` -> Denied by `hasOnly`.
2. **Initial Status Bypass**: Creating item directly with `status: "반환 완료"` -> Denied (`incoming().status == '보관중'`).
3. **Oversized `itemName` (>80 chars)** -> Denied (`size() <= 80`).
4. **Empty `itemName` (0 chars)** -> Denied (`size() >= 1`).
5. **Oversized `category` (>40 chars)** -> Denied (`size() <= 40`).
6. **Oversized `location` (>80 chars)** -> Denied (`size() <= 80`).
7. **Forged `createdAt` Timestamp** -> Denied (`incoming().createdAt == request.time`).
8. **Invalid Document ID (`itemId` with special chars or >128 chars)** -> Denied (`isValidId`).
9. **Mutating `itemName` / `location` during update** -> Denied (`affectedKeys().hasOnly(['status', 'updatedAt'])`).
10. **Reverting `'반환 완료'` back to `'보관중'`** -> Denied (`existing().status == '보관중' && incoming().status == '반환 완료'`).
11. **Shadow Field Injection (Update)** -> Denied (`affectedKeys().hasOnly(['status', 'updatedAt'])`).
12. **Client-side Document Deletion** -> Denied (`allow delete: if false`).
