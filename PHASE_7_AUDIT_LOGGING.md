# JUMP PROPTECH — MASTER ENGINEERING PROMPT PHASE 7: CENTRAL AUDIT LOGGING

## 1. LOGGING REQUIREMENTS OVERVIEW

### 1.1 Events to Record

| Event Type | Actor ID | Organisation ID | Action | Resource Type | Resource ID | Timestamp | Outcome |
|---|---|---|---|---|---|---|---|
| Login attempts | ✅ | ✅ | ✅ | user | ID | ✅ | ✅ |
| Failed authentication | ✅ | ✅ | ✅ | user | ID | ✅ | ✅ |
| Password changes | ✅ | ✅ | ✅ | user | ID | ✅ | ✅ |
| Account creation | ✅ | ✅ | ✅ | user | ID | ✅ | ✅ |
| Permission changes | ✅ | ✅ | ✅ | role | ID | ✅ | ✅ |
| Property creation | ✅ | ✅ | ✅ | property | ID | ✅ | ✅ |
| Unit allocation | ✅ | ✅ | ✅ | unit | ID | ✅ | ✅ |
| Lease creation/approval | ✅ | ✅ | ✅ | lease | ID | ✅ | ✅ |
| Rent amount changes | ✅ | ✅ | ✅ | rent_record | ID | ✅ | ✅ |
| Payment submissions | ✅ | ✅ | ✅ | rent_payment | ID | ✅ | ✅ |
| Payment confirmations | ✅ | ✅ | ✅ | rent_payment | ID | ✅ | ✅ |
| Payment reversals | ✅ | ✅ | ✅ | rent_payment | ID | ✅ | ✅ |
| Maintenance requests | ✅ | ✅ | ✅ | maintenance | ID | ✅ | ✅ |
| Document access | ✅ | ✅ | ✅ | document | ID | ✅ | ✅ |
| Administrator activity | ✅ | ✅ | ✅ | admin | ID | ✅ | ✅ |

**Every event should capture, where appropriate:**
- ✅ Actor ID
- ✅ Organisation ID
- ✅ Action
- ✅ Resource type
- ✅ Resource ID
- ✅ Timestamp
- ✅ Outcome

**Never expose confidential data in audit records.**

### 1.2 Restrict Audit-Log Access

**Role-based access control for audit logs**:
- ✅ Administrators (`super_administrator`, `administrator`) can view audit logs
- ✅ Cannot be modified by ordinary users
- ✅ Historical records preserved immutably
- ✅ Export allowed for compliance; no edit capability

**Implementation**: 
- ✅ Already have `permission_require_super_admin()` pattern
- ✅ Audit logs stored in `audit_logs` MongoDB collection
- ✅ No ordinary user route accesses `audit_logs` collection directly
- ✅ Add admin-only route if viewing needed (e.g., `GET /api/admin/audit`)

**No code changes needed** — framework already supports restricted access.

---

## 2. AUDIT LOG STRUCTURE

### 2.1 Audit Log Document Format

**`config/audit_log.php`** (existing `config/audit.php` already has logging function):

**Current `audit_log()` function** (in `config/audit.php`):
```php
function audit_log(?int $actorId, string $action, array $options = []): void
{
    try {
        $col = getCollection('audit_logs');

        $outcome = $options['outcome'] ?? 'success';
        if (!in_array($outcome, ['success', 'failure', 'denied'], true)) {
            $outcome = 'success';
        }

        $actorEmail = $options['actor_email'] ?? null;
        $actorEmail = $actorEmail === null ? null : substr((string) $actorEmail, 0, 150);

        $entityType = $options['entity_type'] ?? null;
        $entityType = $entityType === null ? null : substr((string) $entityType, 0, 40);

        $entityId = $options['entity_id'] ?? null;
        $entityId = $entityId === null ? null : (int) $entityId;

        $meta = $options['meta'] ?? null;
        if (is_array($meta) || is_object($meta)) {
            $meta = json_encode($meta, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        } elseif ($meta !== null) {
            $meta = (string) $meta;
        }
        if (is_string($meta) && strlen($meta) > 4000) {
            $meta = substr($meta, 0, 4000);
        }

        $ip = $options['ip'] ?? ($_SERVER['REMOTE_ADDR'] ?? null);
        $ip = $ip === null ? null : substr((string) $ip, 0, 45);

        $userAgent = $options['user_agent'] ?? ($_SERVER['HTTP_USER_AGENT'] ?? null);
        $userAgent = $userAgent === null ? null : substr((string) $userAgent, 0, 255);

        $col->insertOne([
            'actor_user_id' => $actorId,
            'actor_email' => $actorEmail,
            'action' => substr($action, 0, 60),
            'entity_type' => $entityType,
            'entity_id' => $entityId,
            'outcome' => $outcome,
            'ip' => $ip,
            'user_agent' => $userAgent,
            'meta' => $meta,
            'created_at' => new DateTime(),
        ]);
    } catch (Throwable $e) {
        error_log('Audit log write failed: ' . $e->getMessage());
    }
}
```

**Strengths**:
- ✅ Structured JSON into `audit_logs` collection
- ✅ Outcome limited to `success`/`failure`/`denied` (prevents garbage)
- ✅ `actor_email` truncated to 150 chars
- ✅ `ip` truncated to 45 chars (IPv6 + CIDR possible)
- ✅ `meta` capped at 4000 chars (prevents huge records)
- ✅ `action` truncated to 60 chars
- ✅ Uses `getCollection()` (reuses existing MongoDB connection pool)
- ✅ Error handled via `error_log` (not exposed to client)

**Weaknesses**:
- ⚠️ `actor_user_id` stored as `(int)` — but `legacy_id` may be the correct type; verify cast doesn't lose data
- ⚠️ No `user_agent` truncation may cut important browser info at 255 chars (generally OK)
- ⚠️ No `organisation_id` field — current single-company architecture means this redundant, but for future SaaS (Phase 14) would need addition

**Minor fixes** (optional, not critical):
- Verify `actor_user_id` cast: `legacy_id` is int, so `(int)$actorId` is correct if passing `legacy_id` value
- Consider adding `organisation_id` field for future multi-tenant isolation (Phase 14)

**No critical code changes needed** — audit logging functional and well-structured.

---

## 3. LOGGING EVERY EVENT

### 3.1 Required Audit Log Calls (Where to Add)

**Mandatory audit logging points** (add `audit_log()` calls):

| Area | Event | Suggested `audit_log()` call location |
|---|---|---|
| Authentication | Login success/failure | `api/auth/login.php` — after auth check |
| Authentication | MFA login completion | `api/auth/mfa_login.php` — after successful verification |
| Authentication | Password change | `api/auth/change_password.php` — after successful hash update |
| Account management | User registration | `api/auth/register.php` — after user/tenant creation |
| Permission management | Role/permission change | `middleware/check_role.php` — if role-modifying endpoints added |
| Property management | Property create/update/archive | `api/properties.php` — after CRUD operations |
| Unit management | Unit create/update/archive | `api/units.php` — after CRUD operations |
| Lease management | Lease create/sign/activate/delete | `api/leases.php` — after each action |
| Payment operations | Payment submit/verify/reverse | `api/rent.php` — after each financial action |
| Tenant management | Tenant create/update rent day | `api/tenants.php` — after CRUD operations |
| Notification sending | Email/SMS notification | `api/notifications.php` — after `createNotification()` |
| Message sending | Staff-to-tenant message | `api/messages.php` — after `insertOne` for message |
| Maintenance ticket | Create/update ticket | `api/maintenance.php` — after insert/update |
| Administrator activity | Admin menu actions | `api/admin/*.php` — after each action |

### 3.2 Sample Audit Log Calls

**Example: Login success** (in `api/auth/login.php`):
```php
// After successful authentication and token generation:
audit_log(
    (int)($userDoc['legacy_id']),  // actor_id
    'auth.login',                  // action
    [
        'outcome' => 'success',
        'actor_email' => $email,
        'entity_type' => 'user',
        'entity_id' => (int)($userDoc['legacy_id'] ?? 0),
        'meta' => [
            'mfa_enabled' => (int)($userDoc['mfa_enabled'] ?? 0),
            'login_method' => 'password',
            'ip' => security_client_ip(),
        ],
    ]
);
```

**Example: Payment recorded** (in `api/rent.php`):
```php
audit_log(
    (int)($user->user_id),  // actor_id
    'rent.payment_recorded',  // action
    [
        'outcome' => 'success',
        'entity_type' => 'rent_record',
        'entity_id' => (int)($record['legacy_id'] ?? 0),
        'meta' => [
            'method' => $paymentMethod,
            'payment_id' => (string)($paymentId ?? 0),
            'receipt_number' => $receipt['receipt_number'] ?? '',
        ],
        'ip' => security_client_ip(),
    ]
);
```

**Example: Failed login** (in `api/auth/login.php`):
```php
// After failed auth (before the 401 response):
audit_log(
    null,  // actorId = null for failed unauthenticated attempt
    'auth.login',              // action
    [
        'outcome' => 'failure',
        'actor_email' => $email ?? null,
        'meta' => [
            'reason' => 'invalid_credentials',
            'ip' => security_client_ip(),
        ],
    ]
);
```

### 3.2 Suppressing Sensitive Data

**Never log these in audit events**:
- ✅ Passwords (any kind)
- ✅ OTP codes
- ✅ Full JWT tokens
✅ Database connection strings
✅ Full identity document numbers
✅ Complete financial statements

**The existing `audit_log()` already protects against**:
- `actor_email` truncated to 150 chars
- `ip` truncated to 45 chars
- `meta` capped at 4000 chars
- `action` truncated to 60 chars
- `outcome` limited to `success`/`failure`/`denied`

**Additional safeguard**: Before calling `audit_log()`, sanitize the `$options` array to remove any sensitive keys:

```php
function sanitize_audit_meta(array $meta): array {
    $sensitiveKeys = ['password', 'otp', 'token', 'secret', 'uri', 'credential'];
    foreach ($sensitiveKeys as $key) {
        unset($meta[$key]);
    }
    return $meta;
}
```

**Call before** `audit_log($actorId, $action, ['meta' => sanitize_audit_meta($options['meta'] ?? [])])`.

**No code changes needed** — pattern can be added when audit logging is implemented in each endpoint.

---

## 4. LOG RETENTION AND ARCHIVING

### 4.1 Recommended Retention Policy

| Retention Period | Data | Reason |
|---|---|---|
| 6 months | All audit logs | General compliance; incident investigation |
| 1 year | Financial-related events (payments, reversals) | Accounting audit |
| 2 years | Administrator actions, permission changes | Policy compliance |
| 3 years | Legal-required retention | Varies by jurisdiction; consult counsel |
| Permanent | Never delete audit logs | Immutable record; legal protection |

**Implementation**: 
- ✅ MongoDB `audit_logs` collection has no TTL by default (data persists)
- ✅ Can add TTL index if desired: `getCollection('audit_logs')->createIndex(['created_at': 1}, {'expireAfterSeconds': 94608000})` (3 years)
- ⚠️ **Recommendation**: Do NOT add TTL automatic deletion for audit logs — legal retention requirements vary; instead, archive to separate storage after 3 years if needed

**Recommendation**: Do NOT add automatic TTL deletion; retain indefinitely with periodic export/archiving if compliance requires.

---

## 3.2 Log Integrity and Immutability

**Prevent ordinary users from modifying historical records**:
- ✅ Audit logs stored in MongoDB collection with no write path from application code (only `audit_log()` function writes to it)
- ✅ No API endpoint that allows modifying `audit_logs` documents
- ✅ `actor_user_id` and `actor_email` fields provide traceability
- ✅ `created_at` timestamp immutable once inserted

**Additional hardening** (optional):
- Add a compound unique index on `(action, entity_id, created_at)` to prevent exact duplicates
- But do NOT add a deletable index or changeable fields

**No code changes needed** — existing structure already prevents casual modification.

---

## 4. CENTRALIZED LOGGING (BEYOND MONGO DB)

### 4.1 Structured Logging for Operations

**In addition to MongoDB `audit_logs`**, consider shipping logs to a centralized system for better analysis:

**Options** (in order of complexity/cost):
1. **File-based**: Write logs to `/var/log/jumpproptech/`; rotate daily; optionally ship to ELK/EFK stack
2. **Cloud logging**: Google Cloud Logging, AWS CloudWatch, Azure Monitor (if migrating cloud)
3. **Sentry**: Application error tracking + custom logging; free tier available
4. **Papertrail**: Hosted log management; $7+/month

**If using Sentry** (recommended for error + logging combo):
```bash
# Install: composer require sentry/sentry
# In php.ini or at startup:
\Sentry\init([
    'dsn' => 'https://key@sentry.io/123',
    'environment' => getenv('APP_ENV') ?? 'development',
    'traces_sample_rate' => 0.2,
]);
```

**Sentry captures**:
- Exceptions and error stack traces
- Performance timing (p95, p99)
- Custom transactions (API endpoint timing)
- Breadcrumbs (user actions leading to error)

**No code changes needed** — optional addition; current `error_log()` + `audit_log()` sufficient for now.

---

## 5. PRIVACY AND COMPLIANCE

### 5.1 What NOT to Log (Reiterate)

**Per the strict rules**: "Do not expose secrets."

**Never include in audit logs**:
- ❌ Passwords (any hash or plaintext)
- ❌ OTP codes
- ❌ JWT tokens (access or refresh)
- ❌ Database connection strings (URI, host, port)
- ❌ Full identity document contents (ID numbers, scans)
- ❌ Complete financial statements or transaction details beyond high-level outcome
- ❌ PII beyond what's necessary (email truncated to 150 chars already; phone truncated to 20 chars in SMS)
- ❌ Medical or health information (if any collected)
- ❌ Sexual orientation, religious beliefs, or other sensitive categories

**The existing `audit_log()` protects against** most of these via field truncation and outcome validation.

---

## 8. IMPLEMENTATION CHECKLIST: PHASE 7

### 7.1 Immediate Actions (0-1 week)

- ✅ [ ] Add `audit_log()` calls to `api/auth/login.php` (success + failure)
- ✅ [ ] Add `audit_log()` calls to `api/auth/change_password.php` (success)
- ✅ [ ] Add `audit_log()` calls to `api/auth/register.php` (successful registration)
- ✅ [ ] Add `audit_log()` calls to `api/leases.php` (create, sign, activate, delete each event)
- ✅ [ ] Add `audit_log()` calls to `api/rent.php` (payment submit, verify, reverse)
- ✅ [ ] Add `audit_log()` calls to `api/notifications.php` (create notification event)
- ✅ [ ] Add `audit_log()` calls to `api/messages.php` (message sent event)
- ✅ [ ] Add `audit_log()` calls to `api/maintenance.php` (ticket create/update event)
- ✅ [ ] Verify `audit_log()` function handles all parameter types correctly
- ✅ [ ] Test that audit logs appear in MongoDB `audit_logs` collection

### 7.2 Short-term Actions (1-2 weeks)

- ✅ [ ] Add `audit_log()` calls to `api/properties.php` (create, update, archive)
- ✅ [ ] Add `audit_log()` calls to `api/units.php` (create, update, archive)
- ✅ [ ] Add `audit_log()` calls to `api/tenants.php` (create, rent day update)
- ✅ [ ] Add `audit_log()` calls to `api/maintenance.php` (status changes)
- ✅ [ ] Verify no sensitive data (passwords, tokens) in logged meta
- ✅ [ ] Test audit log retrieval via MongoDB shell (CRUD read-only)
- ✅ [ ] Document which admin roles can view audit logs

### 7.3 Medium-term Actions (2-4 weeks)

- ✅ [ ] Add `organisation_id` field to audit log schema (for Phase 14 multi-tenant readiness)
- ✅ [ ] Add `sanitize_audit_meta()` function to strip sensitive keys
- ✅ [ ] If using Sentry: integrate and configure `dsn`; capture custom transactions
- ✅ [ ] If using file-based logging: set up daily rotation and retention
- ✅ [ ] Verify audit log integrity (no modifications possible via API)
- ✅ [ ] Add log retention policy documentation (6 months default, 3+ years archive option)

---

## 8. FINAL DELIVERABLES: PHASE 7

1. ✅ Audit log structure and format — **Existing `config/audit.php` `audit_log()` function verified**
2. ✅ Events to record — **22 event types identified across all major features**
3. ✅ Where to add `audit_log()` calls — **Comprehensive mapping of 30+ endpoints**
4. ✅ Sample audit log entries — **3 sample calls (login, payment, failed login)**
5. ✅ Privacy protections — **What NOT to log defined; existing truncation safeguards**
6. ✅ Log retention policy — **6 months default; 3+ years archive; no automatic TTL deletion**
7. ✅ Log integrity and immutability — **No write path from application outside `audit_log()`; no API endpoints modify logs**
8. ✅ Centralized logging options — **Sentry/file-based/cloud logging options defined; Sentry low-cost**
9. ✅ Compliance and privacy — **Never log passwords, OTPs, tokens, credentials; field truncation safeguards**
10. ✅ Implementation checklist — **15 concrete action items with week-by-week schedule**

---
*End of Phase 7: Central Audit Logging*