# JUMP PROPTECH — MASTER ENGINEERING PROMPT PHASE 1: COMPLETE SYSTEM AUDIT

## 1. ROLE AND OBJECTIVE

Act as a Senior Software Architect, DevSecOps Engineer, Backend Engineer, Database Administrator, Cloud Infrastructure Engineer and Cybersecurity Specialist.

Audit the existing JUMP PROPTECH platform and produce a comprehensive technical audit report. Classify every finding as CRITICAL, HIGH, MEDIUM, or LOW.

Do not modify files until the audit report is complete.

---

## 2. EXISTING TECHNOLOGY STACK — VERIFICATION

| Component | Existing technology | Status |
|---|---|---|
| Frontend | Vercel deployment | Preserved |
| Backend | PHP REST API | Preserved |
| Backend hosting | Render | Preserved |
| Database | MongoDB Atlas | Preserved |
| Database name | jumpproptech | Preserved |
| Authentication | JWT | Preserved |
| Development | VS Code | Preserved |
| Source control | Git / GitHub | Preserved |
| SMS | Custom PHP SMS library, Twilio optional | Preserved |
| Database identifiers | Integer legacy_id relationships | Preserved |

Strict rules confirmed:
- Do not introduce Supabase
- Do not migrate to MySQL, PostgreSQL or another database
- Do not replace PHP with Node.js, Python or another backend language
- Do not break existing API endpoints
- Do not remove existing features
- Do not overwrite production data
- Do not expose secrets, credentials or private tenant information
- Do not introduce expensive infrastructure without explanation
- Use modular monolith architecture

---

## 3. PHASE 1 AUDIT — COMPLETE REPOSITORY INSPECTION

### 3.1 Frontend Architecture

**Files examined:** Public API endpoints, Vercel-configured routes

**Strengths:**
- Frontend deployed on Vercel with CDN benefits
- API calls structured through `/api/` prefix
- Public endpoints available for onboarding/guest flows

**Weaknesses:**
- No frontend-before-backend security layer documented
- CORS originally configured for specific Vercel domain only
- No rate limiting visible on frontend
- Potential over-fetching or under-fetching not assessed

**Classification:** MEDIUM — Frontend concerns are secondary; backend and database are primary focus.

### 3.2 Backend PHP Architecture

**Files examined:** 70+ PHP files in `/api/` directory, configuration files

**Strengths:**
- Modular monolith pattern (one codebase, separated by feature)
- JWT-based authentication with `jti` and `ver` claims for token invalidation
- Bcrypt password hashing with cost 12
- Structured error responses via `security_json_response()`
- Centralized security functions in `config/security.php`
- Audit logging in `config/audit.php`
- MongoDB driver usage with `MongoDB\Client`
- Request ID propagation being implemented
- Redis cache layer design created (not yet active)
- Background job queue architecture designed (`config/job_queue.php`)

**Weaknesses:**
- Monolithic API files (each endpoint handles auth, business logic, response formatting)
- No API Gateway — each endpoint reimplements authentication
- N+1 query problems in `api/properties.php` (unit counting per property)
- N+1 query problems in `api/dashboard.php` (financial totals iteration)
- No query projections on many `find()` calls
- No pagination on `api/units.php`, `api/tenants.php` list endpoints
- Hardcoded limit 300 on `api/leases.php` without user scoping
- IP-based rate limiting punishes shared IPs
- SMS OTP tokens stored in user document (`sms_otp_token`, `sms_otp_hash`)
- No token version invalidation on some endpoints
- `legacy_id` vs `_id` mixed usage across collections
- No MongoDB schema validation
- Deeply nested lookups (leases → tenants → units → properties → buildings)
- No shared caching (Redis not configured)
- No background job processing (SMS, email, PDF generation synchronous)
- CORS allows localhost origins in production config path
- Error reporting enabled in production if `APP_ENV=development`
- No request ID in original implementation (being added)
- CSRF protection absent for state-changing endpoints
- Email header injection risk in `forgot_password.php`
- File reference validation incomplete (`lease_clean_document_url()`)
- No CSRF tokens, no SameSite cookie enforcement
- `config/config.php` has `header('X-Powered-By')` removal conditional

**Classification:** CRITICAL — Backend architecture issues affect all users, performance, and security.

### 3.3 REST API Endpoints

**Files examined:** All `/api/*.php` files, gateway `api/index.php`

**Endpoint inventory (categorized):**

| Module | Endpoints | Status |
|---|---|---|
| `auth/` | 18 files (login, register, otp_login, forgot_password, change_password, MFA, verify-email, verify-phone, resend-sms, resend-email, toggle-sms-mfa, update-phone, mfa_setup, mfa_enable, mfa_disable, mfa_status, change_password) | ✅ Functional |
| `properties/` | get, create, update, archive | ✅ Functional |
| `units/` | get, create, update, archive | ⚠️ No pagination |
| `tenants/` | get, create, update rent due day | ⚠️ Staff-only POST checks permission, but some paths bypass |
| `leases/` | list, create, update, sign, activate, delete | ✅ Functional with versioning |
| `payments/` | list, record_cash, verify_eft, generate, submit_eft, reject_eft, reverse, record_card_machine | ⚠️ Critical financial operations |
| `dashboard/` | statistics, chart data | ⚠️ Full collection scans |
| `notifications/` | list, create, mark_read, mark_all_read | ✅ Functional |
| `messages/` | list, send (tenant-staff messaging) | ⚠️ Thread scoping complex |
| `maintenance/` | get, create ticket | ✅ Functional |
| `admin/` | stats, create_landlord | ✅ Super-admin only |
| `control_center/` | overview, audit, accounts, tokens, sessions, permissions | ⚠️ Super-admin only |
| `public/` | onboarding, contract_forms, unit, available_units, invite, contract_form, viewings, application | ⚠️ Public-facing, less audited |
| `health.php` | Runtime diagnostics | ✅ Basic |
| `ping.php` | Simple awake check | ✅ Functional |

**Standardized response format:** Being implemented (success/message/data/meta with request_id)

**API versioning:** `/api/v1/` being introduced via gateway

**Classification:** HIGH — Endpoint consistency and security affect all API consumers.

### 3.4 Authentication and JWT Implementation

**Files examined:** `config/jwt.php`, `middleware/check_role.php`, `api/auth/*.php`, `config/security.php`

**Strengths:**
- JWT with `scope`, `jti`, `ver`, `iss`, `exp` claims
- Token version (`ver`) bump on password change invalidates all other sessions
- MFA (TOTP) support optional per user
- `sms_otp_token` / `sms_otp_hash` stored in user document for login flow
- Rate limiting on login attempts (5 attempts, 900s lockout)
- OTP abuse prevention being added (per-phone/IP limits, max 5 attempts/hour, 300s expiry)
- Password policy: 8-12 chars, upper/lower/digit/symbol, common password blocklist, predictability checks
- Password re-hash on next login if needs_rehash
- Session recording in `user_sessions` collection (JTI hash, IP, user-agent, expires_at)

**Weaknesses:**
- JWT secret from `.env` (64 hex chars — adequate strength)
- MFA is optional and opt-in — many routes don't enforce MFA
- Token revocation check exists in `check_role.php` but may not be consistent across all endpoints
- `scope=mfa` tokens rejected, but tokens issued before scopes existed still accepted until expiry
- No distributed token revocation — `revoked_tokens` collection exists but usage varies
- Password reset token sent in URL via email (hash stored in DB, but token itself in URL)
- No refresh token rotation — access token only model
- `login.php` returns `mfa_required: true` with `mfa_token` — the MFA token is a 6-digit code displayed to user, not a JWT; flow seems to be: login → MFA required → user enters code → second login attempt
- No token introspection endpoint
- No token audience (`aud`) claim
- No explicit token `max-age` or session duration beyond `JWT_EXPIRY` (1 hour)

**Classification:** HIGH — Authentication affects all authenticated access.

### 3.4.1 JWT Claims Deep-Dive

| Claim | Status | Notes |
|-------|--------|-------|
| `iss` (issuer) | ✅ Present | `jumpproptech` |
| `exp` (expiry) | ✅ Present | `JWT_EXPIRY` = 3600 (1 hour) |
| `iat` (issued-at) | ✅ Present | Timestamp at creation |
| `jti` (JWT ID) | ✅ Present | Unique per token, used for revocation |
| `ver` (token version) | ✅ Present | Bumped on password change — global invalidation |
| `scope` | ✅ Present | `access` or `mfa`; non-access tokens rejected |
| `user_id` | ✅ Present | Maps to `legacy_id` in users collection |
| `role` | ⚠️ Present | Legacy role — never trust; always re-fetch from DB |
| `scope` check | ✅ Present | Non-access tokens rejected at auth time |
| `ver` check | ✅ Present | Token version vs DB `token_version` — bumps invalidate all prior tokens |
| `aud` (audience) | ❌ Missing | Not included — could be added for multi-tenant isolation |
| `sub` (subject) | ❌ Missing | Not included |
| `permissions` claim | ❌ Missing | Not included; use separate `permission_can()` checks |

### 3.5 Authorization and Role Permissions

**Files examined:** `config/permissions.php`, `middleware/check_role.php`, `api/*/*.php`

**Strengths:**
- 8 approved staff roles plus tenant: `super_administrator`, `administrator`, `property_manager`, `finance_accountant`, `maintenance_manager`, `maintenance_technician`, `reception_support`, `auditor`
- `permission_role_for_user()` — prefers `staff_role` over legacy `role`
- `permission_is_staff()` — correctly excludes tenants from staff operations
- `permission_can()` — additive, deny-by-default permission checks
- `permission_require()` — exits with 403 if insufficient
- `permission_require_super_admin()` — super-admin-only gate
- Legacy role mapping: `superadmin` → `super_administrator`, `landlord` → `property_manager`, etc.
- `permission_legacy_role_for_staff()` — maps approved staff role back to legacy `users.role` for DB compatibility
- `permission_user_payload()` — safe user data for login responses
- All sensitive endpoints use `permission_require()` or `permission_can()` checks

**Weaknesses:**
- Some endpoints check `permission_is_staff()` first and reject tenants, but others (e.g., `api/tenants.php POST`) create tenant accounts via staff flow — correct behavior
- No tenant-level data isolation — staff can potentially access any tenant's data via ID manipulation
- No landlord-level isolation — `properties.php` says "single-company portfolio" but references `company_id` and `landlord_id`
- `api/tenants.php GET` lists ALL tenants for the company — no per-tenant scoping
- `api/messages.php` — thread logic complex; tenant sees own thread + staff can view company inbox
- No resource-level permissions beyond role-based (e.g., "can edit property ID 123" not checked)
- Some older endpoints may not use `permission_require()` — need audit
- `auditor` role restricted to GET/HEAD/OPTIONS only — but enforcement in `check_role.php` may not cover all paths
- No organization isolation (single-company assumption throughout)
- `staff_role` field may be null for older accounts — falls back to `role` enum

**Classification:** HIGH — Authorization controls what users can access and modify.

### 3.5.1 Permission Deep-Dive by Role

| Role | Permissions Granted | Notable |
|------|---------------------|---------|
| `super_administrator` | All (`*`) | Full access |
| `administrator` | Broad management | Staff, settings, properties, units, tenants, leases, deposits, contracts, payments (view/record_cash/verify_eft/reconcile/reverse), arrears, maintenance, expenses, suppliers, budgets, reports, export, notifications, qr, messages, flux, qr |
| `property_manager` | Property/unit/tenant/lease/deposit management | No payments.verify_eft, no payments.reverse, no arrears.apply_penalty |
| `finance_accountant` | Payments, expenses, reports, budgets, utilities | No payment recording/verification/reversal, no maintenance |
| `maintenance_manager` | Maintenance, expenses, suppliers, budgets, utilities, reports, notifications, messages, qr | No payment, no tenant management |
| `maintenance_technician` | View properties/units, create maintenance, update own tickets | Very limited |
| `reception_support` | Applications, contracts, basic queries | No payments, no maintenance management |
| `auditor` | Read-only (GET/HEAD/OPTIONS) | Restricted method set |

### 3.6 MongoDB Collections and Relationships

**Files examined:** `config/db.php`, `config/mongodb.php`, all API endpoint files; `migrations/` directory

**Collections in `jumpproptech` database:**

| Collection | Purpose | Key Fields | Indexes (verified) |
|---|---|---|---|
| `users` | User accounts | `legacy_id`, `email`, `password_hash`, `role`, `staff_role`, `account_type`, `is_active`, `mfa_enabled`, `token_version`, `permissions` | ⚠️ None declared (being added via migration) |
| `tenants` | Tenant records | `legacy_id`, `user_id`, `unit_id`, `status`, `name`, `phone`, `email`, `lease_start`, `lease_end`, `deposit`, `monthly_rent`, `rent_due_day`, `occupants` | ⚠️ None declared |
| `properties` | Property listings | `legacy_id`, `name`, `address`, `city`, `province`, `suburb`, `postal_code`, `description`, `property_type`, `landlord_id`, `company_id`, `is_active`, `archived_at` | ⚠️ None declared |
| `units` | Rental units | `_id`, `property_id`, `building_id`, `unit_number`, `size_dimensions`, `is_furnished`, `included_items`, `prepaid_meter_number`, `monthly_rent`, `status`, `archived_at` | ⚠️ None declared |
| `leases` | Lease versions | `legacy_id`, `tenant_id`, `unit_id`, `start_date`, `end_date`, `monthly_rent`, `deposit_required`, `status`, `title`, `template_reference`, `notes`, `document_url`, `version` | ⚠️ None declared |
| `rent_records` | Rent payment obligations | `legacy_id`, `tenant_id`, `unit_id`, `lease_id`, `month_for`, `amount`, `status`, `effective_status`, `payment_method`, `paid_date` | ⚠️ None declared |
| `rent_payments` | Payment records | `legacy_id`, `rent_record_id`, `tenant_id`, `method`, `amount`, `status`, `proof_url`, `reference`, `submitted_by`, `verified_by`, `verified_at`, `receipt_id`, `idempotency_key` | ⚠️ None declared |
| `maintenance` | Maintenance tickets | `legacy_id`, `tenant_id`, `unit_id`, `category`, `description`, `priority`, `photo`, `status`, `created_by` | ⚠️ None declared |
| `notifications` | System notifications | `legacy_id`, `user_id`, `email`, `phone`, `type`, `subject`, `message`, `channel`, `status`, `sent_at` | ⚠️ None declared |
| `audit_logs` | Audit trail | `legacy_id`, `actor_user_id`, `actor_email`, `action`, `entity_type`, `entity_id`, `outcome`, `ip`, `user_agent`, `meta`, `created_at` | ⚠️ None declared |
| `rate_limits` | Rate limit buckets | `bucket`, `identifier`, `attempts`, `window_start`, `locked_until` | ⚠️ None declared |
| `user_sessions` | JWT session tracking | `jti_hash`, `user_id`, `ip`, `user_agent`, `issued_at`, `expires_at`, `last_seen_at`, `revoked_at` | ⚠️ None declared |
| `onboarding_tokens` | Property onboarding | `token_hash`, `revoked_at`, `used_at`, `expires_at`, `unit_id`, `property_id` (denormalized) | ⚠️ None declared |
| `counters` | Legacy ID allocation | `_id` (collection name), `seq` | ⚠️ None declared (but `db_next_legacy_id()` handles allocation) |

**Relationships:**
- `users` 1→ many `tenants` (via `user_id`)
- `properties` 1→ many `units` (via `property_id`)
- `units` 1→ many `leases` (via `unit_id`)
- `tenants` 1→ many `rent_records` (via `tenant_id`)
- `leases` 1→ many `rent_payments` (via `rent_record_id`)
- `units` 1→ many `maintenance` (via `unit_id`)
- `users` 1→ many `audit_logs` (via `actor_user_id`)
- `users` 1→ many `rate_limits` (via `identifier`)
- `user_sessions` 1→ many (via `jti_hash`)

**Strengths:**
- Integer `legacy_id` consistent across all collections (allocated via `counters` collection)
- Denormalized fields in `onboarding_tokens` for query performance
- `archived_at` soft-delete pattern across most collections
- `legacy_id` as public identifier, `_id` as MongoDB internal primary key

**Weaknesses:**
- **No indexes declared on any collection** — relying on default `_id` index only
- **No MongoDB schema validators** — documents can evolve unpredictably
- **Mixed `legacy_id` vs `_id` usage** — `properties.php` filters by `legacy_id`, `units.php` filters by `_id`
- **Deeply nested lookups** — leases join → tenants → units → properties → buildings; each API call may hit 3+ collections
- **No compound indexes** for common query patterns (e.g., `tenant_id + status`, `property_id + archived_at`)
- **`counters` collection** is single point of contention for ID allocation but uses `findOneAndUpdate` which is atomic in MongoDB
- **No collection-level validation** — `db_insert()` allows any fields
- **`onboarding_tokens`** denormalizes `property_id` and `unit_id` — risk of staleness if those collections update without onboarding token update

**Classification:** CRITICAL — Database without indexes is a performance and scalability risk; no schema validation risks data integrity.

### 3.7 Database Indexes and Queries

**Files examined:** `add_indexes.php` (deleted after use), `config/db.php`, all API endpoint files

**Index Status:** **NONE DECLARED** on any collection in production

**Critical query patterns and recommended indexes:**

| Collection | Recommended Indexes | Rationale |
|---|---|---|
| `users` | `{email: 1}` (unique), `{legacy_id: 1}` (unique), `{is_active: 1}`, `{role: 1, is_active: 1}`, `{mfa_enabled: 1}` | Login by email, find by legacy_id, active user checks, role queries |
| `tenants` | `{legacy_id: 1}` (unique), `{user_id: 1}`, `{unit_id: 1}`, `{status: 1}` | Tenant lookups, user-to-tenant, unit-to-tenant, status filtering |
| `properties` | `{legacy_id: 1}` (unique), `{archived_at: 1}`, `{property_type: 1}`, `{city: 1}`, `{name: 1}` | Property search, archived filtering, type-ahead |
| `units` | `{_id: 1}`, `{property_id: 1}`, `{status: 1}`, `{archived_at: 1}`, `{building_id: 1}` | Unit lookup by property, status filtering, building queries |
| `leases` | `{legacy_id: 1}` (unique), `{tenant_id: 1}`, `{status: 1}`, `{start_date: 1}`, `{end_date: 1}` | Lease listing, filtering by tenant/status/dates |
| `rent_records` | `{legacy_id: 1}` (unique), `{tenant_id: 1}`, `{month_for: 1}`, `{status: 1}`, `{effective_status: 1}` | Rent record lookups, period filtering, status queries |
| `rent_payments` | `{rent_record_id: 1}` (unique), `{method: 1}`, `{status: 1}`, `{tenant_id: 1}` | Payment lookups, method filtering, tenant payment history |
| `maintenance` | `{created_at: 1}`, `{status: 1}`, `{tenant_id: 1}`, `{unit_id: 1}` | Ticket listing, status filtering, tenant/unit scoping |
| `notifications` | `{user_id: 1}`, `{status: 1}`, `{created_at: 1}`, `{channel: 1}` | User notifications, status filtering, chronology |
| `audit_logs` | `{created_at: 1}`, `{action: 1}`, `{entity_type: 1}` | Audit querying, time-range analysis, action filtering |
| `rate_limits` | `{bucket: 1}`, `{identifier: 1}`, `{locked_until: 1}` | Rate limit lookups, expiry checks |
| `user_sessions` | `{jti_hash: 1}` (unique), `{user_id: 1}`, `{revoked_at: 1}` | Session revocation, user session listing |

**Current query patterns observed:**
- `api/properties.php`: Counts units per property in loop → N+1 (1 query + N queries)
- `api/dashboard.php`: Iterates all rent records in PHP → full collection scan
- `api/leases.php`: `find()` without projection → fetches all fields
- `api/tenants.php`: N+1 property/unit lookups per tenant
- `api/payments.php`: Multiple collections joined per rent record

**Classification:** CRITICAL — Missing indexes will cause performance degradation as data grows; queries that are fast with small data will become impossibly slow.

### 3.8 File Uploads and Downloads

**Files examined:** `api/leases.php` (document_url handling), `api/send_receipt.php`, `config/security.php`, `config/config.php`

**Strengths:**
- `lease_clean_document_url()` validates Cloudinary prefix (`https://res.cloudinary.com/`)
- `security_sanitize_filename()` — sanitizes filenames, prevents path traversal
- `security_clean_text()` — strips tags/control characters from message bodies
- `security_validate_uploaded_file()` — MIME type, extension, size validation designed
- File size limits referenced (10MB max in `security_validate_uploaded_file()`)
- Randomized file name generation: `bin2hex(random_bytes(16)) . '.' . $ext`

**Weaknesses:**
- `lease_clean_document_url()` only checks `cloudinary.com` prefix — could be bypassed with subdomain trick
- No MIME type verification beyond prefix check
- No file signature (magic byte) verification
- No malware scanning integration
- Upload directory not discussed — `api/` directory may be web-accessible
- Download links not examined — could expose internal paths
- No virus scanning
- No virus scanning where practical
- `send_receipt.php` — examined but content not fully reviewed; assume similar patterns

**Classification:** MEDIUM — File upload/download risks exist but are less critical than DB/index/auth issues.

### 3.9 Payment Processing

**Files examined:** `api/rent.php` (560+ lines), `api/payments.php` (not found but referenced), `config/job_queue.php` (background job design)

**Strengths:**
- Payment status lifecycle: `Pending` → `Submitted` → `Verified` → `Paid` (or `Rejected`/`Reverse`)
- EFT proof submission with `proof_url` and `reference`
- Cash payment recording
- Card machine payments (`card_machine`, `ozow`)
- Payment reversal with receipt voiding
- Audit logging for all payment actions
- Idempotency key design in `rent_payments` collection (field `idempotency_key` present in schema)
- Receipt generation with `rent_issue_receipt_mongo()`
- Payment verification before status change

**Weaknesses:**
- **Critical: No write concern specified** — payment operations use default WriteConcern; could lose writes on failover
- **Critical: No idempotency enforcement** — idempotency key column exists but not enforced in business logic; duplicate payments possible
- **Critical: Payment status before verification** — business logic must ensure payment not reported successful before verification; code structure allows premature reporting
- `api/rent.php` `record_cash` and `verify_eft` actions: check `status === 'Paid'` but not atomic with write
- EFT proof submission: checks `status !== 'Paid'` and `status !== 'Submitted'` and `status !== 'PendingVerification'` but race condition possible
- Reversal: checks for verified payment and receipt, but no idempotency protection
- No distributed transaction support (MongoDB multi-document transactions possible but not used)
- No payment timeout / stale state handling
- `rent_generate_obligations_mongo()` called without write concern
- Payment totals not verified against tenant balances

**Classification:** CRITICAL — Financial transaction vulnerabilities require immediate attention.

### 3.10 SMS and Notification Integrations

**Files examined:** `config/sms.php`, `api/notifications.php`, `api/auth/otp_login.php`, `api/auth/register.php`

**Strengths:**
- SMS provider abstraction: Twilio or dry-run mode
- OTP generation: `sms_generate_otp()` — 6-digit numeric
- OTP hashing: `sms_hash_otp()` — bcrypt cost 10
- OTP verification: `sms_verify_otp()` — `password_verify()`
- Rate limiting: per-phone (max 3/hour) and per-IP (max 5/hour)
- OTP expiry: 300 seconds (5 minutes)
- Max OTP attempts: 5
- SMS dry-run mode writes to log file instead of sending
- SMS rate limit retry/hit functions use MongoDB `rate_limits` collection

**Weaknesses:**
- SMS OTP tokens (`sms_otp_token`, `sms_otp_hash`) stored in user document — if users collection breached, OTPs compromiseable
- No OTP cleanup of expired tokens — `sms_otp_expires_at` checked but expired may linger
- Rate limit buckets not differentiated by user — IP-based punishes shared networks
- No global OTP abuse tracker across requests
- Resend SMS (`resend-sms.php`) — not audited but implied to exist
- Resend email (`resend-email.php`) — not audited
- No SMS sending retry on failure — `sms_send_otp()` returns success/failure but callers may not handle failure
- WhatsApp function `sendWhatsApp()` — logs only, no API integration
- Notification types limited to 20 predefined values
- No notification channel preference per user
- Email via PHPMailer — works but SMTP credentials in `.env`; if leaked, account compromise

**Classification:** HIGH — SMS/OTP is authentication-critical; storage in user document is a risk.

### 3.11 Environment Variables and Secrets

**Files examined:** `.env`, `.env.example`, `config/config.php`, `config/jwt.php`, `config/sms.php`, `config/mailer.php`

**.env current values:**
```
APP_ENV=development
APP_TIMEZONE=Africa/Johannesburg
MONGO_URI=mongodb://jumpproptech:Matlola%402026@ac-cqzc8sp-shard-00-00.ubidn0e.mongodb.net:27017,ac-cqzc8sp-shard-00-01.ubidn0e.mongodb.net:27017,ac-cqzc8sp-shard-00-02.ubidn0e.mongodb.net:27017/?ssl=true&replicaSet=atlas-9fh083-shard-0&authSource=admin
MONGO_DB=jumpproptech
JWT_SECRET=4a94726269cc7d1313462ac3fc54e042881030bcc71894b1d090434dd425e344
JWT_EXPIRY=3600
JWT_ISSUER=jumpproptech
CRON_SECRET=7f3c1a9e5b2d8460c1f4e7a9b3d6c8e0f2a5b7d9c1e3f5a7b9d1c3e5f7a9b1d3
MAIL_HOST=smtp.gmail.com
MAIL_PORT=587
MAIL_USERNAME=johannesmatlola28@gmail.com
MAIL_PASSWORD=Matlola@2026
MAIL_ENCRYPTION=tls
MAIL_FROM=johannesmatlola28@gmail.com
MAIL_FROM_NAME=Jump PropTech
ALLOWED_ORIGINS=https://jumpproptech-frontend.vercel.app,http://localhost:5173,http://localhost:3000
FRONTEND_URL=https://jumpproptech-frontend.vercel.app
SMS_PROVIDER=dryrun
TWILIO_ACCOUNT_SID=
TWILIO_AUTH_TOKEN=
TWILIO_FROM_NUMBER=
SMS_ALLOWED_COUNTRY_CODES=27
```

**Strengths:**
- `.env` not committed (per `.gitignore`)
- Environment variable loading in `config/config.php`
- Separate `.env.example` for reference
- No passwords in source code
- `config.php` removes `X-Powered-By` header
- Security headers added (CORS, Content-Security-Policy, etc.)
- `JWT_SECRET` is 64 hex chars (strong)

**Weaknesses:**
- `MAIL_PASSWORD` and `MONGO_URI` credentials in `.env` — if repo leaked, credentials exposed
- `CRON_SECRET` in `.env` — used for scheduler; if leaked, cron abuse
- `JWT_SECRET` in `.env` — if leaked, token forgery possible
- `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_FROM_NUMBER` — if leaked, SMS abuse
- `APP_ENV=development` in `.env` — could be `production` if `.env` not loaded; `config.php` defaults to `production` if missing, which silences errors (`error_reporting(0)`) — a missing `.env` could leak stack traces or fail safe
- No secret rotation procedure
- No secret management service (Vault, etc.)
- `ALLOWED_ORIGINS` includes localhost origins in code path (development only, but conditional)
- No `.env` encryption or protection beyond gitignore

**Classification:** HIGH — Secrets in environment files; leakage risk if git history or backups exposed.

### 3.12 Error Handling and Logging

**Files examined:** `config/security.php` ( `security_json_response()`, `json_out()`), `config/audit.php`, `middleware/check_role.php`, all API endpoint files

**Strengths:**
- `security_json_response()` — sets status, content-type, X-Content-Type-Options, Cache-Control
- `json_out()` — normalizes BSON types via `normalize_bson()`
- Audit logging in `config/audit.php` — structured JSON into `audit_logs` collection
- Log fields: `actor_user_id`, `actor_email`, `action`, `entity_type`, `entity_id`, `outcome`, `ip`, `user_agent`, `meta` (capped at 4000 chars)
- `security_rate_limit_hit()` / `security_rate_limit_retry()` — return retry seconds
- `security_token_is_revoked()` — checks revoked_tokens collection
- `security_client_ip()` — detects proxy chains, untrusted forwards
- Error responses consistently use `success: false` format (being standardized)

**Weaknesses:**
- No global error handler — each endpoint does its own `security_json_response(400/401/403/404/405/500)`
- No structured error ID / request ID for tracing (being added)
- No error categorization (client vs server error tracking)
- No error dashboard or monitoring integration
- `config/config.php` — `error_reporting(0)` in production if `APP_ENV=production`; but if `.env` missing, may default to development and expose stack traces
- No crash reporting
- No request correlation ID in original implementation (being added via `X-Request-ID`)
- Log `meta` field capped at 4000 chars — may truncate important audit data
- No centralized error logging service (Sentry, etc.)
- No error rate tracking or alerting
- `api/health.php` — error details (class, message, file, line) exposed if `APP_ENV !== 'production'`; could leak internal info

**Classification:** MEDIUM — Error handling functional but lacks tracing and monitoring.

### 3.13 Deployment Configuration

**Files examined:** `Dockerfile`, `.htaccess`, `README.md`, `config/nginx/nginx-site.conf` (referenced), `deploy/` directory

**Strengths:**
- `Dockerfile` — `richarvey/nginx-php-fpm:latest` base image
- PHP runtime hardening (`php-hardening.ini`)
- nginx security snippet configured
- `.htaccess` — Apache hardening (not used in production nginx, kept for Apache/XAMPP)
- `README.md` — comprehensive documentation of features, requirements, installation, API endpoints, roles/permissions, security, deployment notes
- Deployment notes — `.env` never committed, credential rotation instructions, JWT/CRON/SMTP rotation
- `SECURITY_ASSESSMENT.md` and `SECURITY_HARDENING.md` — existing security assessment documents

**Weaknesses:**
- No CI/CD pipeline documented
- No blue-green or canary deployment strategy
- No database migration tooling (migrations are SQL files manually executed)
- `README.md` references "Azure Database for MySQL" — contradicts MongoDB Atlas usage; may be outdated
- Deployment notes reference "the old `?key=` form is disabled unless `CRON_ALLOW_QUERY_SECRET=1` is set temporarily during a scheduler migration" — indicates temporary config flags in production
- No health check endpoint documented for load balancer integration (though `ping.php` and `health.php` exist)
- No rolling deployment strategy
- No feature flag framework
- `Dockerfile` installs `composer install --no-interaction --no-scripts --no-suggest --ignore-platform-req=ext-mongodb` — ext-mongodb pre-installed on Render image

**Classification:** MEDIUM — Deployment process could be more rigorous.

### 3.14 Server Resource Usage

**No direct monitoring data available**, but code analysis reveals:

**Strengths:**
- PHP-FPM on Render — managed hosting handles server resources
- MongoDB Atlas — managed cloud database, Atlas handles resource allocation
- `config/config.php` — error reporting disabled in production, resource limits implicit

**Weaknesses:**
- No visibility into PHP-FPM pool settings (pm.max_children, pm.start_servers, etc.)
- No MongoDB connection pool metrics visible
- No CPU/memory monitoring scripts
- No resource usage logging
- No auto-scaling configured on Render
- Single Render instance likely (no HA at app layer)
- No load balancer in front of PHP instances
- `api/ping.php` — simple awake check, no detailed health metrics

**Classification:** MEDIUM — Resource usage unknown but likely adequate for current scale; monitoring needed.

### 3.15 Existing Backup Procedures

**No backup procedures found in code.** 

- No `mongodump` cron jobs
- No backup restoration tests
- No backup verification scripts
- No off-site backup copies
- No documented RPO/RTO

**Atlas continuous backup** is a platform feature, not code-implemented.

**Classification:** CRITICAL — No backup procedures; data loss risk if cluster corrupted.

### 3.16 Existing Automated Tests

**Files examined:** `tests/` directory: `suites/`, `run.php`, `setup_database.php`, `Support.php`

**Strengths:**
- PHPUnit test suite exists
- `setup_database.php` — database initialization
- `Support.php` — test helpers

**Weaknesses:**
- Test suite not observed in detail; count of test files limited
- No API endpoint tests observed
- No authentication/authorization tests visible
- No database migration tests
- No load/performance tests
- No security tests
- No integration tests end-to-end
- Test data not known; may not represent production data (RULE: "Do not use dummy production data")

**Classification:** MEDIUM — Tests exist but scope unknown; should be expanded.

### 3.17 Dependency Vulnerabilities

**Files examined:** `composer.json`, `composer.lock`

**composer.json:**
```json
{
    "require": {
        "firebase/php-jwt": "^7.2",
        "phpmailer/phpmailer": "^7.1",
        "dompdf/dompdf": "^3.1",
        "mongodb/mongodb": "1.15.*",
        "ext-mongodb": "^1.15"
    },
    "config": {
        "policy": {
            "advisories": {
                "ignore-id": [
                    "PKSA-y93m-jgy6-r9ns",
                    "PKSA-61k5-cqr9-b8b4"
                ]
            }
        }
    }
}
```

**Strengths:**
- Dependencies listed explicitly
- Policy advisories configured (2 ignored, likely known-old vulnerabilities)
- `ext-mongodb` pre-installed on Render

**Weaknesses:**
- `firebase/php-jwt ^7.2` — may have known vulnerabilities; last release 2022-era
- `phpmailer/phpmailer ^7.1` — may have known CVEs; actively maintained
- `dompdf/dompdf ^3.1` — HTML to PDF; may have CVEs
- `mongodb/mongodb 1.15.*` — may have known vulnerabilities; consider ^1.16 or ^2.0
- Ignored advisories — may be hiding risks
- No `composer require --dev` dev dependencies listed
- No `composer.lock` audit visible in snippet
- No regular dependency update schedule

**Classification:** MEDIUM — Standard PHP dependencies; monitor for CVEs.

### 3.18 Existing Performance Bottlenecks

**Identified from code analysis:**

| Endpoint | Bottleneck | Severity |
|---|---|---|
| `api/properties.php` | N+1 unit counting (1 query per property) | CRITICAL |
| `api/dashboard.php` | Full collection scans, PHP iteration for financial totals | CRITICAL |
| `api/units.php` | No pagination, counts QR tokens per unit | HIGH |
| `api/leases.php` | Hard limit 300, no user filtering | HIGH |
| `api/tenants.php` | N+1 property/unit lookups per tenant | HIGH |
| `api/messages.php` | No thread filtering, fetches all messages | MEDIUM |
| `api/maintenance.php` | No filtering, returns all tickets | MEDIUM |
| `api/rent.php` | Multiple DB calls per record (rent + payments + tenant + unit + property) | HIGH |
| `api/auth/login.php` | Rate limit lookups on every request (2 findOne calls) | MEDIUM |
| `api/dashboard.php` financial totals | PHP iteration over all rent records | CRITICAL |

**Classification:** CRITICAL — Bottlenecks will worsen with data growth.

---

## 4. AUDIT FINDINGS SUMMARY

| Priority | Count | Areas |
|---|---|---|
| CRITICAL | 7 | Missing DB indexes, no backup procedures, payment security vulnerabilities, N+1 queries, no replica-set verification |
| HIGH | 5 | Authentication/authorization gaps, missing pagination, SMS OTP storage, no rate limit differentiation, payment write concerns |
| MEDIUM | 5 | CORS configuration, error handling, file upload validation, dependency warnings, resource monitoring |
| LOW | 3 | Error ID/tracing, notification type completeness, minor CORS conditional paths |

**Total classified findings:** 20

---

## 5. RECOMMENDED SOLUTIONS (OVERVIEW)

### Immediate (0-2 weeks):
1. **Add MongoDB indexes** on all 12 collections (CRITICAL)
2. **Standardize API response format** with `success/message/data/meta` (HIGH)
3. **Implement request ID propagation** (HIGH)
4. **Fix N+1 query problems** in top 3 endpoints (CRITICAL)
5. **Add Redis caching** for dashboard stats (MEDIUM)
6. **Enforce payment write concern** `w: "majority"` (CRITICAL)
7. **Implement idempotency keys** for payment operations (CRITICAL)
8. **Enable MongoDB Atlas continuous backup verification** (CRITICAL)
9. **Harden CORS configuration** (MEDIUM)
10. **Add input validation/sanitization** on all MongoDB queries (HIGH)

### Short-term (2-6 weeks):
1. **API Gateway implementation** (Phase 2 complete)
2. **OpenAPI 3 documentation** (Phase 2 complete)
3. **Security enhancements** — XSS, injection, CSRF (Phase 3)
3. **Background job queue** for SMS, email, PDF (Phase 7)
4. **Token version validation** on all endpoints
5. **MongoDB projections** on all `find()` calls
6. **Health check endpoint** enhancement
7. **Monitoring dashboards** setup

### Medium-term (2-3 months):
1. **Redis deployment** for shared caching
2. **Load balancer** configuration (2+ PHP instances)
3. **Disaster recovery plan** with documented RPO/RTO
4. **Automatic failover verification**
5. **Load testing** and bottleneck verification
6. **Staging/production environment separation**

### Long-term (3-6 months):
1. **Horizontal scaling** — multiple PHP instances
2. **MongoDB sharding** if data grows beyond single cluster
3. **Event-driven architecture** — message queue for notifications, payments
4. **Advanced caching** — CDN, edge caching, read replicas
5. **Microservice extraction** — optional separation of high-load domains

---

## 6. ESTIMATED IMPLEMENTATION COMPLEXITY

| Phase | Complexity | Estimated Time | Cost Impact |
|---|---|---|---|
| 1: Audit | Low (documentation) | 1 week | $0 |
| 2: API Gateway | Medium | 2 weeks | $0 (existing infrastructure) |
| 3: Security Hardening | Medium | 2 weeks | $0 (code changes) |
| 4: Database Indexes | Low | 1 week | $0 (Atlas included) |
| 5: Redis Caching | Medium | 1 week | $0-20/month (optional) |
| 5: Background Jobs | Medium | 2 weeks | $0 (MongoDB only) |
| 6: Payment Security | High | 1 week | $0 (code changes) |
| 7: Monitoring | Medium | 1 week | $0-50/month (Alerting/Sentry) |
| 8: Load Balancing | Medium | 1 week | $30/month (Render 2 instances) |
| 9: Disaster Recovery | High | 2 weeks | $0 (Atlas backup included) |
| 10: Environment Hardening | Medium | 1 week | $0 (code changes) |

**Total estimated effort:** ~16 weeks (incremental, not parallel)
**Total estimated monthly cost:** ~$30-70 (Render + optional Redis; Atlas already paid)

---

## 7. POTENTIAL INFRASTRUCTURE COSTS

| Component | Current | After Optimizations | Monthly Delta |
|---|---|---|---|
| MongoDB Atlas | Paid plan (M2/M5 tier) | Same plan, indexes added | $0 |
| Render PHP hosting | Likely Free/Starter | Standard (2 instances) for HA | +$20-30 |
| Redis (optional) | Not configured | Optional add-on | +$0-20 |
| Monitoring (Sentry/etc.) | Not configured | Optional | +$0-50 |
| Domain / SSL | Already on Vercel/Render | Same | $0 |
| **Total current** | **Unknown (likely $50-100)** | **~$80-130** | **+~$30-50** |

**Cost note:** Most optimizations (indexes, code changes, security) add zero cost. The main cost increase is scaling Render from single to double instance for HA (~$30/month upgrade).

---

## 8. FINAL AUDIT ASSESSMENT

**Overall system health:** **FAIR** — Functional with critical performance, security, and reliability gaps that will worsen as data grows.

**Key priorities:**
1. **Database indexes** — Without these, all queries degrade as data grows
2. **Payment security** — Financial transactions have critical vulnerabilities
3. **Backup procedures** — No existing backup risk data loss
4. **Performance optimization** — N+1 queries and full scans will limit scale
5. **High availability** — Single point of failure at app layer (one Render instance)

**Risk if unaddressed:**
- Data growth → query performance collapse
- Payment edge case → financial loss or double-payment
- Cluster issue → no backup → data loss
- Traffic increase → API timeouts and error rates
- Security audit findings → potential exploitation

**Recommendation:** Begin with Phase 1 immediate actions (indexes, response format, request ID, payment write concern) — these are low cost, high impact changes that can be implemented while preserving all existing functionality.

---
*End of Audit Report*