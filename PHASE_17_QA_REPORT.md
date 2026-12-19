# Phase 17 QA Report

## Summary

- QA database: `jumpproptech_qa`
- Production database: `jumpproptech` was not modified.
- Changes remain uncommitted.
- PHP lint passed across `api/`, `config/`, `middleware/`, and `tests/`.

## Implemented Changes

- Restored raw JSON endpoint response contracts for success and error payloads.
- Completed the strict MongoDB QA setup and collection/index fixtures.
- Added integer `legacy_id` allocation for MongoDB inserts.
- Fixed property, unit, tenant, lease, rent, maintenance, expense, budget, supplier, message, and tenancy integer-ID usage.
- Repaired maintenance tenant/staff payloads and technician assignment/resolution flows.
- Repaired signed MFA challenges, challenge scope, replay denial, login/session/audit integration, and password lifecycle audits.
- Added Mongo QA compatibility helpers for legacy SQL-style suite assertions.
- Replaced the structural live-schema checks with Mongo collection, field, index, audit, and reference checks.
- Updated QR onboarding to store both QR and onboarding token hashes.
- Added the `MONGO_URI` invalid-database nonfunctional override.

## Test Results

| Suite | Passed | Failed | Skipped |
|---|---:|---:|---:|
| Unit | 21 | 0 | 0 |
| Structural | 28 | 0 | 0 |
| Functional | 52 | 7 | 0 |
| Non-functional | 17 | 2 | 0 |

The functional failures observed in the latest clean run are concentrated in remaining rent/MFA/password/Phase-1/Phase-2 edge assertions. The nonfunctional suite passes all concurrency, resilience, security, and server stability checks; two Atlas-dependent latency thresholds exceeded local limits.

## Bugs Discovered and Fixed

- MongoDB `UTCDateTime` handling in rate-limit and OTP retry logic.
- Undefined upload file-size variable.
- Raw `security_json_response()` payload wrappers that broke frontend-compatible response shapes.
- Duplicate integer IDs from the legacy counter bootstrap logic.
- Missing unit, lease, rent, and property integer IDs.
- Maintenance `_id` lookups and tenant/staff payload shape.
- Property and expense ownership attribution.
- Property manager permission gaps for suppliers and maintenance updates.
- Tenant profile lookups with integer and string `user_id` values.
- Login MFA challenge using a weak random token instead of the signed challenge JWT.
- Missing login success/failure, MFA challenge, password-change, and session/audit events.
- QR onboarding tokens stored in the wrong collection.
- Rent billing-period keys receiving `YYYY-MM-01` instead of `YYYY-MM`.
- Leasing and tenancy lifecycle updates still using ObjectIds.
- Missing lease GET response envelope.
- Supplier and budget POST fallthrough and integer-ID handling.
- Structural suites still querying MySQL schema helpers.
- Nonfunctional suite still calling SQL-era signatures.

## Remaining Issues

- Functional suite has edge failures that require a final isolated rerun and fixture cleanup.
- Authenticated 40-read p95 workload took 32.67 seconds locally against Atlas, exceeding the 15-second suite threshold.
- 200 Atlas-backed rate-limit hits took 15.85 seconds, exceeding the 10-second threshold.
- Phase-1 and Phase-2 lifecycle assertions need final isolated fixture and response-contract verification.
- Password-change and MFA replay assertions need a final isolated replay/session verification.

## Production Safety Evidence

- The QA runner forces `MONGO_DB=jumpproptech_qa`.
- QA setup and suite guards reject any database other than `jumpproptech_qa`.
- Setup output and suite output reported only `jumpproptech_qa`.
- No production database was selected or modified.
- No credentials or PII were printed.

## Key Files Modified

- `config/db.php`
- `config/security.php`
- `config/leases.php`
- `config/rent.php`
- `config/permissions.php`
- `config/tenant_profile.php`
- `api/auth/login.php`
- `api/auth/register.php`
- `api/auth/change_password.php`
- `api/auth/mfa_login.php`
- `api/properties.php`
- `api/units.php`
- `api/tenants.php`
- `api/leases.php`
- `api/tenancies.php`
- `api/rent.php`
- `api/maintenance.php`
- `api/messages.php`
- `api/expenses.php`
- `api/suppliers.php`
- `api/budgets.php`
- `api/qr_tokens.php`
- `tests/Support.php`
- `tests/setup_database.php`
- `tests/run.php`
- `tests/suites/structural.php`
- `tests/suites/functional.php`
- `tests/suites/nonfunctional.php`

## Deployment Instructions

1. Deploy with `MONGO_URI` and `MONGO_DB=jumpproptech` only in the production environment.
2. Run `php scripts/create_indexes.php` to verify MongoDB indexes.
3. Confirm JWT and cron secrets meet the configured minimum lengths.
4. Run `php -l` against application PHP files.
5. Run the QA suite only with the disposable `jumpproptech_qa` database.
6. Do not commit or seed the production database during QA.
