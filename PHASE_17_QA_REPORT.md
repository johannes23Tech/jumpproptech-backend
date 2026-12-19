# Phase 17 QA Report

## Status

- QA database: `jumpproptech_qa` only.
- Production database: not selected or modified by the QA setup or test runner.
- No commit was created as part of this work.
- The full regression run completed with 130 passes, 2 non-functional latency failures, and 0 skipped checks.

## Implemented

- Restored raw JSON endpoint response contracts and retained endpoint-specific response shapes instead of introducing a universal wrapper.
- Completed the MongoDB QA support, runner, and setup flow with an exact-name database guard, deterministic integer `legacy_id` fixtures, and no credential output.
- Fixed MongoDB relationship, identifier, lifecycle, authorization, idempotency, and response-shape issues across the Phase 17 API work.
- Corrected rate-limit handling for BSON UTC dates and made attempt increments atomic; expired rate-limit windows now reset.
- Optimized property unit counts to use a grouped unit query rather than one count query per property.
- Repaired the tenant-centric tenancy GET response and added a regression assertion for the frontend fields.
- Added five vacant QA units, each under a different QA property, with QR and onboarding tokens. Added two non-approved template placeholders; no legal contract wording was authored.
- Limited EFT proof submission to the current and previous billing months.
- Kept a single AI Assistant experience in navigation. The legacy `/chatbot` page now redirects to the supported assistant route; FAQ replies and unanswered-question handoff to staff are tested.
- Made the staff assistance queue visible independently of message UI options, with a refresh action.
- Improved maintenance payload fields, tenant/unit relationship validation, technician assignment visibility, and technician-only ticket access/resolution. Added visible loading and error feedback and repaired the maintenance refresh action.
- Removed the marketing QR section's redundant auto-opening modal that could not be dismissed.
- Updated the units client adapter to consume paginated unit responses while retaining compatibility with legacy array responses.

## Test Results

| Suite | Passed | Failed | Skipped |
|---|---:|---:|---:|
| Unit | 21 | 0 | 0 |
| Structural | 29 | 0 | 0 |
| Authenticated functional | 63 | 0 | 0 |
| Non-functional | 17 | 2 | 0 |
| **Total** | **130** | **2** | **0** |

The final full run used `php tests/setup_database.php` followed by `php tests/run.php all`.

### Verified functional paths

- Raw API response contracts, security headers, CORS, and generic authentication failures.
- MFA challenge/replay and single-use recovery codes.
- Property and unit visibility, five QA unit/property/QR fixtures, and paginated unit listing.
- Tenant creation, duplicate prevention, lease/tenancy lifecycle, and tenant/unit isolation.
- Payment idempotency, EFT proof verification, and current/previous-month boundaries.
- FAQ answers, unanswered-question queueing, and staff queue access without making external AI-provider calls.
- Maintenance relationship checks, technician assignment restrictions, and assigned-ticket isolation.
- Expense approval permissions, audit events, QR onboarding, and database indexes.

### Failed checks

1. Authenticated reads: 40 sequential property reads took 27.64 seconds; threshold is 15 seconds.
2. Rate-limit bookkeeping: 200 hits took 40.27 seconds; threshold is 10 seconds.

Both are latency-only failures against the configured MongoDB connection. The values varied substantially between runs, including an intermediate full run where rate-limit bookkeeping passed. No thresholds were loosened. The functional correctness and concurrency checks passed.

## Build and Lint

- Structural suite linted all application PHP files successfully.
- Frontend `npm run build` passed, including TypeScript compilation.
- The frontend build still reports unresolved `/fonts/GeistPixel-Circle.woff2` and `/login-bg.jpg` asset references; these warnings predate this change and did not fail the build.
- `git diff --check` passed for the backend worktree.

## Bugs Discovered and Fixed

- Paginated unit responses were treated as arrays in the frontend, making newly created units appear missing.
- The marketing QR page opened a redundant modal automatically and its close handler did nothing.
- The legacy chatbot route depended on a separate local Node service; navigation now leads to the supported FAQ-capable assistant instead.
- Staff assistance queue rendering depended on an unrelated response UI block, hiding queued requests in ordinary conversations.
- Rate-limit attempts did not reset after their time window, and rate-limit updates required multiple read/write operations.
- Property unit counts used an N+1 query pattern.
- Maintenance technician work queues were not filtered to assigned tickets, and direct resolution requests did not enforce assignment ownership.
- Maintenance ticket creation did not validate the submitted tenant-to-unit relationship.
- Maintenance views lacked visible loading/error states and the landlord refresh action did not reload data.
- The tenancy endpoint response did not match the tenant-centric shape consumed by the UI.

## Production Database Safety Evidence

- Setup output identified the selected database as `jumpproptech_qa` and reported 15 seeded users and 84 ensured indexes.
- The runner enforces the exact `jumpproptech_qa` name before starting tests and configures test-only secrets and local service endpoints.
- The QA runner disables external FLUX AI provider settings, so chatbot regression tests do not send prompts to an external provider.
- No QA command selected `jumpproptech`; no production writes were performed, and no `.env` credentials were printed.
- The five added units and template placeholders exist only in the disposable QA fixture database. They were not inserted into production.

## Files Modified

### Backend

- `api/applications.php`
- `api/faq_bot.php`
- `api/flux_ai.php`
- `api/inspections.php`
- `api/maintenance.php`
- `api/properties.php`
- `api/rent.php`
- `api/tenancies.php`
- `api/tenant_data.php`
- `api/units.php`
- `api/tenants.php`
- `api/leases.php`
- `api/expenses.php`
- `config/db.php`
- `config/faq.php`
- `config/leases.php`
- `config/rent.php`
- `config/security.php`
- `tests/Support.php`
- `tests/run.php`
- `tests/setup_database.php`
- `tests/suites/functional.php`
- `tests/suites/structural.php`
- `tests/suites/unit.php`
- `README.md`
- `PHASE_17_QA_REPORT.md`

### Frontend

- `src/App.tsx`
- `src/components/Layout.tsx`
- `src/pages/LandlordMaintenance.tsx`
- `src/pages/MarketingQr.tsx`
- `src/pages/Messages.tsx`
- `src/pages/TenantMaintenance.tsx`
- `src/pages/TenantPayments.tsx`
- `src/utils/api.ts`

## Remaining Issues

- The two non-functional latency thresholds remain unmet under the current MongoDB/network conditions; investigate database proximity/latency and query performance in the target deployment environment.
- Contract templates are QA-only, global placeholders in `pending` approval state. They are not legally usable or unit-specific; supply and approve jurisdiction-appropriate template text before deployment/use.
- The requested Phase 18 security-hardening attachment review did not produce findings: its previously launched read-only review task was cancelled. No Phase 18 remediation was started based on an absent report.
- QA fixtures do not create or alter production properties/units. Add operational units only through the authorized production workflow after deployment and approval.

## Deployment Instructions

1. Deploy the backend and frontend changes through the normal release process; do not copy QA fixtures into production.
2. Set `MONGO_DB=jumpproptech` only in the production environment and keep production credentials outside source control.
3. Configure the FLUX AI provider only where approved; without provider configuration, FAQ responses remain available and unsupported questions are handed off rather than answered with fabricated AI output.
4. Run `php scripts/create_indexes.php` in the intended environment and verify the resulting indexes before rollout.
5. Run PHP lint and the frontend production build as part of deployment checks.
6. Never run `tests/setup_database.php` against production; the QA runner is restricted to `jumpproptech_qa`.
7. Replace pending contract placeholders with management-supplied, legally approved templates before enabling contract issuance.

## End-to-end QR lease workflow addendum

### Implemented

- Added a tenant-only lease acknowledgement endpoint and tenant portal form. The tenant must explicitly consent, type the name on their tenant profile, and acknowledge the current document and lease version.
- Bound acknowledgements to a hash of the document URL, lease version, dates, rent, and deposit. The tenant can only sign their own lease; replay and signature overwrite are rejected.
- Prevented management edits to a lease after any party signs it. Added a unique `(lease_id, party)` index for signatures.
- Extended the Phase 1 functional workflow to use the property-manager QA account from property creation through QR issuance, application review, lease countersignature, activation, and move-in.

### Verification

- The final Phase 1 manager-to-tenant workflow test passed, including QR single-use, explicit consent, stale-version rejection, tenant-only access, duplicate-signature rejection, landlord countersignature, lease activation, and occupied-unit/move-in state.
- `php tests/run.php unit`: 21 passed, 0 failed.
- `php tests/run.php structural`: 27 passed, 2 failed on existing QA data: a `messages.legacy_id` value is not an integer, and the append-only audit assertion found an accumulated row.
- `php tests/run.php functional`: 50 passed, 13 failed. The failures are dominated by persistent QA fixture conflicts and accumulated records; an agent tenant-creation assertion and password lifecycle assertions also remain failed in this run. The workflow and Phase 2 leasing tests passed.
- All application PHP files passed `php -l`; PHP language diagnostics reported no issues in the changed API files. `config/leases.php` retains three existing diagnostics outside the new helper.
- Frontend `npm run build` (TypeScript plus Vite) passed. Vite reported existing unresolved runtime asset references for `/fonts/GeistPixel-Circle.woff2` and `/login-bg.jpg`.
- The existing non-functional suite was not rerun in this continuation; its previous report records two MongoDB latency-threshold failures.

### QA database safety and remaining limitations

- The test runner reported `jumpproptech_qa` as its selected database. The unique signature index was created only in `jumpproptech_qa` after checking that no duplicate `(lease_id, party)` pairs existed. The QA database was not reset, and no production database was selected or accessed.
- The uploaded document used by the workflow test is a QA placeholder, not a lease contract. The signing flow is not a substitute for a qualified e-signature provider or legally reviewed, management-approved contract text. Do not treat the QA acknowledgement as legally binding.
