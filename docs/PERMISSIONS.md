# JUMP PROPTECH — Roles and Permissions

**Version:** Phase 2 baseline
**Updated:** 18 November 2026
**Status:** Implemented in `config/permissions.php`. Phase 2 covers tenancy lifecycle, lease versions/signatures, deposits and inspections.

This matrix is the server-side contract. Hiding a button is not authorization. Every protected endpoint must call `authenticate()` and then either `permission_require()` or an explicit, documented role check.

## Account types

| Account type | Purpose |
| --- | --- |
| `staff` | Internal JUMP PROPTECH employee |
| `tenant` | Renter, restricted to their own records |

## Staff roles

| Code | Display name |
| --- | --- |
| `super_administrator` | Super Administrator |
| `administrator` | Administrator |
| `property_manager` | Property Manager |
| `finance_accountant` | Finance / Accountant |
| `maintenance_manager` | Maintenance Manager |
| `maintenance_technician` | Maintenance Technician |
| `reception_support` | Reception / Support |
| `auditor` | Auditor (read-only) |

## Role-specific dashboard keys

Login responses include `dashboard_key` so the frontend can select the role's
home experience without treating all staff as one dashboard. These are stable
keys, not backend URLs; the frontend must route/render the corresponding
dashboard.

| Role | Dashboard key | Primary focus |
| --- | --- | --- |
| `super_administrator` | `control_center` | System oversight, accounts, security and audit |
| `administrator` | `administrator` | Operational administration and portfolio oversight |
| `property_manager` | `property_manager` | Properties, units, tenants and day-to-day operations |
| `finance_accountant` | `finance` | Collections, reconciliation and finance |
| `maintenance_manager` | `maintenance` | Work orders, assignment and maintenance |
| `maintenance_technician` | `maintenance` | Assigned maintenance work |
| `reception_support` | `operations` | Applications, tenant support and operations |
| `auditor` | `audit` | Read-only reporting and audit |
| `tenant` | `tenant` | Own tenancy and tenant services |

## Capability matrix

Legend: **M** = manage, **V** = view, **A** = assigned/limited, — = no access.

| Capability | Super Admin | Admin | Property Manager | Finance | Maint. Manager | Technician | Reception | Auditor |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Staff accounts | M | M | — | — | — | — | — | — |
| Company settings | M | M | — | — | — | — | — | — |
| Audit log | V | V | — | — | — | — | — | V |
| Properties / units | M | M | M | V | V | V | V | V |
| Tenants | M | M | M | V | V | — | V | V |
| Applications / QR | M | M | M | — | — | — | M | V |
| Leases / deposits | M | M | M | V | — | — | — | V |
| Cash payments | M | M | — | M | — | — | — | V |
| EFT verification / reconciliation | M | M | — | M | — | — | — | V |
| Payment reversal | M | M | — | M | — | — | — | — |
| Arrears / late penalties | M | M | V | M | — | — | — | V |
| Maintenance requests | M | M | M | V | M | A | M | V |
| Expenses | M | M | Submit + view | M + approve | Submit + view | — | — | V |
| Suppliers / budgets | M | M | V | M | V | V | V | V |
| Utilities / meters | M | M | M | V | M | — | V | V |
| Reports / exports | M | M | M | M | M | — | V | V |
| Notifications | M | M | V | V | V | V | V | V |
| Messages | M | M | M | M | M | M | M | V |
| JUMP FLUX | M | M | M | M | M | — | — | V (read) |

## Legacy role mapping

The database still contains legacy `users.role` values. `permission_role_for_user()` maps them until every account is migrated:

| Legacy `role` | Approved staff role |
| --- | --- |
| `superadmin` | `super_administrator` |
| `landlord` | `property_manager` |
| `agent` | `property_manager` |
| `maintenance` | `maintenance_technician` |
| `tenant` | tenant (no staff permissions) |

New staff accounts are created through `POST /api/staff.php` with an explicit `staff_role`. The legacy `role` column is written only for compatibility and must never be used for new authorization decisions.

Administrators may manage ordinary staff accounts but cannot create, promote,
modify or deactivate a Super Administrator. Only a Super Administrator can
manage that highest-privilege tier.

## Profile and password lifecycle

`GET/PATCH /api/auth/profile.php` is the authenticated staff self-service
profile API. It exposes only safe identity fields and permits updating name and
phone; staff email changes are administrator-managed. Tenant profile data
continues to use `/api/tenant_profile.php`.

Use `/api/auth/change_password.php` for a signed-in user's password change
(requires the current password and refreshes the current session while
invalidating other sessions). `/api/auth/forgot_password.php` and
`/api/auth/reset_password.php` provide single-use, expiring email resets.
Administrators can update another staff member's name/email/phone or issue a
temporary password through `PATCH /api/staff.php`; email collisions are
rejected and password, email, role or status changes revoke the target's
sessions. Super Administrators can also trigger an emailed reset link through
`POST /api/control_center/accounts.php`.

The current password policy is 8–12 characters, with uppercase, lowercase,
number and symbol requirements. Profile edits do not change role, account
status or password; those actions use their dedicated authorized workflows.

## Rules

1. **Deny by default.** Unknown roles have no permissions.
2. **Tenant isolation.** A tenant may only read or write records linked to their own `user_id`/tenancy.
3. **Auditor is read-only.** Enforced centrally in `middleware/check_role.php`: any non-GET/HEAD/OPTIONS request returns 403.
4. **Inactive accounts lose access immediately**, even with a valid JWT.
5. **Audit sensitive actions.** Role changes, payment verification, receipt corrections, expense approvals, deposit refunds, exports and QR regeneration must be logged.
6. **No offline privileged actions.** Payment verification, approvals and role changes are online-only.
7. **Least privilege on creation.** Do not create a Super Administrator when an Administrator or Property Manager is sufficient.

## Phase 1 endpoint coverage

| Endpoint | Read permission | Write permission | Notes |
| --- | --- | --- | --- |
| `GET/POST/PATCH /api/properties.php` | `properties.view` | `properties.manage` | Archive via PATCH; archived rows hidden by default |
| `GET/POST/PATCH /api/buildings.php` | `properties.view` | `properties.manage` | Optional building layer under a property |
| `GET/POST/PATCH /api/units.php` | `units.view` | `units.manage` | Building, prepaid meter and archive fields |
| `GET/POST /api/qr_tokens.php` | `qr.manage` | `qr.manage` | Raw token returned once; only SHA-256 hash stored |
| `GET/POST /api/applications.php` | `applications.view` | `applications.review` | Approval creates tenant + tenancy atomically |
| `GET/POST /api/public/onboarding.php` | public | public | Rate-limited, unit-scoped, single-use QR token |

## Phase 2 endpoint coverage

| Endpoint | Read permission | Write permission | Notes |
| --- | --- | --- | --- |
| `GET/POST /api/tenancies.php` | `tenants.view` | `tenants.manage` | Move-in, notice, renewal and termination; ending vacates the unit |
| `GET/POST /api/leases.php` | `leases.view` | `leases.manage` | Versioned lease records; management-supplied documents only |
| `POST /api/tenant_lease.php` | tenant account | tenant account | Explicitly acknowledge only the tenant's own current document and lease version; signatures cannot be replayed or overwritten |
| `GET/POST /api/deposits.php` | `deposits.view` | `deposits.manage` | Append-only ledger; deductions/refunds cannot exceed the held balance |
| `GET/POST/PATCH /api/inspections.php` | `leases.view` | `leases.manage` | Move-in/out and routine inspections with Cloudinary photos |
| `GET /api/generate_lease.php` | `leases.view` | — | Retired (410): the platform no longer generates lease clauses |

## Phase 3 endpoint coverage

| Endpoint | Read permission | Write permission | Notes |
| --- | --- | --- | --- |
| `GET /api/rent.php` | `payments.view` | — | Company-wide register, derived overdue status and per-record payment attempts |
| `GET /api/rent.php?view=arrears` | `arrears.view` (staff) / own (tenant) | — | Aging buckets; future obligations are scheduled, not arrears |
| `POST /api/rent.php` `record_cash` | — | `payments.record_cash` | Full amount only; issues a sequential receipt |
| `POST /api/rent.php` `submit_eft` | — | tenant (own record) or `payments.verify_eft` | Uploads Cloudinary proof only; does not mark rent paid |
| `POST /api/rent.php` `verify_eft` | — | `payments.verify_eft` | Staff confirm the funds cleared, then a receipt is issued |
| `POST /api/rent.php` `reject_eft` | — | `payments.verify_eft` | Reason required; tenant may resubmit |
| `POST /api/rent.php` `reverse` | — | `payments.reverse` | Keeps the record, voids the receipt, never reuses its number |
| `POST /api/rent.php` `generate` | — | `payments.reconcile` | Backfills obligations from the active lease; never overwrites |

Property managers and auditors have read-only `payments.view`/`arrears.view`. Finance and administrators record and verify payments. Tenants can never mark their own rent as paid.

## Phase 4 endpoint coverage

| Endpoint | Read permission | Write permission | Notes |
| --- | --- | --- | --- |
| `GET/POST /api/maintenance.php` | `maintenance.view` | `maintenance.assign` / `maintenance.update` | Internal technician assignment, cost, completion notes, resolution |
| `GET/POST /api/expenses.php` | `expenses.view` | `expenses.submit` / `expenses.approve` | Expenses start pending; one-manager approval; supplier and attachment |
| `POST /api/expenses.php` `approve` / `reject` | — | `expenses.approve` / `expenses.submit` | One-manager approval or rejection with reason |
| `GET/POST /api/suppliers.php` | `suppliers.view` | `suppliers.manage` | Company-approved vendors |
| `GET/POST /api/budgets.php` | `budgets.view` | `budgets.manage` | Per-property, per-category spending plans |

## Migration checklist

1. Run `migrations/2026-11-17_phase0_roles_and_company.sql`.
2. Run `migrations/2026-11-18_phase1_property_tenant_core.sql`.
3. Run `migrations/2026-11-18_phase2_leases_deposits.sql`. A legacy `leases` table without a `version` column is preserved as `leases_legacy`.
4. Run `migrations/2026-11-18_phase3_rent_cash_eft.sql`. It adds `tenants.rent_due_day`, obligation due dates, `rent_payments`, `receipts` and `receipt_sequences`.
5. Run `migrations/2026-11-18_phase4_maintenance_expenses.sql`. It adds `suppliers`, `budgets`, and work-order/expense columns.
6. Verify backfill:
   ```sql
   SELECT role, staff_role, account_type, COUNT(*)
   FROM users GROUP BY role, staff_role, account_type;
   ```
6. Create the company record through a controlled admin action; do not invent a legal name.
7. Create real staff accounts through `POST /api/staff.php`.
8. Keep `subscription_status` dormant. It no longer gates access.
9. Do not re-enable the public marketplace, landlord sign-up or subscription paywall.

For the initial Super Administrator, Administrator and Property Manager
accounts, use `scripts/bootstrap_staff_accounts.php`. It requires role-specific
name, email and password environment variables and an explicit confirmation.
Run `--plan` first; `--apply` creates missing accounts only, refuses email/role
conflicts, does not reset existing passwords, and never prints credentials.
Do not put real passwords in source control or committed `.env` files.

Use these prefixes with `_NAME`, `_EMAIL` and `_PASSWORD` suffixes:

| Account | Environment prefix |
| --- | --- |
| Super Administrator | `JPT_BOOTSTRAP_SUPERADMIN` |
| Administrator | `JPT_BOOTSTRAP_ADMINISTRATOR` |
| Property Manager | `JPT_BOOTSTRAP_PROPERTY_MANAGER` |

Set `JPT_BOOTSTRAP_COMPANY_ID` only when these accounts should be associated
with a verified existing company.

## Open items

- Confirm the final matrix with the owner before enforcing it in production.
- Migrate every remaining legacy endpoint from `$user->role` checks to `permission_require()`.
- Add negative-permission tests for each role after the endpoint migration.
