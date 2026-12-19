# JumpPropTech Backend API

A modern PHP REST API for the internal JUMP PROPTECH property-management platform, built with PDO, JWT authentication, and PSR-4 autoloading support.

## Features

- JWT-based authentication
- Approved role-based access control (8 staff roles + tenant)
- Company-owned property, unit, tenant, and rent management
- Expense tracking
- Maintenance request system
- Automated invoice generation
- Email notifications via PHPMailer
- PDF generation via DomPDF
- Staff account management
- Append-only audit logging

## Requirements

- PHP 8.0+
- MySQL 5.7+ / MariaDB 10.3+ (production: Azure Database for MySQL)
- Composer
- Apache/Nginx

## Installation

1. Clone the repository
```bash
git clone <repo-url>
cd jumpproptech-backend
```

2. Install dependencies
```bash
composer install
```

3. Configure environment variables
```bash
cp .env.example .env
```
Edit `.env` with your database, mail, and JWT credentials.

4. Run the migrations in `migrations/` (start with `2026-11-17_phase0_roles_and_company.sql`)
5. Start your server

## Environment Variables

See `.env.example` for all available configuration options.

## API Endpoints

### Authentication
- `POST /api/auth/login.php` - User login (returns `mfa_required` + `mfa_token` when 2FA is on); unexpected server errors include a `request_id` to match the PHP error log.
- `POST /api/auth/mfa_login.php` - Complete login with a TOTP or recovery code
- `GET /api/auth/mfa_status.php` - Is 2FA enabled for the current account?
- `POST /api/auth/mfa_setup.php` - Start 2FA enrolment (requires your password)
- `POST /api/auth/mfa_enable.php` - Confirm a TOTP code and receive recovery codes
- `POST /api/auth/mfa_disable.php` - Disable 2FA (requires password + code)
- `POST /api/auth/register.php` - Tenant registration
- `POST /api/auth/forgot_password.php` - Password reset request
- `POST /api/auth/change_password.php` - Change password

### Properties
- `GET /api/properties.php` - List properties
- `POST /api/properties.php` - Create property (super admins must include the target `landlord_id`)

### Units
- `GET /api/units.php` - List units
- `POST /api/units.php` - Create unit

### Tenants
- `GET /api/tenants.php` - List tenants
- `POST /api/tenants.php` - Create tenant

### Rent
- `GET /api/rent.php` - List rent records
- `POST /api/rent.php` - Record payment

### Dashboard
- `GET /api/dashboard.php` - Dashboard statistics

### FAQ Assistant
- `GET /api/faq_bot.php` - Get suggested FAQ questions (requires authentication)
- `POST /api/faq_bot.php` - Get an FAQ answer or queue an unanswered question for staff assistance (requires authentication)
- `GET /api/faq_bot.php?view=assistance_queue` - List pending FAQ assistance requests (requires `messages.view`)

### Admin
- `GET /api/staff.php` - List staff accounts (requires `staff.view`)
- `POST /api/staff.php` - Create a staff account with an approved `staff_role` (requires `staff.manage`)
- `PATCH /api/staff.php` - Edit staff name, email or phone; change role/status; or reset another staff member's password (requires `staff.manage`; password/role/status changes revoke sessions)
- `GET /api/auth/profile.php` - Read the signed-in staff member's safe profile
- `PATCH /api/auth/profile.php` - Edit the signed-in staff member's name and phone; email changes remain administrator-managed
- `POST /api/auth/change_password.php` - Change the signed-in user's password using the current password
- `POST /api/auth/forgot_password.php` and `/api/auth/reset_password.php` - Request and complete a one-time email reset
- `POST /api/control_center/accounts.php` with `action: trigger_password_reset` - Super Administrator sends a reset link to a selected account
- `php scripts/bootstrap_staff_accounts.php --plan|--apply` - Safely provision the initial Super Administrator, Administrator and Property Manager from environment-supplied names/emails/passwords
- `POST /api/admin/create_landlord.php` - **Retired/legacy**; kept only for historical compatibility
- `POST /api/admin/toggle_sub.php` - **Dormant**; the subscription gate has been removed
- `GET /api/admin/stats.php` - System stats (Super Administrator only)

## Roles and permissions

The approved model is eight staff roles plus tenant:
`super_administrator`, `administrator`, `property_manager`, `finance_accountant`,
`maintenance_manager`, `maintenance_technician`, `reception_support`, `auditor`.

Legacy `users.role` values are mapped to the approved roles by
`config/permissions.php`. See `docs/PERMISSIONS.md` for the capability matrix and
migration notes. Login payloads include a role-specific `dashboard_key`; the
frontend is responsible for routing each key to its distinct dashboard. Only a
Super Administrator can manage the Super Administrator tier. The public
marketplace, landlord/agency self-registration and paywall are frozen and must
not be extended.

## Security

- Passwords must be 8–12 characters with uppercase + lowercase + number + symbol, pass the common-password blocklist, and are hashed using `password_hash()` with BCRYPT (cost 12)
- JWT access tokens with `scope`, `jti` and `ver` claims (single-device and global revocation)
- TOTP two-factor authentication (RFC 6238) with single-use, hashed recovery codes
- Role-based access control enforced server-side on every request
- CORS allowlist; strict security headers and `no-store` on every API response
- SQL prepared statements and input sanitisation
- Environment variables for sensitive data; `.env` is never committed
- CI runs secret scanning, dependency audits and PHP/TypeScript builds

## Deployment notes

- Copy `.env.example` to `.env` and fill in real values. `.env` is never
  committed or baked into the image.
- The container serves nginx, so `.htaccess` is **not** used. Hardening lives in
  `deploy/nginx-security.conf` and is loaded through
  `conf/nginx/nginx-site.conf` (the base image copies that file over
  `sites-available/default.conf` on start). Keep both files in the image.
- The invoice cron at `/api/cron/generate_invoices.php` reads `CRON_SECRET` from
  the `X-Cron-Secret` header (or `Authorization: Bearer <CRON_SECRET>`). The old
  `?key=` form is disabled unless `CRON_ALLOW_QUERY_SECRET=1` is set temporarily
  during a scheduler migration. Point the scheduler at a private address; nginx
  only allows loopback by default.
- Rotate `JWT_SECRET`, `CRON_SECRET`, database and SMTP credentials if they were
  ever committed to git history, then redeploy.

## License

Proprietary
