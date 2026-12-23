# JUMP PROPTECH — Authentication Frontend

A complete, mobile-first authentication UI that connects to the JUMP PROPTECH
PHP / MongoDB backend API. It is **not** a separate backend — it never touches
MongoDB directly; all calls go through the secure API under `/api/auth/`.

## Files

| File | Purpose |
|------|---------|
| `index.html` | Single-page app: Login, Sign Up, Forgot Password, OTP Verification, Reset Password, Logged-in state |
| `style.css` | JUMP PROPTECH design system (ivory `#F8F6F1`, black `#171717`, champagne gold `#C5A46D`) |
| `app.js` | Form handling, validation, API calls, JWT session storage, OTP countdown, navigation |

## Screens & flow

1. **Sign up** → `POST /api/auth/register.php` (creates an unverified account)
2. **OTP verification** → `POST /api/auth/send-email-otp.php` sends a 6-digit code;
   `POST /api/auth/verify-email-otp.php` verifies it and marks `email_verified = true`
3. **Log in** → `POST /api/auth/login.php` (returns a JWT; stored in session/local storage)
4. **Forgot password** → `POST /api/auth/forgot_password.php` (sends a reset link by email)
5. **Reset password** → opened from the reset link (`?token=`), `POST /api/auth/reset_password.php`
6. **Log out** → `POST /api/auth/logout.php` (revokes the token / bumps `token_version`)

## Backend endpoints added

- `api/auth/send-email-otp.php` — rate-limited, sends a 6-digit code, stores only a bcrypt hash
- `api/auth/verify-email-otp.php` — verifies the hashed code, single-use, flags the email as verified
- `config/db.php` — added `email_otps` collection indexes

Existing endpoints used: `register.php`, `login.php`, `forgot_password.php`, `reset_password.php`, `logout.php`.

## Configuration

Edit the `<script>` tag in `index.html`:

```html
<script src="app.js" data-api-base="" defer></script>
```

- Leave `data-api-base=""` (default) for same-origin installs. The app auto-detects a
  `proptech` sub-folder (e.g. XAMPP at `/jumpproptech-backend/...`) and prefixes the API accordingly.
- For a cross-origin setup, set it to your API origin, e.g.
  `data-api-base="https://api.jumpproptech.com/api"`, and add that origin to the backend's
  `ALLOWED_ORIGINS` / `CORS_ALLOWED_ORIGINS` env var (see `config/config.php`).

## Environment (`backend/.env`)

Emails are sent via PHPMailer SMTP. Configure at minimum:

```
MONGO_URI=...
MONGO_DB=jumpproptech
JWT_SECRET=<32+ random chars>
MAIL_HOST=smtp.gmail.com
MAIL_PORT=587
MAIL_USERNAME=...
MAIL_PASSWORD=...
MAIL_FROM=noreply@yourdomain.com
MAIL_FROM_NAME=Jump PropTech
FRONTEND_URL=<where this frontend is hosted>
ALLOWED_ORIGINS=<this frontend's origin>
APP_ENV=development   # enables localhost CORS during local dev
```

Without working SMTP credentials, verification/reset emails will not be delivered — this is a
delivery configuration matter, not an application bug.

## Security notes

- Passwords are hashed with bcrypt (cost 12) by the backend — never plaintext.
- OTPs are stored as bcrypt hashes, single-use, 10-minute expiry.
- JWT access tokens carry `scope`, `jti`, `ver` claims; logout revokes the token and password
  resets bump `token_version` to invalidate all sessions.
- Rate limiting on register / login / OTP / forgot / reset (per IP and per identifier).
- CORS is allowlisted; unknown origins are rejected with 403.

## Scope

Authentication only. No property dashboard, tenant management, listings, finance, or other modules
are built here, per the project scope.
Supabase and Firebase are not used.
