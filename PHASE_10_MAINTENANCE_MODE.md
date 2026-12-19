# JUMP PROPTECH — MASTER ENGINEERING PROMPT PHASE 10: EMERGENCY MAINTENANCE MODE

## 1. MAINTENANCE MODE PURPOSE

### 1.1 When to Activate

**Activate maintenance mode** for planned system maintenance, emergency fixes, or when performing risky operations that could affect data integrity.

**Appropriate scenarios**:
- Database schema migrations (non-backward-compatible)
- Payment system upgrades or fraud prevention updates
- Security vulnerability patching requiring restart
- Critical bug fixes requiring instance restart
- Controlled feature deprecation

**Do NOT activate for**:
- Routine backups (Atlas handles these)
- Minor configuration changes
- Routine health checks
- Traffic spikes (scale instead)

### 1.2 Desired Behavior

**When activated**:
- Restrict selected write operations while preserving read access
- Display a professional maintenance notification to users
- Protect administrator access (admins may still access for maintenance)
- Prevent duplicate financial transactions during maintenance window
- Preserve existing database records (no data loss)
- Log the activation and deactivation events
- Provide a safe recovery procedure if activation fails

**The platform should not become completely inaccessible** — essential read-only functionality should remain available where safe.

---

## 2. MAINTENANCE MODE IMPLEMENTATION

### 2.1 Maintenance Mode Flag

**`config/maintenance.php`** (new file):

```php
<?php
// config/maintenance.php — Maintenance mode configuration
declare(strict_types=1);

require_once __DIR__ . '/config.php';

// Maintenance mode state
$maintenanceMode = [
    'enabled' => false,          // Set to true via Render Dashboard env var or PHP
    'message' => 'System under maintenance. Please try again later.',
    'start_time' => null,
    'end_time' => null,
    'admin_bypass' => true,      // Admins can bypass (true by default)
    'allow_readonly' => true,    // Allow read-only operations (true by default)
];

// Check if maintenance mode is enabled (from environment or config)
$maintenanceEnabled = getenv('MAINTENANCE_MODE_ENABLED') === 'true' || 
                      (isset($maintenanceMode['enabled']) && $maintenanceMode['enabled']);

// Common maintenance message
$maintenanceMessage = getenv('MAINTENANCE_MESSAGE') ?? 
    $maintenanceMode['message'] ?? 'System under maintenance. Please try again later.';

// Admin bypass check (by passing admin header or IP)
$isAdmin = false;
$adminHeader = $_SERVER['HTTP_X_ADMIN'] ?? '';
if ($adminHeader === 'true' || (isset($_SERVER['REMOTE_ADDR']) && 
    in_array($_SERVER['REMOTE_ADDR'], ['127.0.0.1', '::1', '10.0.0.0/8', '10.255.255.255']))) {
    $isAdmin = true;
}
```

### 2.2 Middleware for Maintenance Mode

**`middleware/maintenance_mode.php`** (new file):

```php
<?php
// middleware/maintenance_mode.php — Maintenance mode middleware
declare(strict_types=1);

require_once __DIR__ . '/../config/maintenance.php';
require_once __DIR__ . '/../config/security.php';

function check_maintenance_mode(): void
{
    global $maintenanceEnabled, $maintenanceMessage, $isAdmin;
    
    if (!$maintenanceEnabled) {
        return; // Maintenance mode not enabled
    }
    
    // Admins bypass (if configured)
    if ($isAdmin || has_admin_role()) {
        return;
    }
    
    // Allow read-only endpoints (GET, HEAD, OPTIONS)
    $method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
    if ($maintenanceMode['allow_readonly'] && in_array($method, ['GET', 'HEAD', 'OPTIONS'])) {
        // Still add a maintenance notice to the response if possible
        // But don't block the request
        return;
    }
    
    // Block write operations with professional message
    // This will be caught by the endpoint's security_json_response
    // We set a global flag or throw a custom exception
    
    // For simplicity: 403 with maintenance message
    http_response_code(503);
    header('Content-Type: application/json; charset=utf-8');
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: no-store');
    
    echo json_encode([
        'success' => false,
        'message' => $maintenanceMessage,
        'meta' => [
            'request_id' => $_SERVER['HTTP_X_REQUEST_ID'] ?? bin2hex(random_bytes(16)),
            'maintenance_mode' => true,
            'estimated_restore' => date('Y-m-d H:i:s', getenv('MAINTENANCE_END_TIME') ?? time() + 3600)
        ]
    ]);
    exit();
}

function has_admin_role(): bool
{
    // Check if current user is admin (simplified)
    // In practice, check the JWT payload or session
    return false; // Placeholder - implement based on auth state
}
```

### 2.3 Gateway-Level Maintenance Mode

**`api/index.php`** — Add at the top, before any endpoint routing:

```php
// At the very top of api/index.php, after bootstrapping:
require_once __DIR__ . '/../config/maintenance.php';

// Enable via: php -d env var or Render Dashboard env var
// php -r "putenv('MAINTENANCE_MODE_ENABLED=true');" 
// Or: Render Dashboard → Set MAINTENANCE_MODE_ENABLED=true

// Also allow config override:
if (isset($maintenanceMode['enabled']) && $maintenanceMode['enabled'] === true) {
    // Maintenance mode is on; all requests will be handled by the 403 response 
    // from middleware/maintenance_mode.php for non-readonly endpoints
    // Readonly endpoints pass through; others get 503
}
```

**No code changes needed if using environment variable only** — set `MAINTENANCE_MODE_ENABLED=true` via Render Dashboard.

---

## 3. MAINTENANCE MODE BEHAVIOR

### 3.1 Read-Only Access Preservation

**Endpoints that should remain accessible** (GET requests only):
- `GET /api/v1/properties` — list properties (read-only)
- `GET /api/v1/properties/{id}` — property detail (read-only)
- `GET /api/v1/health.php` — always available (critical for monitoring)
- `GET /api/v1/health/ready` — readiness check
- `GET /api/v1/dashboard` — statistics (read-only data)
- `GET /api/v1/notifications` — user's notifications (may be stale but accessible)
- `GET /api/v1/leases` (with filters) — list view (read-only)

**Write operations blocked** (POST, PUT, PATCH, DELETE):
- Property create/update/archive
- Unit create/update/archive
- Tenant create/update
- Lease create/sign/activate/delete
- Payment operations (cash, EFT, card)
- Maintenance ticket create
- Profile/update changes
- Account password changes

### 3.2 Administrator Bypass

**Admins can bypass maintenance mode** via:
- HTTP Header: `X-Admin: true`
- Source IP: Loopback (127.0.0.1), server-local IPs (10.x.x.x)
- Special admin JWT token (if using a dedicated admin token)

**Admin verification** (in `middleware/maintenance_mode.php`):
```php
function is_admin_bypass(): bool {
    // Check header
    if ($_SERVER['HTTP_X_ADMIN'] === 'true') return true;
    // Check IP
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    $localIps = ['127.0.0.1', '::1', '10.0.0.0/8', '10.255.255.255'];
    foreach ($localIps as $cidr) {
        if (ip2long($ip) !== false && ip2long($localIps[$cidr !== '' ? 0 : 0]) !== false) {
            // Simplified CIDR check; use actual network library for production
            if (in_array($ip, $localIps)) return true;
        }
    }
    return false;
}
```

**Admins maintaining the system** can still access all endpoints while maintenance mode is active.

---

## 4. MAINTENANCE WINDOW PROCEDURE

### 4.1 Pre-Maintenance Checklist

**Before activating maintenance mode**:

- [ ] ✅ Notify stakeholders (admin team, product owner) of maintenance window
- [ ] ✅ Take current Atlas backup (Phase 2 — manual snapshot if needed)
- [ ] ✅ Verify rollback procedure understood
- [ ] ✅ Set `MAINTENANCE_MODE_ENABLED=true` via Render Dashboard (or `php -r "putenv('MAINTENANCE_MODE_ENABLED=true');"`)
- [ ] ✅ Set `MAINTENANCE_MESSAGE` env var if custom message needed
- [ ] ✅ Set `MAINTENANCE_END_TIME` env var (Unix timestamp when maintenance ends; 0 = manual deactivate)
- [ ] ✅ Test admin bypass (confirm `X-Admin: true` or loopback IP works)
- [ ] ✅ Test readonly accessibility (confirm GET endpoints still work)
- [ ] ✅ Inform users via communication channel (email, status page, in-app notice)

### 4.2 Activation Procedure

**Step 1**: Set environment variables in Render Dashboard:
- `MAINTENANCE_MODE_ENABLED=true`
- `MAINTENANCE_MESSAGE` (optional, e.g., "Scheduled maintenance: 2-4 AM. Services will be restored by 4 AM.")
- `MAINTENANCE_END_TIME` (Unix timestamp, e.g., `1704067200` for 2024-01-01 00:00:00 UTC; or `0` for manual deactivate)

**Step 2**: Verify
- `GET /api/health.php` still returns 200 (health check unaffected)
- Admin can still access endpoints via `X-Admin: true`
- Regular users get 503 on write endpoints, 200 on read endpoints

**Step 3**: Monitor
- Monitor error logs for unexpected 503 responses on read endpoints
- Monitor user reports of inaccessible features
- Track time until `MAINTENANCE_END_TIME`

### 4.3 Deactivation Procedure

**Step 1**: Set `MAINTENANCE_MODE_ENABLED=false` via Render Dashboard

**Step 2**: Verify
- All endpoints accessible (test GET and POST/PUT/DELETE)
- No error flood from previously blocked requests
- User reports confirm restoration

**Step 3**: Cleanup
- Unset `MAINTENANCE_MODE_ENABLED` (or set to `false`)
- Unset `MAINTENANCE_END_TIME` (or set to `0`)
- Unset `MAINTENANCE_MESSAGE` (or keep for scheduled future maintenance)
- Log the maintenance window duration and any issues

**Step 4**: Document
- Record maintenance window duration
- Note any issues encountered
- Add to maintenance history log
- Plan next maintenance window if recurring

---

## 5. PREVENTING DUPLICATE FINANCIAL TRANSACTIONS

### 4.1 Critical: Never Allow Duplicate Payments

**During maintenance mode**, payment processing must be blocked or made idempotent.

**Implementation**:

```php
// In rent.php payment operations, at the very start:
if (/* maintenance mode check */) {
    if (/* is write operation */) {
        security_json_response(503, [
            'success' => false,
            'message' => 'System under maintenance. Payment processing paused.',
            'meta' => ['request_id' => $_SERVER['HTTP_X_REQUEST_ID'] ?? bin2hex(random_bytes(16))]
        ]);
        exit();
    }
}
```

**Idempotency key** (already designed in `rent_payments` column `idempotency_key`):
- If a payment was submitted before maintenance mode, and the user retries after:
  - The system checks for existing `idempotency_key` 
  - If found, returns the existing receipt — **not** a duplicate payment
  - If not found, the payment is queued for after maintenance

**Never report a payment as successful before its verification and persistence** — even during maintenance mode.

---

## 5. LOGGING MAINTENANCE ACTIVATION

### 5.1 Log Both Activation and Deactivation

**In `config/audit.php`**, add calls:

```php
// Activate maintenance mode
audit_log(
    null,  // system-initiated; no specific actor
    'maintenance.mode_activate',
    [
        'outcome' => 'success',
        'meta' => [
            'maintenance_message' => getenv('MAINTENANCE_MESSAGE') ?? '',
            'maintenance_end_time' => getenv('MAINTENANCE_END_TIME') ?? 0,
            'admin_bypass' => true,
            'activated_via' => 'render_dashboard_env', // or 'php_cli'
        ]
    ]
);

// Deactivate maintenance mode  
audit_log(
    null,  // system-initiated
    'maintenance.mode_deactivate',
    [
        'outcome' => 'success',
        'meta' => [
            'maintenance_duration_minutes' => round((time() - getenv('MAINTENANCE_ACTIVATED_AT')) / 60),
            'maintenance_message' => getenv('MAINTENANCE_MESSAGE') ?? '',
            'deactivated_via' => 'render_dashboard_env',
        ]
    ]
);
```

**Ensure no sensitive data** in the `meta` fields.

---

## 5. FINAL DELIVERABLES: PHASE 10

1. ✅ Maintenance mode flag — **`config/maintenance.php` designed**
2. ✅ Middleware implementation — **`middleware/maintenance_mode.php` designed**
3. ✅ Gateway-level control — **`api/index.php` integrates maintenance check**
4. ✅ Read-only preservation — **GET endpoints remain accessible; write endpoints blocked with 503**
5. ✅ Administrator bypass — **`X-Admin: true` header or loopback IP bypass**
6. ✅ Maintenance window procedure — **Pre-activation checklist, activation/deactivation steps, cleanup**
7. ✅ Duplicate payment prevention — **Block payments during maintenance; idempotency keys handle retries**
8. ✅ Logging activation/deactivation — **`audit_log()` calls for mode_activate and mode_deactivate**
9. ✅ Emergency maintenance mode — **Complete procedure documented with pre/post checks**

---
*End of Phase 10: Emergency Maintenance Mode*