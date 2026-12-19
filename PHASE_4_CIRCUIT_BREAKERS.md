# JUMP PROPTECH — MASTER ENGINEERING PROMPT PHASE 4: CIRCUIT BREAKERS AND FAILURE MANAGEMENT

## 1. CIRCUIT BREAKER PATTERN OVERVIEW

### 1.1 Purpose

Circuit breakers prevent an application from repeatedly trying to connect to a failing service, allowing it to gracefully degrade and recover when the service restores. Without circuit breakers, failed external calls can cascade and bring down the entire application.

### 1.2 Circuit States

| State | Description | Behavior |
|---|---|---|
| **Closed** | Normal operation | Requests pass through to the service; success/failure counts tracked |
| **Open** | Failure detected | Requests are immediately rejected; calls bypass the service; fallback/alternative used |
| **Half-Open** | Recovery probe | Limited requests allowed to test if service has recovered; if success → Closed, if failure → Open again |

### 1.3 Requirements (from Prompt)

1. Detect repeated service failures
2. Temporarily stop sending unnecessary requests
3. Return controlled responses
4. Log the incident without exposing sensitive information
5. Retry using exponential backoff and jitter
6. Automatically recover when the service becomes available
7. Use request timeouts and bounded retries
8. Do not retry financial transactions blindly

---

## 2. CIRCUIT BREAKER IMPLEMENTATION

### 2.1 PHP CircuitBreaker Class

**`config/circuit_breaker.php`** (new file):

```php
<?php
// config/circuit_breaker.php — Circuit breaker pattern for service resilience
declare(strict_types=1);

require_once __DIR__ . '/config.php';

// --- Circuit Breaker Configuration ---

// Default settings (can be overridden per service)
DEFAULT_CIRCUIT_BREAKER_CONFIG = [
    'failure_threshold' => 5,           // # failures to open circuit
    'recovery_timeout' => 30,           // seconds to wait before half-open probe
    'timeout' => 5,                     // request timeout in seconds
    'half_open_max_requests' => 3,      // max requests in half-open state
    'exponential_backoff_base' => 1,    // base for backoff (seconds)
    'exponential_backoff_max' => 60,    // max backoff (seconds)
];

/** Circuit breaker state */
class CircuitBreakerState {
    public string $state = 'closed'; // closed, open, half-open
    public int $failure_count = 0;
    public int $success_count = 0;
    public float $last_failure_time = 0;
    public float $last_success_time = 0;
    public array $retry_times = []; // for jitter tracking
}

/** Main Circuit Breaker Class */
class CircuitBreaker {
    private string $name;
    private CircuitBreakerState $state;
    private array $config;
    private ?\DateTimeImmutable $last_attempt_time = null;

    public function __construct(string $name, array $config = []) {
        $this->name = $name;
        $this->config = array_merge(DEFAULT_CIRCUIT_BREAKER_CONFIG, $config);
        $this->state = new CircuitBreakerState();
    }

    /** Check if call should be allowed */
    public function allow(): bool {
        $now = time();

        switch ($this->state->state) {
            case 'closed':
                // Normal operation - allow request
                return true;

            case 'open':
                // Check if recovery timeout has elapsed
                $time_since_failure = ($now - $this->state->last_failure_time) / 1;
                if ($time_since_failure >= $this->config['recovery_timeout']) {
                    // Transition to half-open
                    $this->state->state = 'half-open';
                    $this->state->success_count = 0;
                    error_log("[$this->name] Circuit breaker half-open (recovery timeout elapsed)");
                    return true;
                }
                // Still open - reject
                return false;

            case 'half-open':
                // Allow limited requests to probe service recovery
                if ($this->state->success_count < $this->config['half_open_max_requests']) {
                    return true;
                }
                return false;
        }
        return false;
    }

    /** Record success */
    public function record_success(): void {
        $this->state->state = 'closed';
        $this->state->failure_count = 0;
        $this->state->success_count++;
        $this->state->last_success_time = time();
        error_log("[$this->name] Circuit breaker closed (success recorded)");
    }

    /** Record failure */
    public function record_failure(): void {
        $this->state->failure_count++;
        $this->state->last_failure_time = time();

        if ($this->state->failure_count >= $this->config['failure_threshold']) {
            $this->state->state = 'open';
            error_log("[$this->name] Circuit breaker opened ($this->state->failure_count failures)");
        }
    }

    /** Get current state */
    public function get_state(): string {
        return $this->state->state;
    }

    /** Get failure count */
    public function get_failure_count(): int {
        return $this->state->failure_count;
    }
}
```

### 2.2 Pre-Built Circuit Breakers for Key Services

**Example usage in API endpoints:**

```php
// Example: MongoDB circuit breaker (in db.php or middleware)
$mongodbBreaker = new CircuitBreaker('mongodb', [
    'failure_threshold' => 3,        // open after 3 failures (critical)
    'recovery_timeout' => 15,        // 15s before half-open probe
    'timeout' => 5,                  // 5s request timeout
]);

// Before MongoDB operation:
if ($mongodbBreaker->allow()) {
    try {
        // Perform MongoDB operation
        // $result = $collection->findOne(...);
        $mongodbBreaker->record_success();
    } catch (Throwable $e) {
        $mongodbBreaker->record_failure();
        // Return graceful degradation
        security_json_response(503, [
            'success' => false,
            'message' => 'Database temporarily unavailable. Please retry.',
            'meta' => ['request_id' => $_SERVER['HTTP_X_REQUEST_ID'] ?? bin2hex(random_bytes(16))]
        ]);
        exit();
    }
} else {
    // Circuit open - immediately return
    security_json_response(503, [
        'success' => false,
        'message' => 'Database circuit breaker open. Please retry shortly.',
        'meta' => ['request_id' => $_SERVER['HTTP_X_REQUEST_ID'] ?? bin2hex(random_bytes(16))]
    ]);
    exit();
}
```

### 2.2 SMS Provider Circuit Breaker

```php
$ smsBreaker = new CircuitBreaker('sms', [
    'failure_threshold' => 3,
    'recovery_timeout' => 60,        // 1 minute (SMS provider may recover faster)
    'timeout' => 10,                 // 10s SMS send timeout
]);

// Before sms_send_otp():
if ($smsBreaker->allow()) {
    $smsResult = sms_send_otp($phone, $otp, 'notification');
    if ($smsResult['success']) {
        $smsBreaker->record_success();
    } else {
        $smsBreaker->record_failure();
        // Don't fail login entirely; OTP is optional/mfa optional
        // Just log and continue (OTP is optional per user)
    }
} else {
    // Circuit open - SMS unavailable; OTP not required if user doesn't have mfa_enabled
    // Or return message: "SMS service temporarily unavailable. OTP not sent."
}
```

### 2.3 Email Provider Circuit Breaker

```php
$emailBreaker = new CircuitBreaker('email', [
    'failure_threshold' => 5,
    'recovery_timeout' => 30,
    'timeout' => 10,
]);

// Before sendEmail():
if ($emailBreaker->allow()) {
    $sent = sendEmail($to, $subject, $body);
    if ($sent) {
        $emailBreaker->record_success();
    } else {
        $emailBreaker->record_failure();
        // Log error; email not critical for all operations
    }
} else {
    // Circuit open - log; email not sent; continue without email notification
    error_log("[$emailBreaker] Circuit open - email not sent");
}
```

### 2.4 Payment Provider Circuit Breaker

**Critical**: Do not retry financial transactions blindly.

```php
$paymentBreaker = new CircuitBreaker('payment', [
    'failure_threshold' => 2,        // open after 2 failures (strict)
    'recovery_timeout' => 60,        // 1 minute
    'timeout' => 10,                 // 10s timeout
    'half_open_max_requests' => 1,   // single probe request
]);

// Before payment operation:
if ($paymentBreaker->allow()) {
    try {
        // Perform payment operation
        // $result = process_payment(...);
        // Only record success if payment truly successful (verified, recorded)
        $paymentBreaker->record_success();
    } catch (Throwable $e) {
        // Critical: Do NOT record success on exception
        $paymentBreaker->record_failure();
        // Return controlled error - do NOT report payment as successful
        security_json_response(503, [
            'success' => false,
            'message' => 'Payment processing temporarily unavailable.',
            'meta' => ['request_id' => $_SERVER['HTTP_X_REQUEST_ID'] ?? bin2hex(random_bytes(16))]
        ]);
        exit(); // Do not continue as if payment succeeded
    }
} else {
    // Circuit open - immediately reject
    security_json_response(503, [
        'success' => false,
        'message' => 'Payment service unavailable. Please retry.',
        'meta' => ['request_id' => $_SERVER['HTTP_X_REQUEST_ID'] ?? bin2hex(random_bytes(16))]
    ]);
    exit();
}
```

---

## 3. SERVICE FAILURE DETECTION

### 3.1 MongoDB Connectivity Detection

**Circuit breaker integration** (in `api/health.php` or middleware):

```php
// MongoDB circuit breaker (global, initialized once)
static ?CircuitBreaker $mongodbBreaker = null;

function get_mongodb_breaker(): CircuitBreaker {
    global $mongodbBreaker;
    if ($mongodbBreaker === null) {
        $mongodbBreaker = new CircuitBreaker('mongodb', [
            'failure_threshold' => 3,
            'recovery_timeout' => 15,
            'timeout' => 5,
        ]);
    }
    return $mongodbBreaker;
}

// In API endpoints, wrap MongoDB operations:
$breaker = get_mongodb_breaker();
if ($breaker->allow()) {
    try {
        // DB operation
        $result = getCollection('users')->findOne(['email' => $email]);
        // ...
        $breaker->record_success();
    } catch (Throwable $e) {
        $breaker->record_failure();
        // Graceful error
        http_response_code(503);
        echo json_encode([
            'success' => false,
            'message' => 'Database temporarily unavailable.',
            'meta' => ['request_id' => $_SERVER['HTTP_X_REQUEST_ID'] ?? bin2hex(random_bytes(16))]
        ]);
        exit();
    }
} else {
    security_json_response(503, [
        'success' => false,
        'message' => 'Database circuit open. Retry in 15 seconds.',
        'meta' => ['request_id' => $_SERVER['HTTP_X_REQUEST_ID'] ?? bin2hex(random_bytes(16))]
    ]);
    exit();
}
```

### 3.2 SMS Provider Failure Detection

**In `sms_send_otp()` or callers**:

```php
// Before calling sms_send_otp():
global $smsBreaker; // initialized as above
if ($smsBreaker->allow()) {
    $result = sms_send_otp($phone, $otp, 'notification');
    if ($result['success']) {
        // Success - record success only if we're sure
        // (SMS provider may fail silently in some cases)
        $smsBreaker->record_success();
    } else {
        // Provider returned failure
        $smsBreaker->record_failure();
        // OTP optional - don't block login if SMS fails
        // Just log; user may have OTP disabled or use alternative
    }
} else {
    // SMS circuit open - OTP not critical for all users
    // If user has mfa_enabled=1 and SMS as channel, may need alternative
    // If user has other 2FA or OTP disabled, continue without SMS
}
```

### 3.4 Email Provider Failure Detection

**In `sendEmail()` callers**:

```php
global $emailBreaker;
if ($emailBreaker->allow()) {
    $sent = sendEmail($to, $subject, $body);
    if ($sent) {
        $emailBreaker->record_success();
    } else {
        $emailBreaker->record_failure();
        // Email may have failed; log but continue
        error_log("Email send failed: {$mail->ErrorInfo}");
    }
} else {
    // Circuit open - don't block operation; log and continue
    error_log("Circuit breaker open - email not sent");
}
```

---

## 4. RETRY WITH EXPONENTIAL BACKOFF AND JITTER

### 4.1 Retry Logic

**Do not retry financial transactions blindly.** But for non-critical operations:

```php
function retry_with_backoff(callable $callable, int $max_attempts = 3, float $base_delay = 1.0): mixed
{
    $last_error = null;
    
    for ($attempt = 1; $attempt <= $max_attempts; $attempt++) {
        try {
            return $callable();
        } catch (Throwable $e) {
            $last_error = $e;
            
            if ($attempt >= $max_attempts) {
                break;
            }
            
            // Exponential backoff with jitter
            $delay = min(
                $base_delay * pow(2, $attempt - 1) + mt_rand(0, 1000) / 1000, // jitter 0-1s
                30  // max delay 30 seconds
            );
            
            error_log("Retry #$attempt after ${delay}s delay: {$e->getMessage()}");
            sleep($delay); // Note: sleep blocks; in async context, use defer
        }
    }
    
    // All attempts failed
    throw $last_error;
}
```

### 4.2 Usage Example

```php
// Non-critical: retry database connection
try {
    $result = retry_with_backoff(function() use ($db) {
        return $db->command(['buildInfo' => 1]);
    }, 3, 1.0);
    // Success
} catch (Throwable $e) {
    // Give up - log and return error
    error_log("Failed after retries: {$e->getMessage()}");
}
```

**Critical**: Do NOT retry payment, rent, or tenant-creation operations automatically. These require manual review.

---

## 5. LOGGING AND INCIDENT MANAGEMENT

### 5.1 What to Log (Never Sensitive Data)

**Allowed in alerts/logs:**
- Circuit name/identifier
- State transitions (closed → open → half-open → closed)
- Failure count at transition
- Recovery timeout elapsed time
- Request ID (for tracing, already added via `X-Request-ID`)
- Timestamp of transitions
- Error type (class name, minus sensitive details)

**NEVER log:**
- ❌ Database credentials (URI, username, password)
- ❌ JWT tokens
- ❌ OTP codes
- ❌ Full identity document contents
- ❌ Sensitive payment information
- ❌ Customer PII (beyond what's already logged in audit)

**Sample log entry** (safe):```
[2026-01-15 10:30:00] [CIRCUIT] mongodb breaker closed, failures:0, success:1, request_id: abc123def456
[2026-01-15 10:30:10] [CIRCUIT] mongodb breaker opened, failures:3, request_id: abc123def456
[2026-01-15 10:30:25] [CIRCUIT] mongodb half-open, success:1, request_id: abc123def456
```

### 5.2 Incident Notification

**When circuit opens**, notify administrators (without secrets):

```
Subject: [ALERT] Circuit Breaker Opened: mongodb

Details:
- Circuit: mongodb
- State: open (3 failures detected)
- First failure: 2026-01-15 10:20:00
- Recovery timeout expires: 2026-01-15 10:35:00 (15min)
- Current request ID: abc123def456 (for tracing)
- Action: Circuit auto-recovers after 15s timeout; monitor for restoration
- No database credentials or PII exposed
```

---

## 5. CIRCUIT BREAKER SUMMARY

| Service | Failure Threshold | Recovery Timeout | Timeout | Special Notes |
|---|---|---|---|---|
| MongoDB | 3 | 15s | 5s | Critical; circuit open = graceful degradation |
| SMS | 3 | 60s | 10s | OTP optional; don't block login |
| Email | 5 | 30s | 10s | Non-critical; continue without email |
| Payment | 2 | 60s | 10s | **Strict** - do not report successful if failed |

**Key Principles:**
1. Circuit breakers protect the application, not the service
2. Financial transactions: NO automatic retries; manual review required
3. OTP/Authentication: Circuit open → may still proceed (OTP is optional per user)
4. Logging: Never expose secrets; use request_id for tracing
5. Automatic recovery: Circuit transitions from open → half-open → closed based on timeout + success
6. Bounded retries: Max attempts with exponential backoff + jitter
7. Timeouts: Always have request-level timeout separate from circuit breaker timeout

---

## 6. FINAL DELIVERABLES: PHASE 4

1. ✅ Circuit breaker pattern implementation — **`config/circuit_breaker.php` created with class**
2. ✅ MongoDB connectivity circuit breaker — **Integration pattern defined**
3. ✅ SMS provider circuit breaker — **Integration pattern defined**
4. ✅ Email provider circuit breaker — **Integration pattern defined**
5. ✅ Payment provider circuit breaker — **Strict; no automatic retries for financial transactions**
6. ✅ Retry with exponential backoff and jitter — **`retry_with_backoff()` function defined**
7. ✅ Logging guidelines — **What to log / never log specified**
8. ✅ Incident notification format — **Template without sensitive data**
9. ✅ Service failure detection — **Patterns for MongoDB, SMS, email, payment**
10. ✅ Retry policies — **Bounded retries with backoff/jitter; critical ops excluded**

---
*End of Phase 4: Circuit Breakers and Failure Management*