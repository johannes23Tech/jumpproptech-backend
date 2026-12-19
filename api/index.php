<?php
// api/index.php — JUMP PROPTECH API Gateway
//
// Centralized entry point for all API requests. This file:
// - Ensures config, database, and security are bootstrapped once
// - Generates and propagates X-Request-ID for distributed tracing
// - Provides a consistent entry point for API v1 routing
// - Coexists with existing /api/*.php endpoint files
//
// Existing endpoint files remain fully functional when accessed directly.
// New requests should prefer the /api/v1/ structure via this gateway.

// 1. Bootstrap configuration (env vars, security headers, request ID)
require_once __DIR__ . '/../config/config.php';

// 2. Bootstrap database connection
require_once __DIR__ . '/../config/db.php';

// 3. Bootstrap security (rate limiting tables, etc.)
require_once __DIR__ . '/../config/security.php';

// 4. Bootstrap permissions (role definitions, permission checks)
require_once __DIR__ . '/../config/permissions.php';

// 5. Bootstrap circuit breakers for service resilience (shared state via
// get_circuit_breaker so every entry point sees the same breaker).
require_once __DIR__ . '/../config/circuit_breaker.php';
$mongodbBreaker = get_circuit_breaker('mongodb', [
    'failure_threshold' => 3,
    'recovery_timeout' => 15,
    'timeout' => 5,
]);
$smsBreaker = get_circuit_breaker('sms', [
    'failure_threshold' => 3,
    'recovery_timeout' => 60,
    'timeout' => 10,
]);
$emailBreaker = get_circuit_breaker('email', [
    'failure_threshold' => 5,
    'recovery_timeout' => 30,
    'timeout' => 10,
]);
$paymentBreaker = get_circuit_breaker('payment', [
    'failure_threshold' => 2,
    'recovery_timeout' => 60,
    'timeout' => 10,
    'half_open_max_requests' => 1,
]);

// 5. Extract the requested API path
$requestUri = $_SERVER['REQUEST_URI'] ?? '/';
$url = parse_url($requestUri, PHP_URL_PATH);
$path = trim($url, '/');

// Remove .php extension for cleaner routing
$path = preg_replace('/\.php$/i', '', $path);

// API version detection
$version = 'v1';
$pathParts = explode('/', $path);
if (!empty($pathParts) && $pathParts[0] === 'v1') {
    array_shift($pathParts);
    $version = 'v1';
} elseif (!empty($pathParts) && $pathParts[0] === 'v2') {
    array_shift($pathParts);
    $version = 'v2';
}

// Reconstruct the clean path after version removal
$cleanPath = implode('/', $pathParts);

// Route mapping: v1 module → existing endpoint file
$routeMap = [
    // Authentication
    'auth/login'           => 'auth/login.php',
    'auth/register'        => 'auth/register.php',
    'auth/otp-login'       => 'auth/otp_login.php',
    'auth/forgot-password' => 'auth/forgot_password.php',
    'auth/change-password' => 'auth/change_password.php',
    'auth/profile'         => 'auth/profile.php',

    // Properties
    'properties'  => 'properties.php',
    'units'       => 'units.php',
    'tenants'     => 'tenants.php',

    // Leases
    'leases' => 'leases.php',

    // Payments
    'payments'    => 'payments.php',

    // Dashboard
    'dashboard'   => 'dashboard.php',

    // Notifications
    'notifications' => 'notifications.php',

    // Messages
    'messages'    => 'messages.php',

    // Maintenance
    'maintenance' => 'maintenance.php',

    // Admin
    'admin/stats'      => 'admin/stats.php',
    'admin/create-landlord' => 'admin/create_landlord.php',

    // Health
    'health'  => 'health.php',
    'health/ready' => 'health.php',
];

// Determine target endpoint file
$targetFile = null;

// Try exact route match
if (isset($routeMap[$cleanPath])) {
    $targetFile = $routeMap[$cleanPath];
} elseif ($cleanPath !== '') {
    // Try prefix matching for routes with parameters
    foreach ($routeMap as $mappedPath => $mappedFile) {
        if ($cleanPath === $mappedPath || strpos($cleanPath, $mappedPath . '/') === 0) {
            $targetFile = $mappedFile;
            break;
        }
    }
}

// If no target found and path is empty (health check or root), default to health
if ($targetFile === null && $cleanPath === '') {
    $targetFile = 'health';
}

// Include and execute the target endpoint
if ($targetFile !== null && file_exists(__DIR__ . '/../' . $targetFile)) {
    // Set REQUEST_URI for the included endpoint
    $_SERVER['REQUEST_URI'] = $requestUri;

    // The included endpoint will handle authentication, business logic, and response
    // Our enhanced json_out() and security_json_response() will standardize the output
    try {
        include __DIR__ . '/../' . $targetFile;

        // If script didn't exit/die and we haven't sent headers yet, add request ID
        if (!headers_sent() && !isset($headersSent)) {
            header('X-Request-ID: ' . $_SERVER['HTTP_X_REQUEST_ID']);
        }
    } catch (CircuitBreakerOpenException $e) {
        error_log('API Gateway circuit open including ' . $targetFile . ': ' . $e->getBreakerName());
        circuit_breaker_unavailable_response($e->getBreakerName());
    } catch (Throwable $e) {
        error_log('API Gateway error including ' . $targetFile . ': ' . $e->getMessage());
        // Fallback error response
        http_response_code(500);
        echo json_encode([
            'success' => false,
            'message' => 'Internal server error.',
            'errors' => [getenv('APP_ENV') === 'production' ? 'An internal error occurred.' : $e->getMessage()],
            'meta' => [
                'request_id' => $_SERVER['HTTP_X_REQUEST_ID'] ?? bin2hex(random_bytes(16))
            ]
        ]);
    }
} else {
    // Route not found - return 404 with standardized format
    http_response_code(404);
    echo json_encode([
        'success' => false,
        'message' => 'API endpoint not found.',
        'errors' => ['The requested route does not exist.'],
        'meta' => [
            'request_id' => $_SERVER['HTTP_X_REQUEST_ID'] ?? bin2hex(random_bytes(16))
        ]
    ]);
}