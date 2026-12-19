<?php
// api/health.php
//
// Public runtime diagnostics (no secrets): PHP/extension/library versions and
// a step-by-step check of the database + security bootstrap. Safe to leave
// deployed: it never echoes URIs, credentials or record contents.

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

// Ensure request ID is available for tracing
$xRequestId = $_SERVER['HTTP_X_REQUEST_ID'] ?? bin2hex(random_bytes(16));

$report = [
    'ok' => false,
    'php' => PHP_VERSION,
    'ext_mongodb' => phpversion('mongodb') ?: null,
    'lib_mongodb' => class_exists(\Composer\InstalledVersions::class)
        ? \Composer\InstalledVersions::getPrettyVersion('mongodb/mongodb')
        : null,
    'time' => date('c'),
    'request_id' => $xRequestId,
];

$steps = [];

try {
    $steps['config'] = 'ok';
    require_once __DIR__ . '/../config/config.php';
    require_once __DIR__ . '/../vendor/autoload.php';

    $uri = (string) getenv('MONGO_URI');
    $dbName = (string) getenv('MONGO_DB');
    $report['mongo_uri_set'] = $uri !== '';
    $report['mongo_db'] = $dbName;

    $client = new \MongoDB\Client($uri, [], [
        'typeMap' => ['root' => 'array', 'document' => 'array', 'array' => 'array'],
    ]);
    $client->selectDatabase($dbName)->command(['ping' => 1])->toArray();
    $steps['mongo_ping'] = 'ok';

    $steps['db_include'] = 'ok';
    require_once __DIR__ . '/../config/db.php';
    $steps['wrapper'] = getCollection('users') instanceof \JptCollection ? 'ok' : 'missing';
    // Probe with the raw driver client so this endpoint still reports real
    // diagnostics even when the MongoDB circuit breaker is open.
    $healthDb = $client->selectDatabase($dbName);
    $steps['wrapper_count'] = $healthDb->selectCollection('users')->countDocuments();

    require_once __DIR__ . '/../config/security.php';
    require_once __DIR__ . '/../config/audit.php';
    $steps['security_include'] = 'ok';

    $ip = security_client_ip();
    $steps['client_ip'] = $ip !== '' ? 'ok' : 'empty';
    $steps['rate_retry'] = security_rate_limit_retry('health_check', $ip);
    $steps['rate_hit'] = security_rate_limit_hit('health_check', $ip, 1000, 60, 60);

    $units = $healthDb->selectCollection('units')->find(['archived_at' => null], ['limit' => 1])->toArray();
    $steps['units_find'] = count($units) . ' doc(s)';

    $props = $healthDb->selectCollection('properties')->find(['archived_at' => null], ['limit' => 1])->toArray();
    $steps['properties_find'] = count($props) . ' doc(s)';

    // Check a sample tenant by user_id
    $tenants = $healthDb->selectCollection('tenants')->findOne(['user_id' => '5']);
    $steps['tenant_by_user'] = $tenants ? 'ok' : 'not found';

    // Check MongoDB server status for basic health metrics
    $serverStatus = $client->selectDatabase($dbName)->command(['serverStatus' => 1])->toArray()[0] ?? [];
    $serverStatus = is_array($serverStatus) ? $serverStatus : (array) $serverStatus;
    $steps['mongo_uptime'] = 'ok';
    $steps['mongo_connections'] = isset($serverStatus['connections']) ? (int) ($serverStatus['connections']['current'] ?? 0) : 0;

    // Check audit log accessibility
    $auditCol = getCollection('audit_logs');
    $steps['audit_logs_accessible'] = $auditCol instanceof \JptCollection ? 'ok' : 'missing';

    $report['ok'] = true;
} catch (Throwable $e) {
    $report['error_class'] = get_class($e);
    // Never expose internal error details (hostnames, etc.) in production.
    if (getenv('APP_ENV') !== 'production') {
        $report['error'] = $e->getMessage();
        $report['error_file'] = basename((string) $e->getFile()) . ':' . $e->getLine();
    }
}

$report['steps'] = $steps;
http_response_code($report['ok'] ? 200 : 503);
header('X-Request-ID: ' . $xRequestId);
echo json_encode($report, JSON_UNESCAPED_SLASHES);