<?php
// api/health.php
//
// Public runtime diagnostics (no secrets): PHP/extension/library versions and
// a step-by-step check of the database + security bootstrap. Safe to leave
// deployed: it never echoes URIs, credentials or record contents.

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');

$report = [
    'ok' => false,
    'php' => PHP_VERSION,
    'ext_mongodb' => phpversion('mongodb') ?: null,
    'lib_mongodb' => class_exists(\Composer\InstalledVersions::class)
        ? \Composer\InstalledVersions::getPrettyVersion('mongodb/mongodb')
        : null,
    'time' => date('c'),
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
    $steps['wrapper'] = getCollection('users') instanceof JptCollection ? 'ok' : 'missing';
    $steps['wrapper_count'] = getCollection('users')->countDocuments();

    require_once __DIR__ . '/../config/security.php';
    require_once __DIR__ . '/../config/audit.php';
    $steps['security_include'] = 'ok';

    $ip = security_client_ip();
    $steps['client_ip'] = $ip !== '' ? 'ok' : 'empty';
    $steps['rate_retry'] = security_rate_limit_retry('health_check', $ip);
    $steps['rate_hit'] = security_rate_limit_hit('health_check', $ip, 1000, 60, 60);

    $units = getCollection('units')->find(['archived_at' => null], ['limit' => 1])->toArray();
    $steps['units_find'] = count($units) . ' doc(s)';

    $props = getCollection('properties')->find(['archived_at' => null], ['limit' => 1])->toArray();
    $steps['properties_find'] = count($props) . ' doc(s)';

    $tenants = getCollection('tenants')->findOne(['user_id' => '5']);
    $steps['tenant_by_user'] = $tenants ? 'ok' : 'not found';

    $report['ok'] = true;
} catch (Throwable $e) {
    $report['error_class'] = get_class($e);
    $report['error'] = $e->getMessage();
    $report['error_file'] = basename((string) $e->getFile()) . ':' . $e->getLine();
}

$report['steps'] = $steps;
echo json_encode($report, JSON_UNESCAPED_SLASHES);
