<?php
/**
 * JumpPropTech backend QA runner.
 *
 * Usage:
 *   php tests/setup_database.php     # (re)seed the disposable QA database
 *   php tests/run.php [suite]        # suite: all|structural|unit|functional|nonfunctional
 *
 * The runner never touches the real `jumpproptech` database. It refuses to run
 * unless the selected database is exactly `jumpproptech_qa`, and only talks to
 * local PHP servers bound to 127.0.0.1.
 */

declare(strict_types=1);

require_once __DIR__ . '/Support.php';

$only = $argv[1] ?? 'all';
$valid = ['all', 'structural', 'unit', 'functional', 'nonfunctional'];
if (!in_array($only, $valid, true)) {
    fwrite(STDERR, 'Unknown suite "' . $only . '". Use one of: ' . implode(', ', $valid) . PHP_EOL);
    exit(2);
}

// Load real connection settings without printing values, then force the QA
// database and QA-only authentication/secrets.
qa_load_dotenv();

foreach ([
    'APP_ENV' => 'development',
    'APP_TIMEZONE' => 'Africa/Johannesburg',
    'MONGO_DB' => QA_DB,
    'JWT_SECRET' => QA_JWT_SECRET,
    'JWT_EXPIRY' => '3600',
    'JWT_ISSUER' => 'jumpproptech',
    'CRON_SECRET' => QA_CRON_SECRET,
    'CORS_ALLOWED_ORIGINS' => QA_FRONTEND . ',' . QA_DEV_ORIGIN,
    'ALLOWED_ORIGINS' => QA_FRONTEND . ',' . QA_DEV_ORIGIN,
    'FRONTEND_URL' => QA_FRONTEND,
    'MAIL_HOST' => '127.0.0.1',
    'MAIL_PORT' => '1',
    'MAIL_USERNAME' => '',
    'MAIL_PASSWORD' => '',
    'MAIL_ENCRYPTION' => 'none',
    'MAIL_FROM' => 'qa@example.test',
    'MAIL_FROM_NAME' => 'Jump PropTech QA',
    'SMS_PROVIDER' => 'dryrun',
    'FLUX_AI_PROVIDER' => 'none',
    'FLUX_AI_API_KEY' => '',
    'FLUX_AI_MODEL' => '',
    'FLUX_AI_BASE_URL' => '',
    'FLUX_AI_API_VERSION' => '',
    'TRUSTED_PROXIES' => '127.0.0.1,::1,10.0.0.0/8',
] as $key => $value) {
    putenv($key . '=' . $value);
    $_ENV[$key] = $value;
}

// Strict QA database guard: abort before loading suites if the selected
// database is not exactly jumpproptech_qa.
if (getenv('MONGO_DB') !== QA_DB) {
    fwrite(STDERR, 'Refusing to run: MONGO_DB must be ' . QA_DB . PHP_EOL);
    exit(2);
}

try {
    $db = qa_mongo_db(QA_DB);
    if ($db->getDatabaseName() !== QA_DB) {
        fwrite(STDERR, 'Refusing to run: selected database is not ' . QA_DB . PHP_EOL);
        exit(2);
    }
    $db->command(['ping' => 1])->toArray();
} catch (Throwable $e) {
    fwrite(STDERR, 'The disposable QA MongoDB database is not reachable: ' . $e->getMessage() . PHP_EOL);
    fwrite(STDERR, 'Run `php tests/setup_database.php` first (requires MONGO_URI in .env).' . PHP_EOL);
    exit(2);
}

require_once __DIR__ . '/suites/structural.php';
require_once __DIR__ . '/suites/unit.php';
require_once __DIR__ . '/suites/functional.php';
require_once __DIR__ . '/suites/nonfunctional.php';

$reporter = new Reporter();

echo 'JumpPropTech backend QA' . PHP_EOL;
echo 'PHP ' . PHP_VERSION . ' on ' . PHP_OS_FAMILY . PHP_EOL;
echo 'Database: ' . QA_DB . ' (disposable) | Suite: ' . $only . PHP_EOL;

$server = null;
try {
    if ($only === 'all' || $only === 'structural') {
        run_structural($reporter);
    }
    if ($only === 'all' || $only === 'unit') {
        run_unit($reporter);
    }

    if ($only === 'all' || $only === 'functional' || $only === 'nonfunctional') {
        $server = qa_start_server(8099);
        echo PHP_EOL . 'Test server: http://127.0.0.1:8099' . PHP_EOL;

        if ($only === 'all' || $only === 'functional') {
            run_functional($reporter, 8099);
        }
        if ($only === 'all' || $only === 'nonfunctional') {
            run_nonfunctional($reporter, 8099);
        }
    }
} catch (Throwable $e) {
    fwrite(STDERR, PHP_EOL . 'Harness error: ' . get_class($e) . ': ' . $e->getMessage() . PHP_EOL);
    $reporter->test('Harness completed without an uncaught error', function () use ($e): void {
        throw $e;
    });
} finally {
    if ($server !== null) {
        qa_stop_server($server);
    }
}

exit($reporter->summary());
