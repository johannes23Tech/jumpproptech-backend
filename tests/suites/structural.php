<?php
/**
 * Structural tests: source layout, syntax, configuration invariants, schema,
 * secret hygiene, container/web-server hardening and dependency manifests.
 */

declare(strict_types=1);

function qa_php_files(string $dir): array
{
    $files = [];
    $iterator = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS)
    );
    foreach ($iterator as $file) {
        if ($file->isFile() && strtolower($file->getExtension()) === 'php') {
            $files[] = $file->getPathname();
        }
    }
    sort($files);
    return $files;
}

function qa_source(string $relative): string
{
    $path = QA_ROOT . '/' . $relative;
    Assert::ok(is_file($path), "missing file: {$relative}");
    $source = file_get_contents($path);
    Assert::ok($source !== false, "could not read: {$relative}");
    return $source;
}

function qa_run(array $command): array
{
    $output = [];
    $code = 1;
    @exec(implode(' ', array_map('escapeshellarg', $command)) . ' 2>&1', $output, $code);
    return [$code, implode(PHP_EOL, $output)];
}

function run_structural(Reporter $reporter): void
{
    $reporter->section('Structural — runtime and layout');

    $reporter->test('PHP runtime is supported (>= 8.0)', function (): void {
        Assert::ok(version_compare(PHP_VERSION, '8.0.0', '>='), 'PHP ' . PHP_VERSION . ' is too old');
    });

    $reporter->test('Required PHP extensions are loaded', function (): void {
        foreach (['mongodb', 'json', 'openssl', 'mbstring', 'curl', 'dom', 'filter', 'hash'] as $extension) {
            Assert::ok(extension_loaded($extension), "missing PHP extension: {$extension}");
        }
    });

    $reporter->test('Composer autoloader and declared libraries are installed', function (): void {
        Assert::ok(is_file(QA_ROOT . '/vendor/autoload.php'), 'vendor/autoload.php is missing');
        foreach (['Firebase\\JWT\\JWT', 'PHPMailer\\PHPMailer\\PHPMailer', 'Dompdf\\Dompdf'] as $class) {
            Assert::ok(class_exists($class), "autoloadable class missing: {$class}");
        }
    });

    $reporter->test('All application PHP files pass php -l', function (): void {
        $files = array_merge(
            qa_php_files(QA_ROOT . '/api'),
            qa_php_files(QA_ROOT . '/config'),
            qa_php_files(QA_ROOT . '/middleware'),
            qa_php_files(QA_ROOT . '/migrations')
        );
        Assert::ok(count($files) >= 30, 'expected at least 30 application PHP files, found ' . count($files));

        $broken = [];
        foreach ($files as $file) {
            [$code, $output] = qa_run([PHP_BINARY, '-l', $file]);
            if ($code !== 0) {
                $broken[] = basename($file) . ': ' . trim($output);
            }
        }
        Assert::same([], $broken, 'syntax errors found');
    });

    $reporter->test('No debug/backdoor endpoints remain', function (): void {
        foreach (['api/fix_admin.php', 'api/test_db.php', 'api/debug.php', 'api/phpinfo.php'] as $dangerous) {
            Assert::false(is_file(QA_ROOT . '/' . $dangerous), "unsafe endpoint present: {$dangerous}");
        }
    });

    $reporter->test('API sources contain no debug output calls', function (): void {
        $offenders = [];
        foreach (qa_php_files(QA_ROOT . '/api') as $file) {
            $source = file_get_contents($file) ?: '';
            foreach (['var_dump(', 'print_r(', 'phpinfo(', 'var_export('] as $needle) {
                if (strpos($source, $needle) !== false) {
                    $offenders[] = basename($file) . ':' . $needle;
                }
            }
        }
        Assert::same([], $offenders, 'debug output left in API code');
    });

    $reporter->test('Internal directories are never served (Apache and nginx)', function (): void {
        $htaccess = qa_source('.htaccess');
        foreach (['config', 'middleware', 'migrations', 'vendor', 'deploy'] as $dir) {
            Assert::contains($dir, $htaccess, ".htaccess does not deny {$dir}");
        }
        Assert::contains('\.(?!well-known/)', $htaccess, '.htaccess does not block dotfiles');

        $nginx = qa_source('deploy/nginx-security.conf');
        foreach (['/config/', '/middleware/', '/migrations/', '/vendor/', '/deploy/', '/conf/'] as $dir) {
            Assert::contains($dir, $nginx, "nginx does not deny {$dir}");
        }
        Assert::contains('location ~ /\\.(?!well-known)', $nginx, 'nginx does not block dotfiles');
        Assert::contains('location ~* \\.(env|sql|log|bak|ini|sh|swp|dist|md|pem|crt|key)$', $nginx, 'nginx does not block secret/artifact extensions');
    });

    $reporter->test('Container ignores secrets and local state', function (): void {
        $dockerignore = qa_source('.dockerignore');
        foreach (['.env', '.git', 'tests', 'vendor'] as $entry) {
            Assert::contains($entry, $dockerignore, ".dockerignore does not exclude {$entry}");
        }
    });

    $reporter->test('Git ignores environment files', function (): void {
        $gitignore = qa_source('.gitignore');
        Assert::contains('.env', $gitignore);

        [$code, $tracked] = qa_run(['git', 'ls-files', '.env']);
        if ($code === 0) {
            Assert::same('', trim($tracked), '.env is tracked by git');
        }
    });

    $reporter->test('.env.example documents every required secret without values', function (): void {
        $example = qa_source('.env.example');
        foreach (['MONGO_URI', 'MONGO_DB', 'JWT_SECRET', 'CRON_SECRET', 'FRONTEND_URL'] as $key) {
            Assert::contains($key . '=', $example, "missing env key: {$key}");
        }
        Assert::ok(
            preg_match('/^MONGO_URI=\s*$/m', $example) === 1,
            'MONGO_URI must be blank in .env.example'
        );
        Assert::notContains('DB_PASS=', $example, '.env.example still documents retired MySQL credentials');
        // config.php accepts either spelling; the documented example uses the shorter one.
        Assert::ok(
            preg_match('/^(CORS_ALLOWED_ORIGINS|ALLOWED_ORIGINS)=/m', $example) === 1,
            'missing env key: CORS_ALLOWED_ORIGINS (or ALLOWED_ORIGINS)'
        );
        Assert::ok(
            preg_match('/^JWT_SECRET=\s*$/m', $example) === 1,
            'JWT_SECRET must be blank in .env.example'
        );
        Assert::ok(
            preg_match('/^CRON_SECRET=\s*$/m', $example) === 1,
            'CRON_SECRET must be blank in .env.example'
        );
    });

    $reporter->test('No known hard-coded secrets appear in tracked source', function (): void {
        $needles = [
            // Legitimate only as a denylist entry inside jwt.php, never as a usable fallback.
            'jumpproptech_super_secret_key_2025' => ['config/jwt.php'],
            'JumpPropTechCron2026' => [],
            'SuperAdmin123' => [],
            'Matlola@2026' => [],
            "define('JWT_SECRET', '" => [],
            'define("JWT_SECRET", "' => [],
        ];
        $offenders = [];
        foreach (array_merge(
            qa_php_files(QA_ROOT . '/api'),
            qa_php_files(QA_ROOT . '/config'),
            qa_php_files(QA_ROOT . '/middleware')
        ) as $file) {
            $source = file_get_contents($file) ?: '';
            $relative = str_replace('\\', '/', substr($file, strlen(QA_ROOT) + 1));
            foreach ($needles as $needle => $allowedFiles) {
                if (strpos($source, $needle) === false) {
                    continue;
                }
                if (in_array($relative, $allowedFiles, true)) {
                    continue;
                }
                $offenders[] = basename($file) . ':' . $needle;
            }
        }
        Assert::same([], $offenders, 'hard-coded secret material found');
    });

    $reporter->test('Database credentials are env-only and fail closed', function (): void {
        $db = qa_source('config/db.php');
        foreach (['MONGO_URI', 'MONGO_DB'] as $key) {
            Assert::contains("getenv('{$key}')", $db, "db.php does not read {$key} from the environment");
        }
        Assert::contains('MongoDB configuration missing', $db, 'db.php does not fail closed on missing config');
        Assert::notContains('mongodb+srv://', $db, 'db.php hard-codes a connection string');
        $schema = qa_source('config/db.php');
        Assert::contains('db_next_legacy_id', $schema, 'integer legacy id allocator missing');
        Assert::contains('db_insert', $schema, 'Mongo insert helper missing');
        Assert::contains('partialFilterExpression', $schema, 'partial unique indexes for legacy ids missing');
    });

    $reporter->test('JWT configuration fails closed on weak secrets', function (): void {
        $jwt = qa_source('config/jwt.php');
        Assert::contains("getenv('JWT_SECRET')", $jwt);
        Assert::contains('strlen($secret) < 32', $jwt, 'JWT secret length check missing');
        Assert::contains('Server configuration error', $jwt);
        Assert::contains("'scope' => 'access'", $jwt, 'access token scope missing');
        Assert::contains("'jti'", $jwt, 'jti claim missing');
        Assert::contains("'ver'", $jwt, 'token version claim missing');
    });

    $reporter->test('Middleware re-reads role, version and denylist from the DB', function (): void {
        $middleware = qa_source('middleware/check_role.php');
        Assert::contains("findOne(['legacy_id' => (int) \$decoded->user_id])", $middleware);
        Assert::contains('(int) $decoded->ver !== (int) ($currentUser[\'token_version\'] ?? 0)', $middleware);
        Assert::contains("(int) \$currentUser['is_active'] === 0", $middleware, 'inactive accounts are not rejected');
        Assert::contains('security_token_is_revoked', $middleware);
        Assert::contains("decoded->scope !== 'access'", $middleware);
        Assert::notContains('security_json_response(402', $middleware, 'the retired SaaS paywall gate is still active');
        Assert::contains('permission_role_for_user', $middleware, 'middleware does not resolve the approved role');
        Assert::contains('effective_role', $middleware, 'middleware does not expose the effective role');
        Assert::contains('Auditor accounts are read-only', $middleware, 'auditor read-only rule missing');
    });

    $reporter->test('Login uses generic errors, rate limits and constant-time-ish hashing', function (): void {
        $login = qa_source('api/auth/login.php');
        Assert::contains('LOGIN_MAX_ATTEMPTS', $login);
        Assert::contains('LOGIN_DUMMY_HASH', $login);
        Assert::contains('password_verify', $login);
        Assert::contains('Invalid credentials', $login);
        Assert::notContains('User not found', $login, 'login enumerates accounts');
        Assert::contains('rate_limits', $login);
        Assert::contains('locked_until', $login);
    });

    $reporter->test('Cron endpoint authenticates with a header and hash_equals', function (): void {
        $cron = qa_source('api/cron/generate_invoices.php');
        Assert::contains('HTTP_X_CRON_SECRET', $cron);
        Assert::contains('hash_equals', $cron);
        Assert::contains("CRON_ALLOW_QUERY_SECRET') === '1'", $cron, 'legacy query secret is not gated');
        Assert::notContains('JumpPropTechCron2026', $cron);
    });

    $reporter->test('CORS is an allowlist, never a wildcard', function (): void {
        $config = qa_source('config/config.php');
        Assert::notContains('Access-Control-Allow-Origin: *', $config);
        Assert::contains('CORS_ALLOWED_ORIGINS', $config);
        Assert::contains('Vary: Origin', $config);
        Assert::contains('Origin not allowed.', $config);
    });

    $reporter->test('Security headers are emitted by the application', function (): void {
        $config = qa_source('config/config.php');
        foreach ([
            'X-Content-Type-Options: nosniff',
            'X-Frame-Options: DENY',
            'Referrer-Policy: strict-origin-when-cross-origin',
            'Permissions-Policy:',
            'Content-Security-Policy:',
            'Cache-Control: no-store',
            'Strict-Transport-Security:',
        ] as $header) {
            Assert::contains($header, $config, "missing header: {$header}");
        }
        Assert::contains("header_remove('X-Powered-By')", $config);
        Assert::contains("ini_set('display_errors', 0)", $config, 'production error display is not disabled');
    });

    $reporter->test('PHP runtime hardening file is present', function (): void {
        $ini = qa_source('deploy/php-hardening.ini');
        foreach (['expose_php = Off', 'display_errors = Off', 'allow_url_include = Off'] as $setting) {
            Assert::contains($setting, $ini, "missing: {$setting}");
        }
    });

    $reporter->test('nginx restricts the cron endpoint to loopback', function (): void {
        $nginx = qa_source('deploy/nginx-security.conf');
        Assert::contains('location = /api/cron/generate_invoices.php', $nginx);
        Assert::contains('allow 127.0.0.1', $nginx);
        Assert::contains('deny all', $nginx);
        Assert::contains('client_max_body_size', $nginx);
    });

    $reporter->test('Migrations create the security tables and columns', function (): void {
        $batch3 = qa_source('migrations/2026-11-09_security_hardening_batch3.sql');
        foreach (['token_version', 'revoked_tokens', 'audit_logs', 'audit_logs_no_update', 'audit_logs_no_delete'] as $token) {
            Assert::contains($token, $batch3, "migration missing {$token}");
        }
        $rate = qa_source('migrations/2026-11-09_security_hardening.sql');
        Assert::contains('rate_limits', $rate);
        $mfa = qa_source('migrations/2026-11-10_mfa.sql');
        foreach (['mfa_secret', 'mfa_enabled', 'mfa_recovery_codes', 'mfa_last_step'] as $column) {
            Assert::contains($column, $mfa, "MFA migration missing {$column}");
        }
        $profile = qa_source('migrations/2026-11-10_tenant_profile.sql');
        foreach (['id_number', 'occupants', 'alt_email', 'id_document'] as $column) {
            Assert::contains($column, $profile, "profile migration missing {$column}");
        }

        $phase0 = qa_source('migrations/2026-11-17_phase0_roles_and_company.sql');
        foreach (['companies', 'staff_role', 'account_type', 'company_id', 'is_active'] as $token) {
            Assert::contains($token, $phase0, "phase 0 migration missing {$token}");
        }

        $phase1 = qa_source('migrations/2026-11-18_phase1_property_tenant_core.sql');
        foreach (['buildings', 'onboarding_tokens', 'tenant_applications', 'application_documents', 'token_hash', 'archived_at'] as $token) {
            Assert::contains($token, $phase1, "phase 1 migration missing {$token}");
        }

        $phase2 = qa_source('migrations/2026-11-18_phase2_leases_deposits.sql');
        foreach (['lease_signatures', 'deposit_transactions', 'inspections', 'inspection_photos', 'leases_legacy', 'version'] as $token) {
            Assert::contains($token, $phase2, "phase 2 migration missing {$token}");
        }

        $phase3 = qa_source('migrations/2026-11-18_phase3_rent_cash_eft.sql');
        foreach (['rent_payments', 'receipts', 'receipt_sequences', 'due_date', 'rent_due_day', 'PendingVerification', 'Reversed'] as $token) {
            Assert::contains($token, $phase3, "phase 3 migration missing {$token}");
        }

        $rentHelpers = qa_source('config/rent.php');
        foreach (['rent_due_date_for', 'rent_generate_obligations', 'rent_next_receipt_number', 'rent_issue_receipt', 'rent_effective_status', 'rent_arrears_for'] as $token) {
            Assert::contains($token, $rentHelpers, "rent helper missing {$token}");
        }

        $permissions = qa_source('config/permissions.php');
        foreach (['super_administrator', 'finance_accountant', 'maintenance_technician', 'auditor', 'permission_require'] as $token) {
            Assert::contains($token, $permissions, "permission framework missing {$token}");
        }

        $onboarding = qa_source('config/onboarding.php');
        foreach (['onboarding_generate_token', 'onboarding_token_hash', 'hash(\'sha256\'', 'ONBOARDING_TOKEN_MAX_DAYS'] as $token) {
            Assert::contains($token, $onboarding, "onboarding helper missing {$token}");
        }

        $leaseHelpers = qa_source('config/leases.php');
        foreach (['lease_create_draft', 'lease_current', 'deposit_summary', 'deposit_transactions'] as $token) {
            Assert::contains($token, $leaseHelpers, "lease helper missing {$token}");
        }
    });

    $reporter->section('Structural — live schema');

    $reporter->test('Disposable QA schema has every collection the API uses', function (): void {
        $names = [];
        foreach (qa_mongo_db()->listCollections() as $collection) {
            $names[] = $collection->getName();
        }
        foreach (['users', 'properties', 'units', 'tenants', 'rent_records', 'expenses', 'maintenance', 'messages', 'contractors', 'leases', 'password_resets', 'rate_limits', 'revoked_tokens', 'audit_logs', 'companies', 'buildings', 'qr_tokens', 'onboarding_tokens', 'tenant_applications', 'application_documents', 'lease_signatures', 'deposit_transactions', 'inspections', 'inspection_photos', 'lease_contract_templates', 'lease_contracts', 'rent_payments', 'receipts', 'user_sessions', 'counters', 'notifications', 'payments'] as $name) {
            Assert::ok(in_array($name, $names, true), "missing collection: {$name}");
        }
    });

    $reporter->test('Mongo required fields are present on seeded documents', function (): void {
        $requirements = [
            'users' => ['legacy_id', 'email', 'password_hash', 'role', 'token_version', 'mfa_secret', 'mfa_enabled', 'mfa_recovery_codes', 'mfa_last_step', 'staff_role', 'account_type', 'is_active'],
            'tenants' => ['legacy_id', 'owner_id', 'unit_id', 'user_id', 'rent_due_day', 'status', 'move_in_date', 'move_out_date', 'terminated_at', 'termination_reason'],
            'units' => ['legacy_id', 'property_id', 'building_id', 'archived_at', 'prepaid_meter_number'],
            'leases' => ['legacy_id', 'tenant_id', 'unit_id', 'version', 'status', 'document_url', 'start_date', 'end_date', 'monthly_rent', 'deposit_required', 'supersedes_id'],
            'lease_signatures' => null,
            'deposit_transactions' => null,
            'inspections' => null,
            'rent_records' => ['legacy_id', 'due_date', 'lease_id', 'updated_at', 'status'],
            'rent_payments' => null,
            'receipts' => ['legacy_id', 'receipt_number', 'rent_record_id', 'payment_id', 'tenant_id', 'amount', 'method', 'status', 'issued_by', 'voided_by', 'void_reason'],
            'maintenance' => ['legacy_id', 'tenant_id', 'unit_id', 'technician_id', 'actual_cost', 'completion_notes', 'resolved_at'],
            'expenses' => ['legacy_id', 'supplier_id', 'approval_status', 'approved_by', 'approved_at', 'attachment_url'],
            'suppliers' => null,
            'budgets' => null,
            'onboarding_tokens' => null,
            'tenant_applications' => null,
        ];
        foreach ($requirements as $collection => $fields) {
            if ($fields === null) {
                continue;
            }
            $doc = qa_find_one($collection);
            Assert::ok($doc !== null, "no seeded document in {$collection}");
            foreach ($fields as $field) {
                Assert::ok(array_key_exists($field, $doc), "{$collection} missing field: {$field}");
            }
        }
    });

    $reporter->test('legacy_id fields are integers and partial unique indexes exist', function (): void {
        $entityCollections = ['users', 'properties', 'units', 'tenants', 'leases', 'rent_records', 'expenses', 'maintenance', 'messages', 'contractors', 'receipts', 'rent_payments', 'notifications', 'payments'];
        foreach ($entityCollections as $name) {
            foreach (qa_find($name) as $doc) {
                Assert::ok(
                    array_key_exists('legacy_id', $doc) && is_int($doc['legacy_id']) && $doc['legacy_id'] > 0,
                    "{$name}.legacy_id must be a positive integer"
                );
            }

            $legacyIndexes = [];
            foreach (qa_mongo_db()->selectCollection($name)->listIndexes() as $index) {
                if ($index->getKey()['legacy_id'] ?? null) {
                    $legacyIndexes[] = $index;
                }
            }
            Assert::ok(count($legacyIndexes) > 0, "{$name} missing legacy_id index");
        }
    });

    $reporter->test('Rate limit, password reset and receipt indexes are present', function (): void {
        $db = qa_mongo_db();
        $rateNames = [];
        foreach ($db->selectCollection('rate_limits')->listIndexes() as $index) {
            $rateNames[] = $index->getName();
        }
        Assert::ok(in_array('rate_limits_bucket_identifier', $rateNames, true), 'rate_limits bucket/identifier index missing');
        Assert::ok(in_array('rate_limits_locked_until', $rateNames, true), 'rate_limits locked_until index missing');

        $resetNames = [];
        foreach ($db->selectCollection('password_resets')->listIndexes() as $index) {
            $resetNames[] = $index->getName();
        }
        Assert::ok(in_array('password_resets_token', $resetNames, true), 'password reset token index missing');
        Assert::ok(in_array('password_resets_email', $resetNames, true), 'password reset email index missing');

        $receiptIndexFound = false;
        foreach ($db->selectCollection('receipts')->listIndexes() as $index) {
            if ($index->getName() === 'receipts_receipt_number') {
                $receiptIndexFound = true;
            }
        }
        Assert::true($receiptIndexFound, 'receipt_number unique index missing');
    });

    $reporter->test('QR, application, contract and inspection relationship indexes are present', function (): void {
        $db = qa_mongo_db();
        $required = [
            'qr_tokens' => ['qr_tokens_token_hash_unique', 'qr_tokens_unit_created'],
            'onboarding_tokens' => ['onboarding_tokens_token_hash_unique', 'onboarding_tokens_unit_state'],
            'tenant_applications' => ['tenant_applications_email_unit_status'],
            'application_documents' => ['application_documents_application_created'],
            'lease_signatures' => ['lease_signatures_lease_party_unique'],
            'lease_contract_templates' => ['lease_contract_templates_type_approval'],
            'lease_contracts' => ['lease_contracts_tenant_id', 'lease_contracts_unit_id'],
            'inspections' => ['inspections_tenant_created', 'inspections_unit_id'],
            'inspection_photos' => ['inspection_photos_inspection'],
        ];
        foreach ($required as $collectionName => $expectedNames) {
            $actualNames = [];
            foreach ($db->selectCollection($collectionName)->listIndexes() as $index) {
                $actualNames[] = $index->getName();
            }
            foreach ($expectedNames as $expectedName) {
                Assert::ok(in_array($expectedName, $actualNames, true), "{$collectionName} index missing: {$expectedName}");
            }
        }
    });

    $reporter->test('Audit writes are insert-only by application pattern', function (): void {
        $action = 'qa.structural.' . bin2hex(random_bytes(6));
        $before = qa_count('audit_logs', ['action' => $action]);
        audit_log(null, $action, ['outcome' => 'success']);
        Assert::same($before + 1, qa_count('audit_logs', ['action' => $action]));
        $auditSource = qa_source('config/audit.php');
        Assert::contains('insertOne', $auditSource, 'audit_log must use insertOne');
        Assert::notContains('updateOne', $auditSource, 'audit_log must not update existing rows');
        Assert::notContains('deleteOne', $auditSource, 'audit_log must not delete existing rows');
    });

    $reporter->test('maintenance.tenant_id matches an integer tenant legacy_id', function (): void {
        $ticket = qa_find_one('maintenance');
        Assert::ok($ticket !== null, 'maintenance fixture missing');
        $tenantId = (int) ($ticket['tenant_id'] ?? 0);
        Assert::same(1, qa_count('tenants', ['legacy_id' => $tenantId]), 'maintenance tenant_id must reference tenants.legacy_id');
    });

    $reporter->test('No dynamic SQL interpolation of request data', function (): void {
        $offenders = [];
        foreach (qa_php_files(QA_ROOT . '/api') as $file) {
            $source = file_get_contents($file) ?: '';
            if (preg_match('/->query\s*\(\s*["\'][^"\']*\$_(GET|POST|REQUEST|SERVER)/', $source)) {
                $offenders[] = basename($file);
            }
        }
        Assert::same([], $offenders, 'request data interpolated into SQL');
    });
}
