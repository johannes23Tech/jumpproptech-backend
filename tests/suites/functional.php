<?php
/**
 * Functional tests: exercise the real HTTP endpoints against the disposable
 * QA database. Every test drives the API exactly like the frontend would
 * (JSON over HTTP + bearer tokens) and verifies both the response contract and
 * the resulting database state.
 */

declare(strict_types=1);

require_once QA_ROOT . '/vendor/autoload.php';
require_once QA_ROOT . '/config/mfa.php';
require_once QA_ROOT . '/config/billing_period.php';

use Firebase\JWT\JWT;

/** @var array<string,string>|null */
$GLOBALS['qa_functional_tokens'] = null;
$GLOBALS['qa_functional_mfa'] = [];

function qa_functional_tokens(int $port): array
{
    if (is_array($GLOBALS['qa_functional_tokens'])) {
        return $GLOBALS['qa_functional_tokens'];
    }

    $tokens = [];
    foreach ([
        'superadmin' => 'superadmin@qa.local',
        'landlord.a' => 'landlord.a@qa.local',
        'landlord.b' => 'landlord.b@qa.local',
        'agent.a' => 'agent.a@qa.local',
        'tenant.a' => 'tenant.a@qa.local',
        'tenant.b' => 'tenant.b@qa.local',
        'maintenance' => 'maintenance@qa.local',
        'landlord.expired' => 'landlord.expired@qa.local',
        'tenant.self' => 'tenant.self@qa.local',
        'finance' => 'finance@qa.local',
        'administrator' => 'administrator@qa.local',
    ] as $key => $email) {
        $tokens[$key] = qa_token($port, $email);
    }

    $GLOBALS['qa_functional_tokens'] = $tokens;
    return $tokens;
}

function qa_functional_request(int $port, string $method, string $path, string $tokenKey, array $options = []): array
{
    $tokens = qa_functional_tokens($port);
    Assert::ok(isset($tokens[$tokenKey]), "unknown token key {$tokenKey}");
    return qa_auth_request($method, $port, $path, $tokens[$tokenKey], $options);
}

function qa_functional_json(array $response, string $label = ''): array
{
    Assert::json($response, $label);
    return is_array($response['json']) ? $response['json'] : [];
}

function qa_functional_ids(array $rows, string $key = 'id'): array
{
    $ids = array_map('intval', array_column($rows, $key));
    sort($ids);
    return $ids;
}

function qa_functional_forge(array $overrides = [], string $secret = QA_JWT_SECRET): string
{
    $now = time();
    $payload = array_merge([
        'iss' => 'jumpproptech',
        'iat' => $now,
        'exp' => $now + 3600,
        'jti' => bin2hex(random_bytes(16)),
        'scope' => 'access',
        'ver' => 0,
        'user_id' => 2,
        'role' => 'landlord',
    ], $overrides);

    return JWT::encode($payload, $secret, 'HS256');
}

function qa_functional_login_json(int $port, string $email, ?string $password = null): array
{
    $response = qa_login($port, $email, $password);
    Assert::json($response, 'login for ' . $email);
    return $response['json'];
}

function qa_reset_password_fixture(string $email): void
{
    $user = qa_find_one('users', ['email' => $email]);
    if ($user === null) {
        throw new RuntimeException('Password fixture is missing: ' . $email);
    }

    $userId = (int) ($user['legacy_id'] ?? 0);
    qa_update('users', ['legacy_id' => $userId], [
        'password_hash' => password_hash(QA_PASSWORD, PASSWORD_DEFAULT),
        'token_version' => 0,
    ]);
    qa_delete('user_sessions', ['user_id' => $userId]);
}

function run_functional(Reporter $reporter, int $port): void
{
    $tokens = qa_functional_tokens($port);

    // -----------------------------------------------------------------------
    $reporter->section('Functional — transport, CORS and headers');

    $reporter->test('GET /api/ping.php reports healthy without leaking internals', function () use ($port): void {
        $response = qa_http('GET', $port, '/api/ping.php');
        Assert::status(200, $response);
        $body = qa_functional_json($response);
        Assert::same('awake', $body['status'] ?? null);
        qa_assert_no_php_errors($response);
    });

    $reporter->test('API responses carry the hardened security header set', function () use ($port, $tokens): void {
        $response = qa_auth_request('GET', $port, '/api/properties.php', $tokens['landlord.a']);
        Assert::status(200, $response);
        Assert::same(null, qa_header($response, 'X-Powered-By'), 'X-Powered-By must be removed');
        Assert::same('nosniff', qa_header($response, 'X-Content-Type-Options'));
        Assert::same('DENY', qa_header($response, 'X-Frame-Options'));
        Assert::same('strict-origin-when-cross-origin', qa_header($response, 'Referrer-Policy'));
        Assert::contains("default-src 'none'", (string) qa_header($response, 'Content-Security-Policy'));
        Assert::contains('geolocation=()', (string) qa_header($response, 'Permissions-Policy'));
        Assert::contains('no-store', (string) qa_header($response, 'Cache-Control'));
        Assert::same('Origin', qa_header($response, 'Vary'));
        Assert::same(null, qa_header($response, 'Strict-Transport-Security'), 'HSTS must not be sent over plain HTTP');
    });

    $reporter->test('HSTS is emitted when the request arrives over HTTPS', function () use ($port, $tokens): void {
        $response = qa_auth_request('GET', $port, '/api/properties.php', $tokens['landlord.a'], [
            'headers' => ['X-Forwarded-Proto' => 'https'],
        ]);
        Assert::status(200, $response);
        $hsts = (string) qa_header($response, 'Strict-Transport-Security');
        Assert::contains('max-age=31536000', $hsts);
        Assert::contains('includeSubDomains', $hsts);
    });

    $reporter->test('CORS allowlist echoes known origins and blocks unknown ones', function () use ($port): void {
        $allowed = qa_http('OPTIONS', $port, '/api/auth/login.php', ['origin' => QA_DEV_ORIGIN]);
        Assert::status(200, $allowed);
        Assert::same(QA_DEV_ORIGIN, qa_header($allowed, 'Access-Control-Allow-Origin'));
        Assert::same('Origin', qa_header($allowed, 'Vary'));
        Assert::contains('POST', (string) qa_header($allowed, 'Access-Control-Allow-Methods'));
        Assert::contains('Authorization', (string) qa_header($allowed, 'Access-Control-Allow-Headers'));
        Assert::same('600', qa_header($allowed, 'Access-Control-Max-Age'));

        $evil = qa_http('OPTIONS', $port, '/api/auth/login.php', ['origin' => QA_EVIL_ORIGIN]);
        Assert::status(403, $evil);
        Assert::same(null, qa_header($evil, 'Access-Control-Allow-Origin'));
        Assert::contains('Origin not allowed', $evil['body']);

        $anonymous = qa_http('GET', $port, '/api/ping.php');
        Assert::status(200, $anonymous);

        $productionOrigin = qa_http('POST', $port, '/api/auth/login.php', [
            'origin' => QA_FRONTEND,
            'json' => ['email' => 'landlord.a@qa.local', 'password' => QA_PASSWORD],
        ]);
        Assert::status(200, $productionOrigin);
        Assert::same(QA_FRONTEND, qa_header($productionOrigin, 'Access-Control-Allow-Origin'));
    });

    $reporter->test('Unsupported HTTP methods are rejected with 405', function () use ($port, $tokens): void {
        $response = qa_auth_request('PUT', $port, '/api/properties.php', $tokens['landlord.a'], [
            'json' => ['name' => 'Method probe'],
        ]);
        Assert::same(
            405,
            $response['status'],
            'PUT /api/properties.php returned ' . $response['status'] . ' (empty body: ' . var_export($response['body'], true) . ')'
        );
    });

    // -----------------------------------------------------------------------
    $reporter->section('Functional — authentication');

    $reporter->test('Valid credentials return a scoped access token and the user profile', function () use ($port): void {
        $response = qa_login($port, 'landlord.a@qa.local');
        Assert::status(200, $response);
        $body = qa_functional_json($response);
        Assert::matches('/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/', (string) ($body['token'] ?? ''));
        Assert::same(2, (int) ($body['user']['id'] ?? 0));
        Assert::same('property_manager', $body['user']['role'] ?? null);
        Assert::same('property_manager', $body['user']['staff_role'] ?? null);
        Assert::same('staff', $body['user']['account_type'] ?? null);

        $decoded = JWT::decode($body['token'], new \Firebase\JWT\Key(QA_JWT_SECRET, 'HS256'));
        Assert::same('access', $decoded->scope);
        Assert::same('jumpproptech', $decoded->iss);
        Assert::matches('/^[a-f0-9]{32}$/', $decoded->jti);
    });

    $reporter->test('Wrong passwords and unknown accounts get the same generic 401', function () use ($port): void {
        $wrong = qa_login($port, 'landlord.a@qa.local', 'DefinitelyWrong!1');
        Assert::status(401, $wrong);
        Assert::contains('Invalid credentials', $wrong['body']);
        qa_assert_no_php_errors($wrong);

        $unknown = qa_login($port, 'nobody@qa.local', 'DefinitelyWrong!1');
        Assert::status(401, $unknown);
        Assert::same($wrong['body'], $unknown['body'], 'responses must not reveal account existence');
    });

    $reporter->test('Malformed login payloads are rejected cleanly', function () use ($port): void {
        $missing = qa_http('POST', $port, '/api/auth/login.php', ['json' => ['email' => 'landlord.a@qa.local']]);
        Assert::status(400, $missing);
        Assert::contains('Email and password are required', $missing['body']);

        $invalid = qa_http('POST', $port, '/api/auth/login.php', ['body' => '{not-json']);
        Assert::status(400, $invalid);

        $array = qa_http('POST', $port, '/api/auth/login.php', ['json' => ['email' => ['x'], 'password' => ['y']]]);
        Assert::status(400, $array);
    });

    $reporter->test('Protected endpoints reject missing, malformed and untrusted tokens', function () use ($port): void {
        $missing = qa_http('GET', $port, '/api/properties.php');
        Assert::status(401, $missing);
        Assert::contains('No token provided', $missing['body']);

        $malformed = qa_http('GET', $port, '/api/properties.php', ['headers' => ['Authorization' => 'Bearer not-a-jwt']]);
        Assert::status(401, $malformed);

        $foreign = qa_functional_forge([], str_repeat('z', 64));
        $wrongSecret = qa_http('GET', $port, '/api/properties.php', ['headers' => ['Authorization' => 'Bearer ' . $foreign]]);
        Assert::status(401, $wrongSecret);

        $now = time();
        $expired = qa_functional_forge(['iat' => $now - 7200, 'exp' => $now - 3600]);
        $expiredResponse = qa_http('GET', $port, '/api/properties.php', ['headers' => ['Authorization' => 'Bearer ' . $expired]]);
        Assert::status(401, $expiredResponse);

        $noJti = JWT::encode(['iss' => 'jumpproptech', 'iat' => $now, 'exp' => $now + 60, 'scope' => 'access', 'ver' => 0, 'user_id' => 2, 'role' => 'landlord'], QA_JWT_SECRET, 'HS256');
        $noJtiResponse = qa_http('GET', $port, '/api/properties.php', ['headers' => ['Authorization' => 'Bearer ' . $noJti]]);
        Assert::status(401, $noJtiResponse);

        $mfaScope = qa_functional_forge(['scope' => 'mfa']);
        $mfaResponse = qa_http('GET', $port, '/api/properties.php', ['headers' => ['Authorization' => 'Bearer ' . $mfaScope]]);
        Assert::status(401, $mfaResponse);
    });

    $reporter->test('Token role claims cannot escalate privileges', function () use ($port): void {
        $forged = qa_functional_forge(['user_id' => 5, 'role' => 'superadmin']);
        $response = qa_http('GET', $port, '/api/admin/stats.php', ['headers' => ['Authorization' => 'Bearer ' . $forged]]);
        Assert::status(403, $response, 'the role in the token must never be trusted');
    });

    $reporter->test('Bumping token_version invalidates previously issued tokens', function () use ($port): void {
        $token = qa_token($port, 'extra.landlord@qa.local');
        $before = qa_http('GET', $port, '/api/properties.php', ['headers' => ['Authorization' => 'Bearer ' . $token]]);
        Assert::status(200, $before);

        qa_exec('UPDATE users SET token_version = token_version + 1 WHERE id = 14');

        $after = qa_http('GET', $port, '/api/properties.php', ['headers' => ['Authorization' => 'Bearer ' . $token]]);
        Assert::status(401, $after);
        Assert::contains('Session expired', $after['body']);
    });

    $reporter->test('Expired subscription no longer blocks a staff account', function () use ($port): void {
        $login = qa_login($port, 'landlord.expired@qa.local');
        Assert::status(200, $login);
        $token = (string) (qa_functional_json($login)['token'] ?? '');
        Assert::ok($token !== '', 'expired landlord could not log in');

        // The SaaS paywall is retired. subscription_status is dormant and must
        // not gate access to the internal platform.
        $allowed = qa_http('GET', $port, '/api/properties.php', ['headers' => ['Authorization' => 'Bearer ' . $token]]);
        Assert::status(200, $allowed);
    });

    $reporter->test('Tenant and maintenance accounts are not blocked by subscription state', function () use ($port): void {
        $tenant = qa_functional_request($port, 'GET', '/api/tenant_data.php', 'tenant.a');
        Assert::same(200, $tenant['status'], 'tenant was blocked');

        $maintenance = qa_functional_request($port, 'GET', '/api/maintenance.php', 'maintenance');
        Assert::same(200, $maintenance['status'], 'maintenance was blocked');
    });

    $reporter->test('Login is rate limited after repeated failures', function () use ($port): void {
        qa_reset_rate_limits();
        $email = 'bruteforce@qa.local';
        $last = null;
        for ($i = 0; $i < 6; $i++) {
            $last = qa_login($port, $email, 'WrongPass!' . $i);
        }
        Assert::status(429, $last);
        Assert::contains('Too many login attempts', $last['body']);
        $retry = qa_header($last, 'Retry-After');
        Assert::ok($retry !== null && ctype_digit((string) $retry), 'Retry-After header missing or malformed');
        Assert::ok((int) $retry > 0, 'Retry-After must be positive');
        qa_reset_rate_limits();
    });

    $reporter->test('Public registration creates tenant-only accounts', function () use ($port): void {
        $email = 'registered.' . qa_unique_suffix() . '@qa.local';
        try {
            $response = qa_http('POST', $port, '/api/auth/register.php', ['json' => [
                'full_name' => 'Registered Tenant',
                'email' => $email,
                'password' => QA_PASSWORD,
                'phone' => '07' . (string) random_int(10000000, 99999999),
                'role' => 'superadmin',
            ]]);
            Assert::status(201, $response);
            $body = qa_functional_json($response);
            Assert::same('tenant', $body['user']['role'] ?? null);
            Assert::ok(!empty($body['token']), 'registration did not auto-login');

            $role = qa_value('SELECT role FROM users WHERE email = ?', [$email]);
            Assert::same('tenant', $role, 'mass assignment must not change the role');

            $duplicate = qa_http('POST', $port, '/api/auth/register.php', ['json' => [
                'full_name' => 'Registered Tenant',
                'email' => $email,
                'password' => QA_PASSWORD,
            ]]);
            Assert::status(409, $duplicate);
            Assert::contains('already exists', $duplicate['body']);

            $weak = qa_http('POST', $port, '/api/auth/register.php', ['json' => [
                'full_name' => 'Weak User',
                'email' => 'weak.user@qa.local',
                'password' => 'weak',
            ]]);
            Assert::status(400, $weak);
        } finally {
            $user = qa_find_one('users', ['email' => $email]);
            if ($user !== null) {
                qa_delete('user_sessions', ['user_id' => (int) ($user['legacy_id'] ?? 0)]);
            }
            qa_delete('tenants', ['email' => $email]);
            qa_delete('users', ['email' => $email]);
            qa_reset_rate_limits();
        }
    });

    // -----------------------------------------------------------------------
    $reporter->section('Functional — properties and units');

    $reporter->test('Staff see the company-wide property register', function () use ($port): void {
        $response = qa_functional_request($port, 'GET', '/api/properties.php', 'landlord.a');
        Assert::status(200, $response);
        $unitBody = qa_functional_json($response);
        $ids = qa_functional_ids($unitBody['units'] ?? $unitBody);
        Assert::ok(in_array(1, $ids, true), 'staff cannot see property 1');
        Assert::ok(in_array(2, $ids, true), 'staff cannot see the rest of the company portfolio');
        $propertyA = array_values(array_filter($unitBody, static function (array $property): bool {
            return (int) ($property['id'] ?? $property['legacy_id'] ?? 0) === 1;
        }))[0] ?? [];
        Assert::same(
            qa_count('units', ['property_id' => 1, 'archived_at' => null]),
            (int) ($propertyA['unit_count'] ?? 0),
            'property unit counts must match the current QA fixture'
        );

        $other = qa_functional_request($port, 'GET', '/api/properties.php', 'landlord.b');
        Assert::status(200, $other);
        $otherIds = qa_functional_ids(qa_functional_json($other));
        Assert::ok(in_array(1, $otherIds, true) && in_array(2, $otherIds, true), 'staff do not share one company register');
    });

    $reporter->test('Superadmin sees every property', function () use ($port): void {
        $response = qa_functional_request($port, 'GET', '/api/properties.php', 'superadmin');
        Assert::status(200, $response);
        $ids = qa_functional_ids(qa_functional_json($response));
        Assert::ok(in_array(1, $ids, true) && in_array(2, $ids, true), 'superadmin does not see all properties');
    });

    $reporter->test('Property creation attributes ownership to the acting staff member', function () use ($port): void {
        $id = 0;
        try {
            $created = qa_functional_request($port, 'POST', '/api/properties.php', 'superadmin', [
                'json' => ['landlord_id' => 5, 'name' => 'Company Owned', 'address' => '1 Nowhere', 'property_type' => 'House'],
            ]);
            Assert::status(201, $created);
            $id = (int) (qa_functional_json($created)['id'] ?? 0);
            Assert::ok($id > 0, 'no property id returned');
            Assert::same(1, (int) qa_value('SELECT landlord_id FROM properties WHERE id = ?', [$id]), 'client-supplied landlord_id must be ignored');
        } finally {
            if ($id > 0) {
                qa_delete('properties', ['legacy_id' => $id]);
            }
        }
    });

    $reporter->test('Property creation sanitizes input and ignores client ownership', function () use ($port): void {
        $id = 0;
        try {
            $response = qa_functional_request($port, 'POST', '/api/properties.php', 'landlord.a', [
                'json' => [
                    'landlord_id' => 3,
                    'name' => '<script>alert(1)</script>QA Villa ' . str_repeat('x', 200),
                    'address' => '42 QA Avenue',
                    'property_type' => 'House',
                ],
            ]);
            Assert::status(201, $response);
            $id = (int) (qa_functional_json($response)['id'] ?? 0);
            Assert::ok($id > 0, 'no property id returned');

            $row = qa_query('SELECT * FROM properties WHERE id = ?', [$id]);
            Assert::same(1, count($row));
            Assert::same(2, (int) $row[0]['landlord_id'], 'payload landlord_id must be ignored for landlords');
            Assert::notContains('<', $row[0]['name'], 'markup was stored in the property name');
            Assert::ok(mb_strlen($row[0]['name']) <= 100, 'property name is not length limited');

            $listed = qa_functional_request($port, 'GET', '/api/properties.php', 'landlord.a');
            Assert::ok(in_array($id, qa_functional_ids(qa_functional_json($listed)), true), 'created property is not listed');

            $invalid = qa_functional_request($port, 'POST', '/api/properties.php', 'landlord.a', [
                'json' => ['name' => 'Bad type', 'address' => '1 QA', 'property_type' => 'Skyscraper'],
            ]);
            Assert::status(400, $invalid);
        } finally {
            if ($id > 0) {
                qa_delete('properties', ['legacy_id' => $id]);
            }
        }
    });

    $reporter->test('Units share the company register and validate their payload', function () use ($port): void {
        $createdIds = [];
        $response = qa_functional_request($port, 'GET', '/api/units.php?page=1&limit=100', 'landlord.a');
        Assert::status(200, $response);
        $unitBody = qa_functional_json($response);
        Assert::ok(isset($unitBody['page'], $unitBody['limit'], $unitBody['total'], $unitBody['units']), 'units pagination response contract is incomplete');
        $ids = qa_functional_ids($unitBody['units'] ?? $unitBody);
        Assert::ok(in_array(1, $ids, true) && in_array(2, $ids, true), 'staff cannot see the company units');
        Assert::ok(in_array(3, $ids, true), 'staff cannot see units from the rest of the portfolio');

        $created = qa_functional_request($port, 'POST', '/api/units.php', 'landlord.a', [
            'json' => ['property_id' => 1, 'unit_number' => 'QA-' . qa_unique_suffix(), 'size_dimensions' => '40sqm', 'monthly_rent' => 4500, 'status' => 'Vacant'],
        ]);
        Assert::status(201, $created);
        $createdId = (int) (qa_functional_json($created)['id'] ?? 0);
        $createdIds[] = $createdId;
        Assert::ok($createdId > 0, 'unit id missing');
        $afterCreate = qa_functional_request($port, 'GET', '/api/units.php?page=1&limit=100', 'landlord.a');
        Assert::status(200, $afterCreate);
        $listedIds = qa_functional_ids(qa_functional_json($afterCreate)['units'] ?? []);
        Assert::ok(in_array($createdId, $listedIds, true), 'newly created unit is missing from the list');

        $badStatus = qa_functional_request($port, 'POST', '/api/units.php', 'landlord.a', [
            'json' => ['property_id' => 1, 'unit_number' => 'A4', 'size_dimensions' => '40sqm', 'monthly_rent' => 4500, 'status' => 'Haunted'],
        ]);
        Assert::status(400, $badStatus);

        // Company-wide staff may add units to any company property.
        $companyWide = qa_functional_request($port, 'POST', '/api/units.php', 'landlord.a', [
            'json' => ['property_id' => 2, 'unit_number' => 'QA-' . qa_unique_suffix(), 'size_dimensions' => '40sqm', 'monthly_rent' => 4500],
        ]);
        Assert::status(201, $companyWide);
        $createdIds[] = (int) (qa_functional_json($companyWide)['id'] ?? 0);

        $unknownProperty = qa_functional_request($port, 'POST', '/api/units.php', 'landlord.a', [
            'json' => ['property_id' => 9999, 'unit_number' => 'X1', 'size_dimensions' => '40sqm', 'monthly_rent' => 4500],
        ]);
        Assert::status(404, $unknownProperty);

        $tenant = qa_functional_request($port, 'GET', '/api/units.php', 'tenant.a');
        Assert::status(403, $tenant);
        foreach ($createdIds as $createdId) {
            if ($createdId > 0) {
                qa_delete('units', ['legacy_id' => $createdId]);
            }
        }
    });

    $reporter->test('Five QA units have separate properties, working QR tokens and pending templates', function () use ($port, $tokens): void {
        $fixtureUnitIds = [4, 5, 6, 7, 8];
        $fixtures = qa_find('units', ['legacy_id' => ['$in' => $fixtureUnitIds]]);
        Assert::same(5, count($fixtures));
        Assert::same(5, count(array_unique(array_map(
            static fn (array $unit): int => (int) $unit['property_id'],
            $fixtures
        ))), 'each additional unit must belong to a different property');

        foreach ($fixtures as $unit) {
            Assert::same('Vacant', $unit['status'] ?? null);
            Assert::same(1, qa_count('qr_tokens', ['unit_id' => (int) $unit['legacy_id']]));
            Assert::same(1, qa_count('onboarding_tokens', ['unit_id' => (int) $unit['legacy_id']]));
        }

        $unitList = qa_auth_request('GET', $port, '/api/units.php?page=1&limit=100', $tokens['superadmin']);
        Assert::status(200, $unitList);
        $listedIds = qa_functional_ids(qa_functional_json($unitList)['units'] ?? []);
        foreach ($fixtureUnitIds as $unitId) {
            Assert::ok(in_array($unitId, $listedIds, true), 'a seeded unit is missing from the paginated API response');
        }

        $rawToken = hash('sha256', 'jumpproptech-qa-unit-4');
        $lookup = qa_http('GET', $port, '/api/public/onboarding.php?token=' . $rawToken);
        Assert::status(200, $lookup);
        Assert::same('C1', qa_functional_json($lookup)['unit_number'] ?? null);

        $qrList = qa_auth_request('GET', $port, '/api/qr_tokens.php?unit_id=4', $tokens['superadmin']);
        Assert::status(200, $qrList);
        Assert::same(1, count((array) qa_functional_json($qrList)));

        $templates = qa_auth_request('GET', $port, '/api/contract_templates.php', $tokens['superadmin']);
        Assert::status(200, $templates);
        $templateRows = (array) qa_functional_json($templates);
        Assert::same(2, count($templateRows));
        foreach ($templateRows as $template) {
            Assert::same('pending', $template['approval_status'] ?? null);
            Assert::contains('QA fixture placeholder only', (string) ($template['content'] ?? ''));
        }
    });

    $reporter->test('Agents can act on assigned properties and see the data they manage', function () use ($port): void {
        $agentEmail = 'agent.' . qa_unique_suffix() . '@qa.local';
        $issues = [];
        $unitId = 0;
        $tenantId = 0;

        $unit = qa_functional_request($port, 'POST', '/api/units.php', 'agent.a', [
            'json' => ['property_id' => 1, 'unit_number' => 'AG-' . qa_unique_suffix(), 'size_dimensions' => '30sqm', 'monthly_rent' => 4000, 'status' => 'Vacant'],
        ]);
        if ($unit['status'] !== 201) {
            $issues[] = 'agent could not create a unit on the assigned property (HTTP ' . $unit['status'] . ')';
            $unitId = 0;
        } else {
            $unitId = (int) (qa_functional_json($unit)['id'] ?? 0);
        }

        if ($unitId > 0) {
            $start = date('Y-m-d', strtotime('+1 month'));
            $end = date('Y-m-d', strtotime('+7 months'));
            $tenant = qa_functional_request($port, 'POST', '/api/tenants.php', 'agent.a', [
                'json' => [
                    'name' => 'Agent Created Tenant',
                    'email' => $agentEmail,
                    'password' => QA_PASSWORD,
                    'unit_id' => $unitId,
                    'lease_start' => $start,
                    'lease_end' => $end,
                    'deposit' => 4000,
                    'monthly_rent' => 4000,
                ],
            ]);
            if ($tenant['status'] !== 200) {
                $issues[] = 'agent could not create a tenant on the assigned property (HTTP ' . $tenant['status'] . ')';
            }
        }

        $properties = qa_functional_request($port, 'GET', '/api/properties.php', 'agent.a');
        $propertyIds = qa_functional_json($properties);
        if (!in_array(1, qa_functional_ids($propertyIds), true)) {
            $issues[] = 'GET /properties.php omits property 1 even though agent_id = 4 (query filters landlord_id only)';
        }

        $units = qa_functional_request($port, 'GET', '/api/units.php?page=1&limit=100', 'agent.a');
        $unitBody = qa_functional_json($units);
        $unitIds = qa_functional_ids($unitBody['units'] ?? $unitBody);
        if (!in_array(1, $unitIds, true)) {
            $issues[] = 'GET /units.php omits units of the assigned property (query filters properties.landlord_id)';
        }

        $tenants = qa_functional_request($port, 'GET', '/api/tenants.php?page=1&limit=100', 'agent.a');
        $tenantBody = qa_functional_json($tenants);
        $tenantRows = $tenantBody['tenants'] ?? $tenantBody;
        if (!in_array($agentEmail, array_column($tenantRows, 'email'), true)) {
            $issues[] = 'GET /tenants.php omits the tenant the agent just created (owner_id is set to the landlord)';
        }

        $rent = qa_functional_request($port, 'GET', '/api/rent.php', 'agent.a');
        $rentBody = qa_functional_json($rent);
        $rentRows = $rentBody['records'] ?? $rentBody;
        $tenantId = (int) qa_value('SELECT id FROM tenants WHERE email = ? LIMIT 1', [$agentEmail]);
        if ($tenantId > 0 && !in_array($tenantId, array_map('intval', array_column($rentRows, 'tenant_id')), true)) {
            $issues[] = 'GET /rent.php omits rent records for the tenant the agent manages';
        }

        try {
            Assert::same([], $issues, 'agent scoping is inconsistent: ' . implode('; ', $issues));
        } finally {
            if ($tenantId > 0) {
                foreach (qa_find('rent_records', ['tenant_id' => $tenantId]) as $record) {
                    $rentId = (int) ($record['legacy_id'] ?? 0);
                    qa_delete('rent_payments', ['rent_record_id' => $rentId]);
                    qa_delete('receipts', ['rent_record_id' => $rentId]);
                    qa_delete('rent_records', ['legacy_id' => $rentId]);
                }
                foreach (qa_find('leases', ['tenant_id' => $tenantId]) as $lease) {
                    qa_delete('lease_signatures', ['lease_id' => (int) ($lease['legacy_id'] ?? 0)]);
                    qa_delete('leases', ['legacy_id' => (int) ($lease['legacy_id'] ?? 0)]);
                }
                $tenant = qa_find_one('tenants', ['legacy_id' => $tenantId]);
                $userId = (int) ($tenant['user_id'] ?? 0);
                qa_delete('tenants', ['legacy_id' => $tenantId]);
                if ($userId > 0) {
                    qa_delete('user_sessions', ['user_id' => $userId]);
                    qa_delete('users', ['legacy_id' => $userId]);
                }
            }
            if ($unitId > 0) {
                qa_delete('units', ['legacy_id' => $unitId]);
            }
        }
    });

    // -----------------------------------------------------------------------
    $reporter->section('Functional — tenants and rent');

    $reporter->test('Staff see the company tenant register and never expose credentials', function () use ($port): void {
        $response = qa_functional_request($port, 'GET', '/api/tenants.php', 'landlord.a');
        Assert::status(200, $response);
        $tenantBody = qa_functional_json($response);
        $rows = $tenantBody['tenants'] ?? $tenantBody;
        Assert::ok(count($rows) >= 1, 'staff member sees no tenants');
        foreach ($rows as $row) {
            Assert::ok(!array_key_exists('password_hash', $row), 'tenant payload leaks password_hash');
        }
        $emails = array_column($rows, 'email');
        Assert::ok(in_array('tenant.a@qa.local', $emails, true), 'staff cannot see tenant A');
        // JUMP PROPTECH is one company: every authorised staff member sees the
        // full portfolio, not only tenants they personally created.
        Assert::ok(in_array('tenant.b@qa.local', $emails, true), 'staff cannot see tenant B in the company register');
    });

    $reporter->test('Creating a tenant provisions a user, tenant row, rent record and unit status', function () use ($port): void {
        $suffix = qa_unique_suffix();
        $email = 'new.' . $suffix . '@qa.local';
        $propertyId = 0;
        $unitId = 0;
        try {
            $property = qa_functional_request($port, 'POST', '/api/properties.php', 'landlord.a', [
                'json' => ['name' => 'Tenant QA ' . $suffix, 'address' => 'QA address', 'property_type' => 'House'],
            ]);
            Assert::status(201, $property);
            $propertyId = (int) (qa_functional_json($property)['id'] ?? 0);
            Assert::ok($propertyId > 0, 'test property was not created');

            $unit = qa_functional_request($port, 'POST', '/api/units.php', 'landlord.a', [
                'json' => [
                    'property_id' => $propertyId,
                    'unit_number' => 'QA-' . $suffix,
                    'size_dimensions' => '40sqm',
                    'monthly_rent' => 6000,
                    'status' => 'Vacant',
                ],
            ]);
            Assert::status(201, $unit);
            $unitId = (int) (qa_functional_json($unit)['id'] ?? 0);
            Assert::ok($unitId > 0, 'test unit was not created');

            $response = qa_functional_request($port, 'POST', '/api/tenants.php', 'landlord.a', [
                'json' => [
                    'name' => 'New Tenant',
                    'email' => $email,
                    'password' => QA_PASSWORD,
                    'phone' => '0755555555',
                    'unit_id' => $unitId,
                    'lease_start' => date('Y-m-01'),
                    'lease_end' => date('Y-m-t', strtotime('+11 months')),
                    'deposit' => 6000,
                    'monthly_rent' => 6000,
                ],
            ]);
            Assert::status(200, $response);

            $userId = (int) qa_value('SELECT id FROM users WHERE email = ? LIMIT 1', [$email]);
            Assert::ok($userId > 0, 'tenant user account was not created');
            Assert::same('tenant', qa_value('SELECT role FROM users WHERE id = ?', [$userId]));
            Assert::same('active', qa_value('SELECT subscription_status FROM users WHERE id = ?', [$userId]));

            $tenantId = (int) qa_value('SELECT id FROM tenants WHERE user_id = ? LIMIT 1', [$userId]);
            Assert::ok($tenantId > 0, 'tenant row was not created');
            Assert::same(2, (int) qa_value('SELECT owner_id FROM tenants WHERE id = ?', [$tenantId]));
            Assert::same($unitId, (int) qa_value('SELECT unit_id FROM tenants WHERE id = ?', [$tenantId]));

            Assert::same('Occupied', qa_value('SELECT status FROM units WHERE id = ?', [$unitId]));
            Assert::same(1, (int) qa_value("SELECT COUNT(*) FROM rent_records WHERE tenant_id = ? AND status = 'Pending'", [$tenantId]));

            $login = qa_login($port, $email);
            Assert::status(200, $login);
            Assert::same('tenant', qa_functional_json($login)['user']['role'] ?? null);
        } finally {
            $tenant = qa_find_one('tenants', ['email' => $email]);
            if ($tenant !== null) {
                $tenantId = (int) ($tenant['legacy_id'] ?? 0);
                foreach (qa_find('rent_records', ['tenant_id' => $tenantId]) as $record) {
                    $rentId = (int) ($record['legacy_id'] ?? 0);
                    qa_delete('rent_payments', ['rent_record_id' => $rentId]);
                    qa_delete('receipts', ['rent_record_id' => $rentId]);
                    qa_delete('rent_records', ['legacy_id' => $rentId]);
                }
                foreach (qa_find('leases', ['tenant_id' => $tenantId]) as $lease) {
                    qa_delete('lease_signatures', ['lease_id' => (int) ($lease['legacy_id'] ?? 0)]);
                    qa_delete('leases', ['legacy_id' => (int) ($lease['legacy_id'] ?? 0)]);
                }
                $userId = (int) ($tenant['user_id'] ?? 0);
                qa_delete('tenants', ['legacy_id' => $tenantId]);
                if ($userId > 0) {
                    qa_delete('user_sessions', ['user_id' => $userId]);
                    qa_delete('users', ['legacy_id' => $userId]);
                }
            }
            if ($unitId > 0) {
                qa_delete('units', ['legacy_id' => $unitId]);
            }
            if ($propertyId > 0) {
                qa_delete('properties', ['legacy_id' => $propertyId]);
            }
        }
    });

    $reporter->test('Tenant creation rejects duplicates, weak passwords, bad dates and unknown units', function () use ($port): void {
        $duplicate = qa_functional_request($port, 'POST', '/api/tenants.php', 'landlord.a', [
            'json' => [
                'name' => 'Duplicate', 'email' => 'tenant.a@qa.local', 'password' => QA_PASSWORD, 'unit_id' => 2,
                'lease_start' => date('Y-m-01'), 'lease_end' => date('Y-m-t'),
            ],
        ]);
        Assert::status(400, $duplicate);
        Assert::contains('already registered', $duplicate['body']);

        $weak = qa_functional_request($port, 'POST', '/api/tenants.php', 'landlord.a', [
            'json' => [
                'name' => 'Weak', 'email' => 'weak.tenant@qa.local', 'password' => 'weak', 'unit_id' => 2,
                'lease_start' => date('Y-m-01'), 'lease_end' => date('Y-m-t'),
            ],
        ]);
        Assert::status(400, $weak);

        $badDates = qa_functional_request($port, 'POST', '/api/tenants.php', 'landlord.a', [
            'json' => [
                'name' => 'Bad dates', 'email' => 'bad.dates@qa.local', 'password' => QA_PASSWORD, 'unit_id' => 2,
                'lease_start' => '2026-12-31', 'lease_end' => '2026-01-01',
            ],
        ]);
        Assert::status(400, $badDates);

        $foreign = qa_functional_request($port, 'POST', '/api/tenants.php', 'landlord.a', [
            'json' => [
                'name' => 'Unknown unit', 'email' => 'foreign.tenant@qa.local', 'password' => QA_PASSWORD, 'unit_id' => 9999,
                'lease_start' => date('Y-m-01'), 'lease_end' => date('Y-m-t'),
            ],
        ]);
        Assert::status(404, $foreign);

        $tenant = qa_functional_request($port, 'GET', '/api/tenants.php', 'tenant.a');
        Assert::status(403, $tenant);
    });

    $reporter->test('Rent register is company-wide and cash recording is permission-gated', function () use ($port): void {
        $month = currentPeriodKey() . '-01';
        $due = currentPeriodKey() . '-05';
        $firstRecord = qa_insert('rent_records', [
            'tenant_id' => 5, 'unit_id' => 1, 'month_for' => $month, 'due_date' => $due,
            'amount' => 5000, 'status' => 'Pending',
        ]);
        $secondRecord = qa_insert('rent_records', [
            'tenant_id' => 6, 'unit_id' => 3, 'month_for' => $month, 'due_date' => $due,
            'amount' => 7000, 'status' => 'Pending',
        ]);
        $firstId = (int) $firstRecord['id'];
        $secondId = (int) $secondRecord['id'];
        try {
            $response = qa_functional_request($port, 'GET', '/api/rent.php', 'landlord.a');
            Assert::status(200, $response);
            $rentBody = qa_functional_json($response);
            $rows = $rentBody['records'] ?? $rentBody;
            $tenantIds = array_map('intval', array_column($rows, 'tenant_id'));
            Assert::ok($tenantIds !== [], 'staff member sees no rent records');
            Assert::ok(in_array(6, $tenantIds, true), 'staff cannot see the company rent register');
            Assert::ok(isset($rows[0]['effective_status']), 'rent register omits the derived status');

            $denied = qa_functional_request($port, 'POST', '/api/rent.php', 'landlord.a', [
                'json' => ['action' => 'record_cash', 'id' => $firstId],
            ]);
            Assert::status(403, $denied);
            Assert::same('Pending', qa_value('SELECT status FROM rent_records WHERE id = ?', [$firstId]));

            $auditCountBefore = qa_count('audit_logs', ['action' => 'rent.payment_recorded']);
            $pay = qa_functional_request($port, 'POST', '/api/rent.php', 'finance', [
                'json' => ['action' => 'record_cash', 'id' => $firstId],
            ]);
            Assert::status(200, $pay);
            $firstReceipt = (string) (qa_functional_json($pay)['receipt_number'] ?? '');
            Assert::matches('/^RCP-\d{4}-\d{6}$/', $firstReceipt);

            $row = qa_query('SELECT * FROM rent_records WHERE id = ?', [$firstId]);
            Assert::same('Paid', $row[0]['status']);
            Assert::same('Cash', $row[0]['payment_method']);
            Assert::same($firstReceipt, $row[0]['receipt_number']);
            Assert::same(
                $firstReceipt,
                qa_value('SELECT receipt_number FROM receipts WHERE rent_record_id = ? AND status = "issued"', [$firstId])
            );
            $paymentAudit = qa_find_one(
                'audit_logs',
                ['action' => 'rent.payment_recorded', 'entity_id' => $firstId],
                ['sort' => ['created_at' => -1]]
            );
            Assert::ok($paymentAudit !== null, 'cash payment audit event is missing');
            Assert::same($auditCountBefore + 1, qa_count('audit_logs', ['action' => 'rent.payment_recorded']));

            $again = qa_functional_request($port, 'POST', '/api/rent.php', 'finance', [
                'json' => ['action' => 'record_cash', 'id' => $firstId],
            ]);
            Assert::status(409, $again);

            $companyWide = qa_functional_request($port, 'POST', '/api/rent.php', 'finance', [
                'json' => ['action' => 'record_cash', 'id' => $secondId],
            ]);
            Assert::status(200, $companyWide);
            $secondReceipt = (string) (qa_functional_json($companyWide)['receipt_number'] ?? '');
            Assert::matches('/^RCP-\d{4}-\d{6}$/', $secondReceipt);
            Assert::same(
                ((int) substr($firstReceipt, -6)) + 1,
                (int) substr($secondReceipt, -6),
                'receipt numbers must be sequential'
            );

            $missing = qa_functional_request($port, 'POST', '/api/rent.php', 'finance', ['json' => ['action' => 'record_cash']]);
            Assert::status(400, $missing);

            $invalid = qa_functional_request($port, 'POST', '/api/rent.php', 'finance', ['json' => ['id' => 'nope']]);
            Assert::status(400, $invalid);
        } finally {
            foreach ([$firstId, $secondId] as $rentId) {
                qa_delete('rent_payments', ['rent_record_id' => $rentId]);
                qa_delete('receipts', ['rent_record_id' => $rentId]);
                qa_delete('rent_records', ['legacy_id' => $rentId]);
            }
        }
    });

    $reporter->test('EFT proof is submitted by the tenant and verified or rejected by staff', function () use ($port): void {
        $month = currentPeriodKey() . '-01';
        $due = currentPeriodKey() . '-05';
        $ownRecord = qa_insert('rent_records', [
            'tenant_id' => 5, 'unit_id' => 1, 'month_for' => $month, 'due_date' => $due,
            'amount' => 5000, 'status' => 'Pending',
        ]);
        $foreignRecord = qa_insert('rent_records', [
            'tenant_id' => 6, 'unit_id' => 3, 'month_for' => $month, 'due_date' => $due,
            'amount' => 7000, 'status' => 'Pending',
        ]);
        $ownId = (int) $ownRecord['id'];
        $foreignId = (int) $foreignRecord['id'];
        try {
            $proofUrl = 'https://res.cloudinary.com/demo/image/upload/proof.pdf';

            $foreign = qa_functional_request($port, 'POST', '/api/rent.php', 'tenant.a', [
                'json' => ['action' => 'submit_eft', 'id' => $foreignId, 'proof_url' => $proofUrl],
            ]);
            Assert::status(403, $foreign);

            $badProof = qa_functional_request($port, 'POST', '/api/rent.php', 'tenant.a', [
                'json' => ['action' => 'submit_eft', 'id' => $ownId, 'proof_url' => 'not-a-url'],
            ]);
            Assert::status(400, $badProof);

            $submit = qa_functional_request($port, 'POST', '/api/rent.php', 'tenant.a', [
                'json' => ['action' => 'submit_eft', 'id' => $ownId, 'proof_url' => $proofUrl, 'reference' => 'RENT TEST'],
            ]);
            Assert::status(201, $submit);
            Assert::same('Submitted', qa_value('SELECT status FROM rent_records WHERE id = ?', [$ownId]));
            Assert::same('submitted', qa_value('SELECT status FROM rent_payments WHERE rent_record_id = ?', [$ownId]));
            Assert::same(0, (int) qa_value('SELECT COUNT(*) FROM receipts WHERE rent_record_id = ?', [$ownId]));

            $verify = qa_functional_request($port, 'POST', '/api/rent.php', 'finance', [
                'json' => ['action' => 'verify_eft', 'id' => $ownId],
            ]);
            Assert::status(200, $verify);
            $receipt = (string) (qa_functional_json($verify)['receipt_number'] ?? '');
            Assert::matches('/^RCP-\d{4}-\d{6}$/', $receipt);
            Assert::same('Paid', qa_value('SELECT status FROM rent_records WHERE id = ?', [$ownId]));
            Assert::same('verified', qa_value('SELECT status FROM rent_payments WHERE rent_record_id = ?', [$ownId]));
            Assert::same($receipt, qa_value('SELECT receipt_number FROM receipts WHERE rent_record_id = ?', [$ownId]));

            $noProof = qa_functional_request($port, 'POST', '/api/rent.php', 'finance', [
                'json' => ['action' => 'verify_eft', 'id' => $foreignId],
            ]);
            Assert::status(409, $noProof);

            $submitOther = qa_functional_request($port, 'POST', '/api/rent.php', 'tenant.b', [
                'json' => ['action' => 'submit_eft', 'id' => $foreignId, 'proof_url' => $proofUrl],
            ]);
            Assert::status(201, $submitOther);

            $noReason = qa_functional_request($port, 'POST', '/api/rent.php', 'finance', [
                'json' => ['action' => 'reject_eft', 'id' => $foreignId],
            ]);
            Assert::status(400, $noReason);

            $reject = qa_functional_request($port, 'POST', '/api/rent.php', 'finance', [
                'json' => ['action' => 'reject_eft', 'id' => $foreignId, 'reason' => 'No matching bank deposit'],
            ]);
            Assert::status(200, $reject);
            Assert::same('Rejected', qa_value('SELECT status FROM rent_records WHERE id = ?', [$foreignId]));
            Assert::same('rejected', qa_value('SELECT status FROM rent_payments WHERE rent_record_id = ?', [$foreignId]));
            Assert::same(
                'No matching bank deposit',
                qa_value('SELECT rejection_reason FROM rent_payments WHERE rent_record_id = ?', [$foreignId])
            );
            Assert::same(0, (int) qa_value('SELECT COUNT(*) FROM receipts WHERE rent_record_id = ?', [$foreignId]));
        } finally {
            foreach ([$ownId, $foreignId] as $rentId) {
                qa_delete('rent_payments', ['rent_record_id' => $rentId]);
                qa_delete('receipts', ['rent_record_id' => $rentId]);
                qa_delete('rent_records', ['legacy_id' => $rentId]);
            }
        }
    });

    $reporter->test('EFT submission is limited to current and previous billing months', function () use ($port): void {
        $current = currentPeriodKey();
        $previous = addMonths($current, -1) . '-01';
        $future = addMonths($current, 1) . '-01';
        $old = addMonths($current, -2) . '-01';
        $previousRecord = qa_insert('rent_records', [
            'tenant_id' => 5,
            'unit_id' => 1,
            'month_for' => $previous,
            'due_date' => $previous,
            'amount' => 5000,
            'status' => 'Pending',
        ]);
        $futureRecord = qa_insert('rent_records', [
            'tenant_id' => 5,
            'unit_id' => 1,
            'month_for' => $future,
            'due_date' => $future,
            'amount' => 5000,
            'status' => 'Pending',
        ]);
        $oldRecord = qa_insert('rent_records', [
            'tenant_id' => 5,
            'unit_id' => 1,
            'month_for' => $old,
            'due_date' => $old,
            'amount' => 5000,
            'status' => 'Pending',
        ]);

        $rentIds = [
            (int) $previousRecord['id'],
            (int) $futureRecord['id'],
            (int) $oldRecord['id'],
        ];
        try {
            $proofUrl = 'https://res.cloudinary.com/demo/image/upload/proof.pdf';
            $previousSubmit = qa_functional_request($port, 'POST', '/api/rent.php', 'tenant.a', [
                'json' => ['action' => 'submit_eft', 'id' => $rentIds[0], 'proof_url' => $proofUrl],
            ]);
            Assert::status(201, $previousSubmit, 'the immediately previous month must accept EFT proof');
            $previousVerify = qa_functional_request($port, 'POST', '/api/rent.php', 'finance', [
                'json' => ['action' => 'verify_eft', 'id' => $rentIds[0]],
            ]);
            Assert::status(200, $previousVerify, 'finance must be able to verify previous-month EFT proof');

            foreach ([$rentIds[1], $rentIds[2]] as $rentId) {
                $response = qa_functional_request($port, 'POST', '/api/rent.php', 'tenant.a', [
                    'json' => ['action' => 'submit_eft', 'id' => $rentId, 'proof_url' => $proofUrl],
                ]);
                Assert::status(403, $response, 'future and older-than-previous periods must reject EFT proof');
            }
        } finally {
            foreach ($rentIds as $rentId) {
                qa_delete('rent_payments', ['rent_record_id' => $rentId]);
                qa_delete('receipts', ['rent_record_id' => $rentId]);
                qa_delete('rent_records', ['legacy_id' => $rentId]);
            }
        }
    });

    $reporter->test('FAQ questions are answered and unresolved questions enter the staff queue', function () use ($port): void {
        $questions = qa_functional_request($port, 'GET', '/api/faq_bot.php', 'tenant.a');
        Assert::status(200, $questions);
        Assert::ok(count(qa_functional_json($questions)['faqs'] ?? []) >= 5, 'FAQ suggestions were not returned');

        $chatFaq = qa_functional_request($port, 'POST', '/api/flux_ai.php', 'tenant.a', [
            'json' => ['action' => 'chat', 'message' => 'How do I pay my rent?'],
        ]);
        Assert::status(200, $chatFaq);
        $chatFaqBody = qa_functional_json($chatFaq);
        Assert::same('rent', $chatFaqBody['assistant_message']['meta']['faq_id'] ?? null);
        Assert::same(false, $chatFaqBody['configured'] ?? null);

        $chatUnanswered = qa_functional_request($port, 'POST', '/api/flux_ai.php', 'tenant.a', [
            'json' => ['action' => 'chat', 'message' => 'What is the approved process for an unusual municipal levy dispute?'],
        ]);
        Assert::status(200, $chatUnanswered);
        $chatUnansweredBody = qa_functional_json($chatUnanswered);
        Assert::same(false, $chatUnansweredBody['configured'] ?? null);
        Assert::same('queued', $chatUnansweredBody['assistant_message']['meta']['assistance']['status'] ?? null);

        $answer = qa_functional_request($port, 'POST', '/api/faq_bot.php', 'tenant.a', [
            'json' => ['question' => 'How do I pay my rent?'],
        ]);
        Assert::status(200, $answer);
        Assert::same('rent', qa_functional_json($answer)['faq_id'] ?? null);

        $unanswered = qa_functional_request($port, 'POST', '/api/faq_bot.php', 'tenant.a', [
            'json' => ['question' => 'Can someone explain this unusual lease exception?'],
        ]);
        Assert::status(200, $unanswered);
        $unansweredBody = qa_functional_json($unanswered);
        Assert::same('queued', $unansweredBody['assistance']['status'] ?? null);
        $requestId = (int) ($unansweredBody['assistance']['request_id'] ?? 0);
        Assert::ok($requestId > 0, 'unanswered question was not assigned a queue reference');

        $queue = qa_functional_request($port, 'GET', '/api/faq_bot.php?view=assistance_queue', 'finance');
        Assert::status(200, $queue);
        $requests = qa_functional_json($queue)['requests'] ?? [];
        Assert::ok(
            in_array($requestId, array_map(static function (array $request): int {
                return (int) ($request['id'] ?? 0);
            }, $requests), true),
            'staff could not retrieve the queued FAQ request'
        );
        $chatRequestId = (int) ($chatUnansweredBody['assistant_message']['meta']['assistance']['request_id'] ?? 0);
        Assert::ok($chatRequestId > 0, 'unanswered chatbot message was not queued');
        Assert::ok(
            in_array($chatRequestId, array_map(static function (array $request): int {
                return (int) ($request['id'] ?? 0);
            }, $requests), true),
            'staff could not retrieve the queued chatbot request'
        );

        $tenantQueue = qa_functional_request($port, 'GET', '/api/faq_bot.php?view=assistance_queue', 'tenant.a');
        Assert::status(403, $tenantQueue);
    });

    $reporter->test('Reversing a payment keeps the record and voids the receipt without renumbering', function () use ($port): void {
        $rent = qa_insert('rent_records', [
            'tenant_id' => 5,
            'unit_id' => 1,
            'month_for' => currentPeriodKey() . '-01',
            'due_date' => currentPeriodKey() . '-05',
            'amount' => 5000,
            'status' => 'Pending',
        ]);
        $rentId = (int) $rent['id'];
        try {
            $submit = qa_functional_request($port, 'POST', '/api/rent.php', 'tenant.a', [
                'json' => [
                    'action' => 'submit_eft',
                    'id' => $rentId,
                    'proof_url' => 'https://res.cloudinary.com/demo/image/upload/reversal-proof.pdf',
                ],
            ]);
            Assert::status(201, $submit);
            $verified = qa_functional_request($port, 'POST', '/api/rent.php', 'finance', [
                'json' => ['action' => 'verify_eft', 'id' => $rentId],
            ]);
            Assert::status(200, $verified);
            $before = (string) (qa_functional_json($verified)['receipt_number'] ?? '');
            Assert::matches('/^RCP-\d{4}-\d{6}$/', $before);

            $noReason = qa_functional_request($port, 'POST', '/api/rent.php', 'finance', [
                'json' => ['action' => 'reverse', 'id' => $rentId],
            ]);
            Assert::status(400, $noReason);

            $reverse = qa_functional_request($port, 'POST', '/api/rent.php', 'finance', [
                'json' => ['action' => 'reverse', 'id' => $rentId, 'reason' => 'Bank reversed the transfer'],
            ]);
            Assert::status(200, $reverse);

            Assert::same('Reversed', qa_value('SELECT status FROM rent_records WHERE id = ?', [$rentId]));
            Assert::same('reversed', qa_value('SELECT status FROM rent_payments WHERE rent_record_id = ? AND method = "eft"', [$rentId]));
            Assert::same('voided', qa_value('SELECT status FROM receipts WHERE rent_record_id = ?', [$rentId]));
            Assert::same('voided', qa_value('SELECT status FROM receipts WHERE receipt_number = ?', [$before]));
            Assert::same(
                $before,
                qa_value('SELECT receipt_number FROM receipts WHERE rent_record_id = ?', [$rentId]),
                'the receipt number must never be renumbered'
            );
            Assert::same(1, (int) qa_value('SELECT COUNT(*) FROM receipts WHERE rent_record_id = ?', [$rentId]));

            $again = qa_functional_request($port, 'POST', '/api/rent.php', 'finance', [
                'json' => ['action' => 'reverse', 'id' => $rentId, 'reason' => 'Second attempt'],
            ]);
            Assert::status(409, $again);
        } finally {
            qa_delete('rent_payments', ['rent_record_id' => $rentId]);
            qa_delete('receipts', ['rent_record_id' => $rentId]);
            qa_delete('rent_records', ['legacy_id' => $rentId]);
        }
    });

    $reporter->test('Tenants cannot mark rent as paid themselves', function () use ($port): void {
        $month = currentPeriodKey() . '-01';
        $due = currentPeriodKey() . '-05';
        $ownRecord = qa_insert('rent_records', [
            'tenant_id' => 5, 'unit_id' => 1, 'month_for' => $month, 'due_date' => $due,
            'amount' => 5000, 'status' => 'Pending',
        ]);
        $otherRecord = qa_insert('rent_records', [
            'tenant_id' => 6, 'unit_id' => 3, 'month_for' => $month, 'due_date' => $due,
            'amount' => 7000, 'status' => 'Pending',
        ]);
        $ownId = (int) $ownRecord['id'];
        $otherId = (int) $otherRecord['id'];
        try {
            $own = qa_functional_request($port, 'POST', '/api/rent.php', 'tenant.a', ['json' => ['id' => $ownId, 'method' => 'Cash']]);
            Assert::status(403, $own);
            Assert::same('Pending', qa_value('SELECT status FROM rent_records WHERE id = ?', [$ownId]));

            $other = qa_functional_request($port, 'POST', '/api/rent.php', 'tenant.a', ['json' => ['id' => $otherId]]);
            Assert::status(403, $other);

            $maintenance = qa_functional_request($port, 'POST', '/api/rent.php', 'maintenance', ['json' => ['id' => $otherId]]);
            Assert::status(403, $maintenance);
        } finally {
            foreach ([$ownId, $otherId] as $rentId) {
                qa_delete('rent_records', ['legacy_id' => $rentId]);
            }
        }
    });

    // -----------------------------------------------------------------------
    $reporter->section('Functional — maintenance');

    $reporter->test('Landlords and tenants get the expected maintenance payload', function () use ($port): void {
        $landlord = qa_functional_request($port, 'GET', '/api/maintenance.php', 'landlord.a');
        Assert::status(200, $landlord);
        $body = qa_functional_json($landlord);
        Assert::ok(isset($body['tickets'], $body['staff']), 'landlord payload is missing tickets/staff');
        $ticketIds = qa_functional_ids($body['tickets']);
        Assert::ok(in_array(1, $ticketIds, true), 'seeded ticket is not visible to staff');
        $seededTicket = array_values(array_filter($body['tickets'], static function (array $ticket): bool {
            return (int) ($ticket['id'] ?? 0) === 1;
        }))[0] ?? [];
        Assert::same('A1', $seededTicket['unit_number'] ?? null, 'maintenance UI needs a flattened unit number');
        Assert::same('Prop A', $seededTicket['property_name'] ?? null, 'maintenance UI needs a flattened property name');
        $staffIds = qa_functional_ids($body['staff']);
        Assert::ok(in_array(7, $staffIds, true), 'internal maintenance technician is not assignable');

        $tenant = qa_functional_request($port, 'GET', '/api/maintenance.php', 'tenant.a');
        Assert::status(200, $tenant);
        $tenantBody = qa_functional_json($tenant);
        Assert::ok(isset($tenantBody['tickets']), 'tenant payload is missing tickets');
        foreach ($tenantBody['tickets'] as $ticket) {
            Assert::same(5, (int) $ticket['tenant_id'], 'tenant can see another tenant ticket');
        }
    });

    $reporter->test('Staff cannot create maintenance tickets with mismatched tenant and unit relationships', function () use ($port): void {
        $response = qa_functional_request($port, 'POST', '/api/maintenance.php', 'landlord.a', [
            'json' => [
                'unit_id' => 1,
                'tenant_id' => 6,
                'category' => 'Plumbing',
                'description' => 'QA mismatch check',
            ],
        ]);
        Assert::status(400, $response);
        Assert::same(0, (int) qa_value("SELECT COUNT(*) FROM maintenance WHERE description = 'QA mismatch check'"));
    });

    $reporter->test('Internal technician assignment is permission-gated', function () use ($port): void {
        $description = 'QA kitchen sink ' . qa_unique_suffix();
        $ticketId = 0;
        try {
        $created = qa_functional_request($port, 'POST', '/api/maintenance.php', 'tenant.a', [
            'json' => [
                'description' => '<b>' . $description . '</b>',
                'category' => 'Plumbing',
                'priority' => 'High',
                'photo' => 'data:image/png;base64,iVBORw0KGgo=',
            ],
        ]);
        Assert::status(200, $created);

        $ticket = qa_find_one('maintenance', ['description' => $description]);
        Assert::ok($ticket !== null, 'maintenance ticket was not stored');
        Assert::same(5, (int) $ticket['tenant_id']);
        Assert::same(1, (int) $ticket['unit_id']);
        Assert::notContains('<', $ticket['description'], 'markup was stored in the ticket description');
        $ticketId = (int) $ticket['legacy_id'];

        $empty = qa_functional_request($port, 'POST', '/api/maintenance.php', 'tenant.a', ['json' => ['description' => '<script></script>']]);
        Assert::status(400, $empty);

        // A tenant cannot assign a technician.
        $tenantAssign = qa_functional_request($port, 'POST', '/api/maintenance.php', 'tenant.a', [
            'json' => ['action' => 'assign_technician', 'ticket_id' => $ticketId, 'technician_id' => 7],
        ]);
        Assert::status(403, $tenantAssign);

        // A non-maintenance staff member cannot be assigned.
        $invalidTech = qa_functional_request($port, 'POST', '/api/maintenance.php', 'landlord.a', [
            'json' => ['action' => 'assign_technician', 'ticket_id' => $ticketId, 'technician_id' => 15],
        ]);
        Assert::status(400, $invalidTech);

        $assign = qa_functional_request($port, 'POST', '/api/maintenance.php', 'landlord.a', [
            'json' => ['action' => 'assign_technician', 'ticket_id' => $ticketId, 'technician_id' => 7, 'severity' => 'Emergency'],
        ]);
        Assert::status(200, $assign);
        $row = qa_query('SELECT * FROM maintenance WHERE id = ?', [$ticketId]);
        Assert::same('In Progress', $row[0]['status']);
        Assert::same(7, (int) $row[0]['technician_id']);
        Assert::same('Emergency', $row[0]['severity']);
        } finally {
            if ($ticketId > 0) {
                qa_delete('maintenance', ['legacy_id' => $ticketId]);
            }
        }
    });

    $reporter->test('Resolution requires an assigned technician and completion notes', function () use ($port): void {
        $suffix = qa_unique_suffix();
        $ticketIds = [];
        try {
            $ticket = qa_insert('maintenance', [
                'tenant_id' => 5,
                'unit_id' => 1,
                'description' => 'QA resolution ' . $suffix,
                'category' => 'Plumbing',
                'status' => 'In Progress',
                'technician_id' => null,
            ]);
            $ticketIds[] = (int) $ticket['id'];
            $foreignTicket = qa_insert('maintenance', [
                'tenant_id' => 6,
                'unit_id' => 3,
                'description' => 'QA company ticket ' . $suffix,
                'category' => 'Plumbing',
                'status' => 'Open',
                'technician_id' => null,
            ]);
            $ticketIds[] = (int) $foreignTicket['id'];
            $ticketId = $ticketIds[0];
            $foreignId = $ticketIds[1];

            $noTech = qa_functional_request($port, 'POST', '/api/maintenance.php', 'landlord.a', [
                'json' => ['action' => 'resolve', 'ticket_id' => $ticketId, 'completion_notes' => 'Fixed the tap'],
            ]);
            Assert::status(409, $noTech);

            $assign = qa_functional_request($port, 'POST', '/api/maintenance.php', 'landlord.a', [
                'json' => ['action' => 'assign_technician', 'ticket_id' => $ticketId, 'technician_id' => 7],
            ]);
            Assert::status(200, $assign);

            $noNotes = qa_functional_request($port, 'POST', '/api/maintenance.php', 'landlord.a', [
                'json' => ['action' => 'resolve', 'ticket_id' => $ticketId],
            ]);
            Assert::status(400, $noNotes);

            $resolve = qa_functional_request($port, 'POST', '/api/maintenance.php', 'landlord.a', [
                'json' => ['action' => 'resolve', 'ticket_id' => $ticketId, 'completion_notes' => 'Fixed the tap'],
            ]);
            Assert::status(200, $resolve);
            Assert::same('Resolved', qa_value('SELECT status FROM maintenance WHERE id = ?', [$ticketId]));
            Assert::same('Fixed the tap', qa_value('SELECT completion_notes FROM maintenance WHERE id = ?', [$ticketId]));
            Assert::ok(!empty(qa_value('SELECT resolved_at FROM maintenance WHERE id = ?', [$ticketId])), 'resolved_at must be recorded');

            $again = qa_functional_request($port, 'POST', '/api/maintenance.php', 'landlord.a', [
                'json' => ['action' => 'resolve', 'ticket_id' => $ticketId, 'completion_notes' => 'Again'],
            ]);
            Assert::status(409, $again);

            $foreign = qa_functional_request($port, 'POST', '/api/maintenance.php', 'landlord.b', [
                'json' => ['action' => 'assign_technician', 'ticket_id' => $foreignId, 'technician_id' => 7],
            ]);
            Assert::status(200, $foreign);
        } finally {
            foreach ($ticketIds as $ticketId) {
                qa_delete('maintenance', ['legacy_id' => $ticketId]);
            }
        }
    });

    $reporter->test('Self-registered tenants without a unit get a clear 400', function () use ($port): void {
        $tenant = qa_find_one('tenants', ['user_id' => 9]);
        $created = $tenant === null;
        if ($created) {
            $tenant = qa_insert('tenants', [
                'user_id' => 9,
                'name' => 'QA Self Tenant',
                'email' => 'tenant.self@qa.local',
                'unit_id' => null,
                'owner_id' => 2,
            ]);
        }
        $tenantId = (int) ($tenant['legacy_id'] ?? 0);
        try {
            $response = qa_functional_request($port, 'POST', '/api/maintenance.php', 'tenant.self', [
                'json' => ['description' => 'No unit yet'],
            ]);
            Assert::status(400, $response);
            Assert::contains('No unit has been assigned', $response['body']);
        } finally {
            if ($created && $tenantId > 0) {
                qa_delete('tenants', ['legacy_id' => $tenantId]);
            }
        }
    });

    $reporter->test('Maintenance technicians cannot assign tickets', function () use ($port): void {
        $suffix = qa_unique_suffix();
        $ticketIds = [];
        try {
            foreach ([
                ['assigned to me', 7],
                ['assigned elsewhere', 15],
                ['unassigned', null],
            ] as $fixture) {
                $ticket = qa_insert('maintenance', [
                    'tenant_id' => 5,
                    'unit_id' => 1,
                    'description' => 'QA technician ' . $suffix . ' ' . $fixture[0],
                    'category' => 'Plumbing',
                    'status' => 'In Progress',
                    'technician_id' => $fixture[1],
                ]);
                $ticketIds[] = (int) $ticket['id'];
            }

            $response = qa_functional_request($port, 'POST', '/api/maintenance.php', 'maintenance', [
                'json' => ['action' => 'assign_technician', 'ticket_id' => $ticketIds[0], 'technician_id' => 7],
            ]);
            Assert::status(403, $response, 'technicians must not be able to assign work orders');

            $queue = qa_functional_request($port, 'GET', '/api/maintenance.php', 'maintenance');
            Assert::status(200, $queue);
            $visibleIds = qa_functional_ids(qa_functional_json($queue)['tickets'] ?? []);
            Assert::ok(in_array($ticketIds[0], $visibleIds, true), 'technician cannot see their assigned ticket');
            Assert::ok(!in_array($ticketIds[1], $visibleIds, true), 'technician can see a ticket assigned to another technician');
            Assert::ok(!in_array($ticketIds[2], $visibleIds, true), 'technician can see an unassigned ticket');

            $resolveForeign = qa_functional_request($port, 'POST', '/api/maintenance.php', 'maintenance', [
                'json' => ['action' => 'resolve', 'ticket_id' => $ticketIds[1], 'completion_notes' => 'Not my assignment'],
            ]);
            Assert::status(403, $resolveForeign);
        } finally {
            foreach ($ticketIds as $ticketId) {
                qa_delete('maintenance', ['legacy_id' => $ticketId]);
            }
        }
    });

    // -----------------------------------------------------------------------
    $reporter->section('Functional — messaging');

    $reporter->test('Landlord inbox and thread use the company-wide register', function () use ($port): void {
        $inbox = qa_functional_request($port, 'GET', '/api/messages.php', 'landlord.a');
        Assert::status(200, $inbox);
        $body = qa_functional_json($inbox);
        Assert::ok(isset($body['inbox']), 'inbox key missing');
        $emails = array_column($body['inbox'], 'id');
        Assert::ok(in_array(5, array_map('intval', $emails), true), 'tenant A missing from inbox');

        $thread = qa_functional_request($port, 'GET', '/api/messages.php?tenant_id=5', 'landlord.a');
        Assert::status(200, $thread);
        $threadBody = qa_functional_json($thread);
        Assert::same(2, (int) ($threadBody['my_id'] ?? 0));
        Assert::same(5, (int) ($threadBody['other_id'] ?? 0));
        Assert::same(5, (int) ($threadBody['tenant_id'] ?? 0));

        $foreign = qa_functional_request($port, 'GET', '/api/messages.php?tenant_id=6', 'landlord.a');
        Assert::status(200, $foreign);
        $foreignBody = qa_functional_json($foreign);
        // Company staff can open any company tenant thread.
        Assert::same(6, (int) ($foreignBody['tenant_id'] ?? 0), 'company staff cannot open a company tenant thread');
        Assert::same(6, (int) ($foreignBody['other_id'] ?? 0));
    });

    $reporter->test('Landlords and tenants can exchange messages only inside their thread', function () use ($port): void {
        $suffix = qa_unique_suffix();
        $messages = [
            'Hello tenant ' . $suffix,
            'Hello landlord ' . $suffix,
            'Cross tenant ' . $suffix,
        ];
        try {
            $send = qa_functional_request($port, 'POST', '/api/messages.php', 'landlord.a', [
                'json' => ['tenant_id' => 5, 'receiver_id' => 5, 'message' => '<b>' . $messages[0] . '</b>'],
            ]);
            Assert::status(200, $send);
            $stored = qa_find_one('messages', ['message' => $messages[0], 'tenant_id' => 5]);
            Assert::ok($stored !== null, 'landlord message was not stored');
            Assert::ok(is_int($stored['legacy_id'] ?? null) && $stored['legacy_id'] > 0, 'new messages must have a positive integer legacy_id');

            $reply = qa_functional_request($port, 'POST', '/api/messages.php', 'tenant.a', [
                'json' => ['tenant_id' => 5, 'receiver_id' => 2, 'message' => $messages[1]],
            ]);
            Assert::status(200, $reply);

            $thread = qa_functional_request($port, 'GET', '/api/messages.php', 'tenant.a');
            Assert::status(200, $thread);
            $body = qa_functional_json($thread);
            $bodies = array_column($body['messages'] ?? [], 'message');
            Assert::ok(in_array($messages[0], $bodies, true), 'tenant cannot read the landlord message');
            Assert::ok(in_array($messages[1], $bodies, true), 'tenant cannot read its own reply');

            $spoofTenant = qa_functional_request($port, 'POST', '/api/messages.php', 'tenant.a', [
                'json' => ['tenant_id' => 6, 'receiver_id' => 2, 'message' => 'Spoof'],
            ]);
            Assert::status(403, $spoofTenant);

            $wrongReceiver = qa_functional_request($port, 'POST', '/api/messages.php', 'tenant.a', [
                'json' => ['tenant_id' => 5, 'receiver_id' => 1, 'message' => 'Wrong receiver'],
            ]);
            Assert::status(403, $wrongReceiver);

            $foreignThread = qa_functional_request($port, 'POST', '/api/messages.php', 'landlord.a', [
                'json' => ['tenant_id' => 6, 'receiver_id' => 6, 'message' => $messages[2]],
            ]);
            Assert::status(200, $foreignThread);

            $empty = qa_functional_request($port, 'POST', '/api/messages.php', 'tenant.a', [
                'json' => ['tenant_id' => 5, 'receiver_id' => 2, 'message' => '<script></script>'],
            ]);
            Assert::status(400, $empty);

            $maintenance = qa_functional_request($port, 'POST', '/api/messages.php', 'maintenance', [
                'json' => ['tenant_id' => 5, 'receiver_id' => 2, 'message' => 'Nope'],
            ]);
            Assert::status(403, $maintenance);
        } finally {
            foreach ($messages as $message) {
                qa_delete('messages', ['message' => $message]);
            }
        }
    });

    // -----------------------------------------------------------------------
    $reporter->section('Functional — expenses and dashboard');

    $reporter->test('Expenses use the company register, are validated and audited', function () use ($port): void {
        $suffix = qa_unique_suffix();
        $descriptions = ['QA repair ' . $suffix, 'QA foreign ' . $suffix, 'QA admin ' . $suffix];
        try {
            $list = qa_functional_request($port, 'GET', '/api/expenses.php', 'landlord.a');
            Assert::status(200, $list);
            $body = qa_functional_json($list);
            Assert::ok(isset($body['expenses'], $body['total_rent']), 'expense payload is incomplete');

            $created = qa_functional_request($port, 'POST', '/api/expenses.php', 'landlord.a', [
                'json' => ['property_id' => 1, 'category' => 'Plumbing', 'amount' => 999.5, 'expense_date' => date('Y-m-d'), 'description' => $descriptions[0]],
            ]);
            Assert::status(200, $created);
            $row = qa_find_one('expenses', ['description' => $descriptions[0]]);
            Assert::ok($row !== null, 'expense was not stored');
            Assert::same(2, (int) $row['owner_id']);
            Assert::same(1, (int) $row['property_id']);
            Assert::same('pending', $row['approval_status'], 'new expenses must start pending approval');

            $foreign = qa_functional_request($port, 'POST', '/api/expenses.php', 'landlord.a', [
                'json' => ['property_id' => 2, 'category' => 'X', 'amount' => 1, 'expense_date' => date('Y-m-d'), 'description' => $descriptions[1]],
            ]);
            Assert::status(200, $foreign);
            $foreignRow = qa_find_one('expenses', ['description' => $descriptions[1]]);
            Assert::ok($foreignRow !== null, 'company-wide expense was not stored');
            Assert::same(3, (int) $foreignRow['owner_id'], 'expense must be attributed to the property owner');

            $badDate = qa_functional_request($port, 'POST', '/api/expenses.php', 'landlord.a', [
                'json' => ['property_id' => 1, 'category' => 'X', 'amount' => 1, 'expense_date' => '2026-02-30'],
            ]);
            Assert::status(400, $badDate);

            $tenant = qa_functional_request($port, 'POST', '/api/expenses.php', 'tenant.a', [
                'json' => ['property_id' => 1, 'category' => 'X', 'amount' => 1, 'expense_date' => date('Y-m-d')],
            ]);
            Assert::status(403, $tenant);

            $admin = qa_functional_request($port, 'POST', '/api/expenses.php', 'superadmin', [
                'json' => ['property_id' => 2, 'category' => 'Admin', 'amount' => 10, 'expense_date' => date('Y-m-d'), 'description' => $descriptions[2]],
            ]);
            Assert::status(200, $admin);
            $adminRow = qa_find_one('expenses', ['description' => $descriptions[2]]);
            Assert::ok($adminRow !== null, 'admin expense was not stored');
            Assert::same(3, (int) $adminRow['owner_id'], 'admin expense must be attributed to the property owner');
        } finally {
            foreach ($descriptions as $description) {
                qa_delete('expenses', ['description' => $description]);
            }
        }
    });

    $reporter->test('Expenses require one-manager approval', function () use ($port): void {
        $suffix = qa_unique_suffix();
        $approvedDescription = 'QA approval ' . $suffix;
        $rejectedDescription = 'QA rejection ' . $suffix;
        $expenseId = 0;
        $pendingId = 0;
        try {
        $createdForApproval = qa_functional_request($port, 'POST', '/api/expenses.php', 'landlord.a', [
            'json' => ['property_id' => 1, 'category' => 'QA', 'amount' => 111, 'expense_date' => date('Y-m-d'), 'description' => $approvedDescription],
        ]);
        Assert::status(200, $createdForApproval);
        $approvalExpense = qa_find_one('expenses', ['description' => $approvedDescription]);
        Assert::ok($approvalExpense !== null, 'approval fixture was not created');
        $expenseId = (int) $approvalExpense['legacy_id'];

        // A property manager cannot approve.
        $denied = qa_functional_request($port, 'POST', '/api/expenses.php', 'landlord.a', [
            'json' => ['action' => 'approve', 'expense_id' => $expenseId],
        ]);
        Assert::status(403, $denied);

        // Finance approves.
        $approve = qa_functional_request($port, 'POST', '/api/expenses.php', 'finance', [
            'json' => ['action' => 'approve', 'expense_id' => $expenseId],
        ]);
        Assert::status(200, $approve);
        Assert::same('approved', qa_value('SELECT approval_status FROM expenses WHERE id = ?', [$expenseId]));
        Assert::same(15, (int) qa_value('SELECT approved_by FROM expenses WHERE id = ?', [$expenseId]));

        // Approving twice is rejected.
        $again = qa_functional_request($port, 'POST', '/api/expenses.php', 'finance', [
            'json' => ['action' => 'approve', 'expense_id' => $expenseId],
        ]);
        Assert::status(409, $again);

        // Rejection requires a reason.
        $created = qa_functional_request($port, 'POST', '/api/expenses.php', 'landlord.a', [
            'json' => ['property_id' => 1, 'category' => 'X', 'amount' => 5, 'expense_date' => date('Y-m-d'), 'description' => $rejectedDescription],
        ]);
        Assert::status(200, $created);
        $rejectedExpense = qa_find_one('expenses', ['description' => $rejectedDescription]);
        Assert::ok($rejectedExpense !== null, 'rejection fixture was not created');
        $pendingId = (int) $rejectedExpense['legacy_id'];

        $noReason = qa_functional_request($port, 'POST', '/api/expenses.php', 'finance', [
            'json' => ['action' => 'reject', 'expense_id' => $pendingId],
        ]);
        Assert::status(400, $noReason, 'rejection reason is required');

        $reject = qa_functional_request($port, 'POST', '/api/expenses.php', 'finance', [
            'json' => ['action' => 'reject', 'expense_id' => $pendingId, 'reason' => 'No supporting invoice'],
        ]);
        Assert::status(200, $reject);
        Assert::same('rejected', qa_value('SELECT approval_status FROM expenses WHERE id = ?', [$pendingId]));

        // An already-approved expense cannot be rejected.
        $rejectApproved = qa_functional_request($port, 'POST', '/api/expenses.php', 'finance', [
            'json' => ['action' => 'reject', 'expense_id' => $expenseId, 'reason' => 'Changed my mind'],
        ]);
        Assert::status(409, $rejectApproved);
        } finally {
            if ($expenseId > 0) {
                qa_delete('expenses', ['legacy_id' => $expenseId]);
            }
            if ($pendingId > 0) {
                qa_delete('expenses', ['legacy_id' => $pendingId]);
            }
        }
    });

    $reporter->test('Suppliers and budgets are permission-gated', function () use ($port): void {
        $suffix = qa_unique_suffix();
        $email = 'qa.' . $suffix . '@electric.local';
        $category = 'QA Maintenance ' . $suffix;
        try {
            $suppliers = qa_functional_request($port, 'GET', '/api/suppliers.php', 'landlord.a');
            Assert::status(200, $suppliers);
            $body = qa_functional_json($suppliers);
            Assert::ok(is_array($body) && count($body) >= 1, 'supplier list is empty');

            $created = qa_functional_request($port, 'POST', '/api/suppliers.php', 'landlord.a', [
                'json' => ['name' => 'QA Electric ' . $suffix, 'trade' => 'Electrical', 'phone' => '0766666666', 'email' => $email],
            ]);
            Assert::status(200, $created);

            $denied = qa_functional_request($port, 'POST', '/api/suppliers.php', 'tenant.a', [
                'json' => ['name' => 'Rogue'],
            ]);
            Assert::status(403, $denied);

            $budgets = qa_functional_request($port, 'GET', '/api/budgets.php', 'finance');
            Assert::status(200, $budgets);

            $budget = qa_functional_request($port, 'POST', '/api/budgets.php', 'finance', [
                'json' => [
                    'property_id' => 1,
                    'category' => $category,
                    'amount' => 20000,
                    'period_start' => date('Y-m-01'),
                    'period_end' => date('Y-m-t'),
                ],
            ]);
            Assert::status(200, $budget);
            Assert::same(1, qa_count('budgets', ['property_id' => 1, 'category' => $category]));

            $badBudget = qa_functional_request($port, 'POST', '/api/budgets.php', 'finance', [
                'json' => [
                    'property_id' => 1,
                    'category' => $category,
                    'amount' => 100,
                    'period_start' => date('Y-m-t'),
                    'period_end' => date('Y-m-01'),
                ],
            ]);
            Assert::status(400, $badBudget);
        } finally {
            qa_delete('suppliers', ['email' => $email]);
            qa_delete('budgets', ['property_id' => 1, 'category' => $category]);
        }
    });

    $reporter->test('Dashboard figures agree with the database', function () use ($port): void {
        $response = qa_functional_request($port, 'GET', '/api/dashboard.php', 'landlord.a');
        Assert::status(200, $response);
        $body = qa_functional_json($response);

        $properties = (int) qa_value('SELECT COUNT(*) FROM properties');
        $units = (int) qa_value('SELECT COUNT(*) FROM units');
        $occupied = (int) qa_value("SELECT COUNT(*) FROM units WHERE status = 'Occupied'");
        $vacant = (int) qa_value("SELECT COUNT(*) FROM units WHERE status = 'Vacant'");

        Assert::same($properties, (int) $body['total_properties']);
        Assert::same($units, (int) $body['total_units']);
        Assert::same($occupied, (int) $body['occupied']);
        Assert::same($vacant, (int) $body['vacant']);
        Assert::same(6, count($body['chart_data'] ?? []), 'chart must contain six months');
        foreach ($body['chart_data'] as $month) {
            Assert::ok(isset($month['month'], $month['income'], $month['expense']), 'chart row is incomplete');
        }
    });

    // -----------------------------------------------------------------------
    $reporter->section('Functional — tenant profile');

    $reporter->test('Tenant profile loads and updates with sanitized values', function () use ($port): void {
        $profile = qa_functional_request($port, 'GET', '/api/tenant_profile.php', 'tenant.a');
        Assert::status(200, $profile);
        $body = qa_functional_json($profile);
        Assert::same('tenant.a@qa.local', $body['login_email'] ?? null);

        $update = qa_functional_request($port, 'POST', '/api/tenant_profile.php', 'tenant.a', [
            'json' => [
                'phone' => '0777777777',
                'id_number' => '9001015009087',
                'occupants' => 3,
                'second_occupant_name' => '<script>alert(1)</script>Second Person',
                'vehicle_type' => 'Car',
                'vehicle_details' => 'Blue hatchback',
                'emergency_contact_name' => 'Emergency Contact',
                'emergency_contact_phone' => '0788888888',
                'emergency_relationship' => 'Sibling',
                'emergency_contact_email' => 'emergency@qa.local',
                'alt_email' => 'alt@qa.local',
            ],
        ]);
        Assert::status(200, $update);

        $row = qa_query('SELECT * FROM tenants WHERE user_id = 5');
        Assert::same('0777777777', $row[0]['phone']);
        Assert::same(3, (int) $row[0]['occupants']);
        Assert::same('alt@qa.local', $row[0]['alt_email']);
        Assert::notContains('<', $row[0]['second_occupant_name'], 'markup was stored in the profile');

        foreach ([
            ['occupants' => 0],
            ['alt_email' => 'not-an-email'],
            ['id_document' => 'javascript:alert(1)'],
        ] as $invalid) {
            $response = qa_functional_request($port, 'POST', '/api/tenant_profile.php', 'tenant.a', ['json' => $invalid]);
            Assert::status(400, $response);
        }

        $landlord = qa_functional_request($port, 'GET', '/api/tenant_profile.php', 'landlord.a');
        Assert::status(403, $landlord);
    });

    $reporter->test('Tenant data returns rent and maintenance history', function () use ($port): void {
        $response = qa_functional_request($port, 'GET', '/api/tenant_data.php', 'tenant.a');
        Assert::status(200, $response);
        $body = qa_functional_json($response);
        Assert::ok(isset($body['tenant'], $body['rent'], $body['maintenance']), 'tenant data payload is incomplete');
        Assert::same(5, (int) $body['tenant']['id']);
        Assert::ok(count($body['rent']) >= 2, 'rent history is incomplete');
        Assert::ok(count($body['maintenance']) >= 1, 'maintenance history is incomplete');
    });

    $reporter->test('Tenant data provisions a usable profile for unlinked tenants', function () use ($port): void {
        $response = qa_functional_request($port, 'GET', '/api/tenant_data.php', 'tenant.self');
        Assert::status(200, $response);
        $body = qa_functional_json($response);
        Assert::same(9, (int) $body['tenant']['user_id']);
        Assert::same(null, $body['tenant']['unit_id']);
        Assert::same([], $body['rent']);
    });

    $reporter->test('Tenant-only endpoints reject non-tenant roles', function () use ($port): void {
        $response = qa_functional_request($port, 'GET', '/api/tenant_data.php', 'landlord.a');
        $provisioned = (int) qa_value('SELECT COUNT(*) FROM tenants WHERE user_id = 2');
        Assert::same(
            403,
            $response['status'],
            'GET /tenant_data.php is tenant-only but returned ' . $response['status']
            . " for a landlord (tenant rows provisioned for user 2: {$provisioned})"
        );
    });

    // -----------------------------------------------------------------------
    $reporter->section('Functional — admin');

    $reporter->test('Login returns a distinct dashboard key for each staff role', function () use ($port): void {
        foreach ([
            'superadmin@qa.local' => 'control_center',
            'administrator@qa.local' => 'administrator',
            'landlord.a@qa.local' => 'property_manager',
            'finance@qa.local' => 'finance',
            'maintenance@qa.local' => 'maintenance',
        ] as $email => $dashboardKey) {
            $response = qa_login($port, $email);
            Assert::status(200, $response);
            $body = qa_functional_json($response, 'login dashboard for ' . $email);
            Assert::same($dashboardKey, $body['user']['dashboard_key'] ?? null);
        }
    });

    $reporter->test('Admin stats are superadmin-only and accurate', function () use ($port): void {
        $response = qa_functional_request($port, 'GET', '/api/admin/stats.php', 'superadmin');
        Assert::status(200, $response);
        $body = qa_functional_json($response);
        foreach (['total_staff', 'total_properties', 'total_units', 'total_rent_processed', 'recent_signups'] as $key) {
            Assert::ok(array_key_exists($key, $body), "admin stats missing {$key}");
        }
        Assert::same(
            (int) qa_value("SELECT COUNT(*) FROM users WHERE role <> 'tenant'"),
            (int) $body['total_staff']
        );
        Assert::same(
            (int) qa_value('SELECT COUNT(*) FROM properties'),
            (int) $body['total_properties']
        );
        foreach ($body['recent_signups'] as $signup) {
            Assert::ok(($signup['role'] ?? '') !== 'tenant', 'recent staff list includes a tenant');
        }

        $denied = qa_functional_request($port, 'GET', '/api/admin/stats.php', 'landlord.a');
        Assert::status(403, $denied);
    });

    $reporter->test('Staff management preserves role hierarchy and returns safe staff data', function () use ($port): void {
        $suffix = qa_unique_suffix();
        $email = 'staff.created.' . $suffix . '@qa.local';
        $superAdminEmail = 'staff.superadmin.' . $suffix . '@qa.local';
        $managerEmail = 'staff.manager.denied.' . $suffix . '@qa.local';

        try {
            $created = qa_functional_request($port, 'POST', '/api/staff.php', 'administrator', [
                'json' => [
                    'full_name' => 'Created Property Manager',
                    'email' => $email,
                    'password' => QA_PASSWORD,
                    'staff_role' => 'property_manager',
                ],
            ]);
            Assert::status(201, $created);

            $createdUser = qa_find_one('users', ['email' => $email]);
            Assert::same('landlord', $createdUser['role'] ?? null);
            Assert::same('property_manager', $createdUser['staff_role'] ?? null);
            Assert::same('staff', $createdUser['account_type'] ?? null);
            $createdUserId = (int) $createdUser['legacy_id'];

            $profileToken = qa_token($port, $email, QA_PASSWORD);
            $profile = qa_auth_request('GET', $port, '/api/auth/profile.php', $profileToken);
            Assert::status(200, $profile);
            $profileBody = qa_functional_json($profile);
            Assert::same($email, $profileBody['profile']['email'] ?? null);
            Assert::same('property_manager', $profileBody['profile']['role'] ?? null);
            foreach (['password_hash', 'token_version', 'mfa_secret', 'mfa_recovery_codes'] as $sensitiveField) {
                Assert::ok(!array_key_exists($sensitiveField, $profileBody['profile'] ?? []), "profile leaked {$sensitiveField}");
            }

            $profileUpdated = qa_auth_request('PATCH', $port, '/api/auth/profile.php', $profileToken, [
                'json' => ['full_name' => '<b>Updated QA Staff</b>', 'phone' => '+27123456789'],
            ]);
            Assert::status(200, $profileUpdated);
            $updatedProfile = qa_auth_request('GET', $port, '/api/auth/profile.php', $profileToken);
            Assert::status(200, $updatedProfile);
            $updatedProfileBody = qa_functional_json($updatedProfile)['profile'] ?? [];
            Assert::same('Updated QA Staff', $updatedProfileBody['full_name'] ?? null);
            Assert::same('+27123456789', $updatedProfileBody['phone'] ?? null);

            $profileRoleChange = qa_auth_request('PATCH', $port, '/api/auth/profile.php', $profileToken, [
                'json' => ['staff_role' => 'administrator'],
            ]);
            Assert::status(400, $profileRoleChange);

            $tenantProfile = qa_functional_request($port, 'GET', '/api/auth/profile.php', 'tenant.a');
            Assert::status(403, $tenantProfile);

            $listed = qa_functional_request($port, 'GET', '/api/staff.php', 'administrator');
            Assert::status(200, $listed);
            $staffRows = qa_functional_json($listed);
            Assert::ok(count($staffRows) > 0, 'staff list should not be empty');
            foreach ($staffRows as $staffRow) {
                Assert::ok(($staffRow['account_type'] ?? '') === 'staff', 'staff list included a tenant');
                foreach (['password_hash', 'mfa_secret', 'mfa_recovery_codes', 'token_version'] as $sensitiveField) {
                    Assert::ok(!array_key_exists($sensitiveField, $staffRow), "staff list leaked {$sensitiveField}");
                }
            }

            $duplicateEmail = qa_functional_request($port, 'PATCH', '/api/staff.php', 'administrator', [
                'json' => [
                    'id' => $createdUserId,
                    'email' => 'administrator@qa.local',
                ],
            ]);
            Assert::status(409, $duplicateEmail);

            $newPassword = 'NewTemp!2026';
            $passwordReset = qa_functional_request($port, 'PATCH', '/api/staff.php', 'administrator', [
                'json' => [
                    'id' => $createdUserId,
                    'password' => $newPassword,
                ],
            ]);
            Assert::status(200, $passwordReset);
            $oldToken = qa_auth_request('GET', $port, '/api/auth/profile.php', $profileToken);
            Assert::status(401, $oldToken);
            Assert::status(401, qa_login($port, $email, QA_PASSWORD));
            $newLogin = qa_login($port, $email, $newPassword);
            Assert::status(200, $newLogin);

            $createSuperAdmin = qa_functional_request($port, 'POST', '/api/staff.php', 'administrator', [
                'json' => [
                    'full_name' => 'Unauthorized Super Administrator',
                    'email' => $superAdminEmail,
                    'password' => QA_PASSWORD,
                    'staff_role' => 'super_administrator',
                ],
            ]);
            Assert::status(403, $createSuperAdmin);

            $promote = qa_functional_request($port, 'PATCH', '/api/staff.php', 'administrator', [
                'json' => [
                    'id' => $createdUserId,
                    'staffRole' => 'super_administrator',
                ],
            ]);
            Assert::status(403, $promote);

            $manageSuperAdmin = qa_functional_request($port, 'PATCH', '/api/staff.php', 'administrator', [
                'json' => ['id' => 1, 'staffRole' => 'property_manager'],
            ]);
            Assert::status(403, $manageSuperAdmin);

            $managerCreate = qa_functional_request($port, 'POST', '/api/staff.php', 'landlord.a', [
                'json' => [
                    'full_name' => 'Unauthorized Staff Member',
                    'email' => $managerEmail,
                    'password' => QA_PASSWORD,
                    'staff_role' => 'property_manager',
                ],
            ]);
            Assert::status(403, $managerCreate);
        } finally {
            foreach ([$email, $superAdminEmail, $managerEmail] as $cleanupEmail) {
                $row = qa_find_one('users', ['email' => $cleanupEmail]);
                if ($row !== null) {
                    $userId = (int) ($row['legacy_id'] ?? 0);
                    qa_delete('user_sessions', ['user_id' => $userId]);
                    qa_delete('users', ['legacy_id' => $userId]);
                    qa_delete('audit_logs', ['entity_type' => 'user', 'entity_id' => $userId]);
                }
            }
        }
    });

    $reporter->test('Superadmin can create landlords but weak or duplicate input is rejected', function () use ($port): void {
        $suffix = qa_unique_suffix();
        $email = 'created.' . $suffix . '@qa.local';
        try {
            $created = qa_functional_request($port, 'POST', '/api/admin/create_landlord.php', 'superadmin', [
                'json' => ['full_name' => 'Created Landlord', 'email' => $email, 'password' => QA_PASSWORD, 'phone' => '0799999999'],
            ]);
            Assert::status(201, $created);
            Assert::same('landlord', qa_value('SELECT role FROM users WHERE email = ?', [$email]));

            $login = qa_login($port, $email);
            Assert::status(200, $login);
            Assert::same('property_manager', qa_functional_json($login)['user']['role'] ?? null);

            $duplicate = qa_functional_request($port, 'POST', '/api/admin/create_landlord.php', 'superadmin', [
                'json' => ['full_name' => 'Created Landlord', 'email' => $email, 'password' => QA_PASSWORD],
            ]);
            Assert::status(400, $duplicate);

            $weak = qa_functional_request($port, 'POST', '/api/admin/create_landlord.php', 'superadmin', [
                'json' => ['full_name' => 'Weak Landlord', 'email' => 'weak.landlord@qa.local', 'password' => 'weak'],
            ]);
            Assert::status(400, $weak);

            $denied = qa_functional_request($port, 'POST', '/api/admin/create_landlord.php', 'landlord.a', [
                'json' => ['full_name' => 'Nope', 'email' => 'nope@qa.local', 'password' => QA_PASSWORD],
            ]);
            Assert::status(403, $denied);
        } finally {
            $user = qa_find_one('users', ['email' => $email]);
            if ($user !== null) {
                $userId = (int) ($user['legacy_id'] ?? 0);
                qa_delete('user_sessions', ['user_id' => $userId]);
                qa_delete('users', ['legacy_id' => $userId]);
            }
        }
    });

    $reporter->test('Subscription toggling validates the target and status', function () use ($port): void {
        $updated = qa_functional_request($port, 'POST', '/api/admin/toggle_sub.php', 'superadmin', [
            'json' => ['landlord_id' => 14, 'status' => 'SUSPENDED'],
        ]);
        Assert::status(200, $updated);
        Assert::same('suspended', qa_value('SELECT subscription_status FROM users WHERE id = 14'));

        $restored = qa_functional_request($port, 'POST', '/api/admin/toggle_sub.php', 'superadmin', [
            'json' => ['landlord_id' => 14, 'status' => 'active'],
        ]);
        Assert::status(200, $restored);

        $badStatus = qa_functional_request($port, 'POST', '/api/admin/toggle_sub.php', 'superadmin', [
            'json' => ['landlord_id' => 14, 'status' => 'vip'],
        ]);
        Assert::status(400, $badStatus);

        $notLandlord = qa_functional_request($port, 'POST', '/api/admin/toggle_sub.php', 'superadmin', [
            'json' => ['landlord_id' => 5, 'status' => 'expired'],
        ]);
        Assert::status(404, $notLandlord);
    });

    // -----------------------------------------------------------------------
    $reporter->section('Functional — logout, password lifecycle and cron');

    $reporter->test('Single-device logout deny-lists only that token', function () use ($port): void {
        $first = qa_token($port, 'logout.user@qa.local');
        $second = qa_token($port, 'logout.user@qa.local');

        $before = qa_http('GET', $port, '/api/properties.php', ['headers' => ['Authorization' => 'Bearer ' . $first]]);
        Assert::status(200, $before);

        $logout = qa_http('POST', $port, '/api/auth/logout.php', ['headers' => ['Authorization' => 'Bearer ' . $first]]);
        Assert::status(200, $logout);

        $revoked = qa_http('GET', $port, '/api/properties.php', ['headers' => ['Authorization' => 'Bearer ' . $first]]);
        Assert::status(401, $revoked);
        $other = qa_http('GET', $port, '/api/properties.php', ['headers' => ['Authorization' => 'Bearer ' . $second]]);
        Assert::status(200, $other, 'logout must not revoke other devices');

        $denied = qa_http('POST', $port, '/api/auth/logout.php');
        Assert::status(401, $denied);
    });

    $reporter->test('Logout-all invalidates every session for the account', function () use ($port): void {
        $token = qa_token($port, 'logout.user@qa.local');
        $logout = qa_http('POST', $port, '/api/auth/logout.php', [
            'headers' => ['Authorization' => 'Bearer ' . $token],
            'json' => ['all' => true],
        ]);
        Assert::status(200, $logout);
        Assert::contains('all devices', $logout['body']);

        $revoked = qa_http('GET', $port, '/api/properties.php', ['headers' => ['Authorization' => 'Bearer ' . $token]]);
        Assert::status(401, $revoked);

        $fresh = qa_token($port, 'logout.user@qa.local');
        $works = qa_http('GET', $port, '/api/properties.php', ['headers' => ['Authorization' => 'Bearer ' . $fresh]]);
        Assert::status(200, $works);
    });

    $reporter->test('Password change verifies the old password and invalidates old sessions', function () use ($port): void {
        $email = 'password.user@qa.local';
        qa_reset_password_fixture($email);
        try {
        $old = qa_token($port, $email);

        $missing = qa_http('POST', $port, '/api/auth/change_password.php', [
            'headers' => ['Authorization' => 'Bearer ' . $old],
            'json' => ['currentPassword' => QA_PASSWORD],
        ]);
        Assert::status(400, $missing);

        $wrong = qa_http('POST', $port, '/api/auth/change_password.php', [
            'headers' => ['Authorization' => 'Bearer ' . $old],
            'json' => ['currentPassword' => 'Nope!1234', 'newPassword' => 'NewQa1!2026'],
        ]);
        Assert::status(401, $wrong);

        $weak = qa_http('POST', $port, '/api/auth/change_password.php', [
            'headers' => ['Authorization' => 'Bearer ' . $old],
            'json' => ['currentPassword' => QA_PASSWORD, 'newPassword' => 'weak'],
        ]);
        Assert::status(400, $weak);

        $changed = qa_http('POST', $port, '/api/auth/change_password.php', [
            'headers' => ['Authorization' => 'Bearer ' . $old],
            'json' => ['currentPassword' => QA_PASSWORD, 'newPassword' => 'NewQa1!2026'],
        ]);
        Assert::status(200, $changed);
        $newToken = (string) (qa_functional_json($changed)['token'] ?? '');
        Assert::ok($newToken !== '', 'no replacement token returned');

        $oldNowInvalid = qa_http('GET', $port, '/api/properties.php', ['headers' => ['Authorization' => 'Bearer ' . $old]]);
        Assert::status(401, $oldNowInvalid);
        $newWorks = qa_http('GET', $port, '/api/properties.php', ['headers' => ['Authorization' => 'Bearer ' . $newToken]]);
        Assert::status(200, $newWorks);

        $loginNew = qa_login($port, $email, 'NewQa1!2026');
        Assert::status(200, $loginNew);
        $loginOld = qa_login($port, $email, QA_PASSWORD);
        Assert::status(401, $loginOld);
        } finally {
            qa_reset_password_fixture($email);
        }
    });

    $reporter->test('Forgot-password never reveals whether an account exists', function () use ($port): void {
        qa_reset_rate_limits();
        $existing = qa_http('POST', $port, '/api/auth/forgot_password.php', ['json' => ['email' => 'reset.user@qa.local']]);
        Assert::status(200, $existing);

        $unknown = qa_http('POST', $port, '/api/auth/forgot_password.php', ['json' => ['email' => 'ghost@qa.local']]);
        Assert::status(200, $unknown);
        Assert::same($existing['body'], $unknown['body']);

        $invalid = qa_http('POST', $port, '/api/auth/forgot_password.php', ['json' => ['email' => 'not-an-email']]);
        Assert::status(200, $invalid);
        Assert::same($existing['body'], $invalid['body']);

        Assert::same(1, (int) qa_value('SELECT COUNT(*) FROM password_resets WHERE email = ?', ['reset.user@qa.local']));
        $stored = (string) qa_value('SELECT token FROM password_resets WHERE email = ? LIMIT 1', ['reset.user@qa.local']);
        Assert::matches('/^[a-f0-9]{64}$/', $stored, 'reset token must be stored as a SHA-256 hash');
    });

    $reporter->test('Password reset is single-use, policy-checked and invalidates sessions', function () use ($port): void {
        $email = 'reset.user@qa.local';
        qa_reset_password_fixture($email);
        try {
        $oldToken = qa_token($port, $email);

        $token = bin2hex(random_bytes(32));
        qa_exec('DELETE FROM password_resets WHERE email = ?', [$email]);
        qa_exec('INSERT INTO password_resets (email, token, created_at) VALUES (?, ?, NOW())', [$email, hash('sha256', $token)]);

        $short = qa_http('POST', $port, '/api/auth/reset_password.php', ['json' => ['token' => 'short', 'password' => 'ResetQa!2026']]);
        Assert::status(400, $short);

        $bogus = qa_http('POST', $port, '/api/auth/reset_password.php', [
            'json' => ['token' => str_repeat('a', 64), 'password' => 'ResetQa!2026'],
        ]);
        Assert::status(400, $bogus);

        $weak = qa_http('POST', $port, '/api/auth/reset_password.php', ['json' => ['token' => $token, 'password' => 'weak']]);
        Assert::status(400, $weak);

        $reset = qa_http('POST', $port, '/api/auth/reset_password.php', ['json' => ['token' => $token, 'password' => 'ResetQa!2026']]);
        Assert::status(200, $reset);

        $oldSession = qa_http('GET', $port, '/api/properties.php', ['headers' => ['Authorization' => 'Bearer ' . $oldToken]]);
        Assert::status(401, $oldSession, 'reset must invalidate existing sessions');

        $login = qa_login($port, $email, 'ResetQa!2026');
        Assert::status(200, $login);

        $reuse = qa_http('POST', $port, '/api/auth/reset_password.php', ['json' => ['token' => $token, 'password' => 'Another!2026']]);
        Assert::status(400, $reuse);
        Assert::same(0, (int) qa_value('SELECT COUNT(*) FROM password_resets WHERE email = ?', [$email]));
        } finally {
            qa_delete('password_resets', ['email' => $email]);
            qa_reset_password_fixture($email);
        }
    });

    $reporter->test('Cron endpoint requires a header secret and cannot be triggered with the query string', function () use ($port): void {
        $anonymous = qa_http('GET', $port, '/api/cron/generate_invoices.php');
        Assert::status(403, $anonymous);
        Assert::contains('Unauthorized', $anonymous['body']);

        $wrong = qa_http('GET', $port, '/api/cron/generate_invoices.php', [
            'headers' => ['X-Cron-Secret' => 'wrong-secret'],
        ]);
        Assert::status(403, $wrong);

        $query = qa_http('GET', $port, '/api/cron/generate_invoices.php?key=' . QA_CRON_SECRET);
        Assert::status(403, $query, 'the legacy query secret must be disabled by default');

        $auditCountBefore = qa_count('audit_logs', ['action' => 'system.invoices.sent']);
        $accepted = qa_http('GET', $port, '/api/cron/generate_invoices.php', [
            'headers' => ['X-Cron-Secret' => QA_CRON_SECRET],
            'timeout' => 60,
        ]);
        Assert::status(200, $accepted);
        $body = qa_functional_json($accepted);
        Assert::same('Invoices sent', $body['message'] ?? null);
        Assert::ok(array_key_exists('count', $body) && array_key_exists('failed', $body), 'cron result is incomplete');
        Assert::same($auditCountBefore + 1, qa_count('audit_logs', ['action' => 'system.invoices.sent']));
    });

    // -----------------------------------------------------------------------
    $reporter->section('Functional — multi-factor authentication');

    $reporter->test('MFA setup requires the password and only activates after a valid code', function () use ($port): void {
        $email = 'mfa.landlord@qa.local';
        $login = qa_login($port, $email);
        Assert::status(200, $login);
        $loginBody = qa_functional_json($login);
        $token = (string) ($loginBody['token'] ?? '');
        Assert::ok($token !== '', 'MFA user could not log in before enrolment');

        $status = qa_http('GET', $port, '/api/auth/mfa_status.php', ['headers' => ['Authorization' => 'Bearer ' . $token]]);
        Assert::status(200, $status);
        Assert::false((bool) (qa_functional_json($status)['enabled'] ?? true));

        $wrong = qa_http('POST', $port, '/api/auth/mfa_setup.php', [
            'headers' => ['Authorization' => 'Bearer ' . $token],
            'json' => ['password' => 'WrongPassword!1'],
        ]);
        Assert::status(401, $wrong);

        $setup = qa_http('POST', $port, '/api/auth/mfa_setup.php', [
            'headers' => ['Authorization' => 'Bearer ' . $token],
            'json' => ['password' => QA_PASSWORD],
        ]);
        Assert::status(200, $setup);
        $setupBody = qa_functional_json($setup);
        $secret = (string) ($setupBody['secret'] ?? '');
        Assert::matches('/^[A-Z2-7]{32,}$/', $secret);
        Assert::contains('otpauth://totp/', (string) ($setupBody['otpauth_uri'] ?? ''));
        Assert::same($secret, qa_value('SELECT mfa_secret FROM users WHERE id = 10'));
        Assert::same(0, (int) qa_value('SELECT mfa_enabled FROM users WHERE id = 10'));

        $invalidCode = qa_http('POST', $port, '/api/auth/mfa_enable.php', [
            'headers' => ['Authorization' => 'Bearer ' . $token],
            'json' => ['code' => '12345'],
        ]);
        Assert::status(400, $invalidCode);

        $step = (int) floor(time() / MFA_PERIOD);
        $code = mfa_totp_at($secret, $step);
        $enable = qa_http('POST', $port, '/api/auth/mfa_enable.php', [
            'headers' => ['Authorization' => 'Bearer ' . $token],
            'json' => ['code' => $code],
        ]);
        Assert::status(200, $enable);
        $enableBody = qa_functional_json($enable);
        Assert::true((bool) ($enableBody['enabled'] ?? false));
        Assert::same(10, count($enableBody['recovery_codes'] ?? []));
        Assert::ok(!empty($enableBody['token']), 'MFA enable did not return a replacement token');
        Assert::same(1, (int) qa_value('SELECT mfa_enabled FROM users WHERE id = 10'));

        $GLOBALS['qa_functional_mfa'] = [
            'secret' => $secret,
            'code' => $code,
            'recovery' => $enableBody['recovery_codes'],
            'token' => $enableBody['token'],
        ];
    });

    $reporter->test('MFA login requires the second factor and refuses replay', function () use ($port): void {
        Assert::ok(isset($GLOBALS['qa_functional_mfa']['secret']), 'MFA setup did not complete');
        $secret = (string) $GLOBALS['qa_functional_mfa']['secret'];
        $recovery = $GLOBALS['qa_functional_mfa']['recovery'];

        // Reset the QA-only account's enrollment step so this test can use a fresh code.
        qa_update('users', ['legacy_id' => 10], ['mfa_last_step' => null]);

        $challenge = qa_login($port, 'mfa.landlord@qa.local');
        Assert::status(200, $challenge);
        $challengeBody = qa_functional_json($challenge);
        Assert::true((bool) ($challengeBody['mfa_required'] ?? false));
        Assert::ok(empty($challengeBody['token']), 'password-only login returned a full token');
        $challengeToken = (string) ($challengeBody['mfa_token'] ?? '');
        Assert::ok($challengeToken !== '', 'no MFA challenge token returned');

        $wrong = qa_http('POST', $port, '/api/auth/mfa_login.php', [
            'json' => ['mfa_token' => $challengeToken, 'code' => 'AAAAA-AAAAA'],
        ]);
        Assert::status(401, $wrong);

        $step = (int) floor(time() / MFA_PERIOD);
        $code = mfa_totp_at($secret, $step);
        $GLOBALS['qa_functional_mfa']['code'] = $code;

        $freshChallenge = qa_login($port, 'mfa.landlord@qa.local');
        $freshBody = qa_functional_json($freshChallenge);
        $freshToken = (string) ($freshBody['mfa_token'] ?? '');
        Assert::ok($freshToken !== '', 'no challenge token for the second attempt');

        $login = qa_http('POST', $port, '/api/auth/mfa_login.php', [
            'json' => ['mfa_token' => $freshToken, 'code' => $code],
        ]);
        Assert::status(200, $login);
        $accessToken = (string) (qa_functional_json($login)['token'] ?? '');
        Assert::ok($accessToken !== '', 'MFA login did not return an access token');

        $protected = qa_http('GET', $port, '/api/properties.php', ['headers' => ['Authorization' => 'Bearer ' . $accessToken]]);
        Assert::status(200, $protected);

        $reuseChallenge = qa_http('POST', $port, '/api/auth/mfa_login.php', [
            'json' => ['mfa_token' => $freshToken, 'code' => $code],
        ]);
        Assert::status(401, $reuseChallenge, 'a challenge token must be single-use');

        $nextChallenge = qa_functional_json(qa_login($port, 'mfa.landlord@qa.local'));
        $replay = qa_http('POST', $port, '/api/auth/mfa_login.php', [
            'json' => ['mfa_token' => (string) ($nextChallenge['mfa_token'] ?? ''), 'code' => $code],
        ]);
        Assert::status(401, $replay);
        Assert::contains('already been used', $replay['body']);

        Assert::ok(count($recovery) === 10, 'recovery codes were not returned');
    });

    $reporter->test('Recovery codes complete login exactly once', function () use ($port): void {
        Assert::ok(isset($GLOBALS['qa_functional_mfa']['recovery']), 'MFA setup did not complete');
        $code = (string) $GLOBALS['qa_functional_mfa']['recovery'][0];

        $challenge = qa_functional_json(qa_login($port, 'mfa.landlord@qa.local'));
        $login = qa_http('POST', $port, '/api/auth/mfa_login.php', [
            'json' => ['mfa_token' => (string) ($challenge['mfa_token'] ?? ''), 'code' => $code],
        ]);
        Assert::status(200, $login);
        Assert::ok(!empty(qa_functional_json($login)['token']), 'recovery login returned no token');

        $challenge2 = qa_functional_json(qa_login($port, 'mfa.landlord@qa.local'));
        $replay = qa_http('POST', $port, '/api/auth/mfa_login.php', [
            'json' => ['mfa_token' => (string) ($challenge2['mfa_token'] ?? ''), 'code' => $code],
        ]);
        Assert::status(401, $replay, 'recovery codes must be single-use');

        $remaining = json_decode((string) qa_value('SELECT mfa_recovery_codes FROM users WHERE id = 10'), true);
        Assert::same(9, is_array($remaining) ? count($remaining) : -1);
    });

    $reporter->test('MFA can be disabled with the password and a current recovery code', function () use ($port): void {
        Assert::ok(isset($GLOBALS['qa_functional_mfa']['recovery'][1]), 'no spare recovery code');
        $code = (string) $GLOBALS['qa_functional_mfa']['recovery'][1];
        // A password-only token is impossible while MFA is on, so sign in
        // through the challenge before testing the disable endpoint.
        $challenge = qa_functional_json(qa_login($port, 'mfa.landlord@qa.local'));
        $login = qa_http('POST', $port, '/api/auth/mfa_login.php', [
            'json' => ['mfa_token' => (string) ($challenge['mfa_token'] ?? ''), 'code' => $code],
        ]);
        Assert::status(200, $login);
        $token = (string) (qa_functional_json($login)['token'] ?? '');
        Assert::ok($token !== '', 'could not obtain an MFA session');

        $wrong = qa_http('POST', $port, '/api/auth/mfa_disable.php', [
            'headers' => ['Authorization' => 'Bearer ' . $token],
            'json' => ['password' => 'WrongPassword!1', 'code' => $code],
        ]);
        Assert::status(401, $wrong);

        $disableCode = (string) $GLOBALS['qa_functional_mfa']['recovery'][2];
        $disable = qa_http('POST', $port, '/api/auth/mfa_disable.php', [
            'headers' => ['Authorization' => 'Bearer ' . $token],
            'json' => ['password' => QA_PASSWORD, 'code' => $disableCode],
        ]);
        Assert::status(200, $disable);
        $disabled = qa_functional_json($disable);
        Assert::false((bool) ($disabled['enabled'] ?? true));
        Assert::ok(!empty($disabled['token']), 'disable did not return a replacement token');

        Assert::same(0, (int) qa_value('SELECT mfa_enabled FROM users WHERE id = 10'));
        Assert::same(null, qa_value('SELECT mfa_secret FROM users WHERE id = 10'));

        $passwordOnly = qa_login($port, 'mfa.landlord@qa.local');
        Assert::status(200, $passwordOnly);
        $body = qa_functional_json($passwordOnly);
        Assert::ok(!empty($body['token']), 'password-only login failed after disabling MFA');
        Assert::ok(empty($body['mfa_required']), 'MFA is still required after disabling');

        $status = qa_http('GET', $port, '/api/auth/mfa_status.php', [
            'headers' => ['Authorization' => 'Bearer ' . $disabled['token']],
        ]);
        Assert::status(200, $status);
        Assert::false((bool) (qa_functional_json($status)['enabled'] ?? true));
    });

    $reporter->section('Functional — Phase 1 QR onboarding and applications');

    $reporter->test('Phase 1: QR onboarding issues a single-use unit application', function () use ($port, $tokens): void {
        qa_reset_rate_limits();
        $suffix = bin2hex(random_bytes(4));
        $applicantEmail = 'qa.phase1.' . $suffix . '@qa.local';
        $applicantPassword = 'Phase1!A';
        $propertyId = 0;
        $buildingId = 0;
        $unitId = 0;
        $applicationId = 0;
        $tenantId = 0;
        $leaseId = 0;
        $managerToken = $tokens['landlord.a'];

        try {
            $property = qa_auth_request('POST', $port, '/api/properties.php', $managerToken, [
                'json' => ['name' => 'QA Phase1 ' . $suffix, 'address' => '1 QA Phase1', 'property_type' => 'House'],
            ]);
            Assert::status(201, $property);
            $propertyId = (int) ($property['json']['id'] ?? 0);
            Assert::same(2, (int) qa_value('SELECT landlord_id FROM properties WHERE id = ?', [$propertyId]));

            $building = qa_auth_request('POST', $port, '/api/buildings.php', $managerToken, [
                'json' => ['property_id' => $propertyId, 'name' => 'Block ' . $suffix],
            ]);
            Assert::status(201, $building);
            $buildingId = (int) ($building['json']['id'] ?? 0);

            $unit = qa_auth_request('POST', $port, '/api/units.php', $managerToken, [
                'json' => [
                    'property_id' => $propertyId,
                    'building_id' => $buildingId,
                    'unit_number' => 'P1-' . $suffix,
                    'size_dimensions' => '3x3m (1 Room)',
                    'monthly_rent' => 4200,
                    'status' => 'Vacant',
                    'prepaid_meter_number' => 'METER-' . $suffix,
                ],
            ]);
            Assert::status(201, $unit);
            $unitId = (int) ($unit['json']['id'] ?? 0);

            // Finance has no QR-management permission.
            $denied = qa_auth_request('POST', $port, '/api/qr_tokens.php', $tokens['finance'], [
                'json' => ['unit_id' => $unitId],
            ]);
            Assert::status(403, $denied);

            $qr = qa_auth_request('POST', $port, '/api/qr_tokens.php', $managerToken, [
                'json' => ['unit_id' => $unitId, 'expires_in_days' => 7],
            ]);
            Assert::status(201, $qr);
            $rawToken = (string) ($qr['json']['token'] ?? '');
            Assert::ok((bool) preg_match('/^[a-f0-9]{64}$/', $rawToken), 'raw token is not 64 hex chars');
            Assert::contains('/apply/', (string) ($qr['json']['url'] ?? ''));
            Assert::same(1, (int) qa_value('SELECT COUNT(*) FROM onboarding_tokens WHERE unit_id = ? AND token_hash = ?', [$unitId, hash('sha256', $rawToken)]));

            $lookup = qa_http('GET', $port, '/api/public/onboarding.php?token=' . $rawToken);
            Assert::status(200, $lookup);
            Assert::same('P1-' . $suffix, $lookup['json']['unit_number'] ?? null);
            Assert::same(null, $lookup['json']['unit_id'] ?? null, 'public lookup leaked an internal unit id');

            $submit = qa_http('POST', $port, '/api/public/onboarding.php', [
                'json' => [
                    'token' => $rawToken,
                    'full_name' => 'QA Phase1 Applicant',
                    'email' => $applicantEmail,
                    'phone' => '0712345678',
                    'password' => $applicantPassword,
                    'occupants' => 1,
                    'documents' => [
                        ['type' => 'id_document', 'url' => 'https://res.cloudinary.com/demo/image/upload/sample.jpg'],
                    ],
                ],
            ]);
            Assert::status(201, $submit);
            Assert::ok(isset($submit['json']['reference']), 'application reference missing');
            $applicationId = (int) qa_value('SELECT id FROM tenant_applications WHERE email = ? ORDER BY id DESC LIMIT 1', [$applicantEmail]);
            Assert::ok($applicationId > 0, 'application row was not created');

            $reuse = qa_http('GET', $port, '/api/public/onboarding.php?token=' . $rawToken);
            Assert::status(404, $reuse, 'QR token was reusable after an application');

            $list = qa_auth_request('GET', $port, '/api/applications.php', $managerToken);
            Assert::status(200, $list);
            Assert::same(1, count((array) ($list['json'][0]['documents'] ?? [])));

            $financeList = qa_auth_request('GET', $port, '/api/applications.php', $tokens['finance']);
            Assert::status(403, $financeList);

            $review = qa_auth_request('POST', $port, '/api/applications.php', $managerToken, [
                'json' => ['id' => $applicationId, 'action' => 'review'],
            ]);
            Assert::status(200, $review);

            $approve = qa_auth_request('POST', $port, '/api/applications.php', $managerToken, [
                'json' => [
                    'id' => $applicationId,
                    'action' => 'approve',
                    'lease_start' => date('Y-m-d'),
                    'lease_end' => date('Y-m-d', strtotime('+6 months')),
                    'deposit' => 4200,
                    'monthly_rent' => 4200,
                ],
            ]);
            Assert::status(200, $approve);
            $tenantId = (int) (qa_functional_json($approve)['tenant_id'] ?? 0);
            Assert::ok($tenantId > 0, 'approval did not create a tenant');

            Assert::same('Occupied', qa_value('SELECT status FROM units WHERE id = ?', [$unitId]));
            Assert::same('approved', qa_value('SELECT status FROM tenant_applications WHERE id = ?', [$applicationId]));
            Assert::same(1, (int) qa_value('SELECT COUNT(*) FROM rent_records WHERE unit_id = ?', [$unitId]));

            $tenantLogin = qa_login($port, $applicantEmail, $applicantPassword);
            Assert::status(200, $tenantLogin);
            $tenantToken = (string) ($tenantLogin['json']['token'] ?? '');

            $tenantData = qa_http('GET', $port, '/api/tenant_data.php', [
                'headers' => ['Authorization' => 'Bearer ' . $tenantToken],
            ]);
            Assert::status(200, $tenantData);
            Assert::same('METER-' . $suffix, $tenantData['json']['tenant']['prepaid_meter_number'] ?? null);

            $tenantApplications = qa_http('GET', $port, '/api/applications.php', [
                'headers' => ['Authorization' => 'Bearer ' . $tenantToken],
            ]);
            Assert::status(403, $tenantApplications);

            $leaseId = (int) qa_value('SELECT id FROM leases WHERE tenant_id = ?', [$tenantId]);
            Assert::ok($leaseId > 0, 'application approval did not create a draft lease');

            $prematureSign = qa_http('POST', $port, '/api/tenant_lease.php', [
                'headers' => ['Authorization' => 'Bearer ' . $tenantToken],
                'json' => [
                    'action' => 'sign',
                    'lease_id' => $leaseId,
                    'accept_terms' => true,
                    'acceptance_hash' => $tenantData['json']['lease']['acceptance_hash'] ?? '',
                    'signer_name' => 'QA Phase1 Applicant',
                ],
            ]);
            Assert::status(409, $prematureSign, 'tenant signed before management attached a document');

            // This QA placeholder is not legal contract text; it verifies the
            // document/version review and electronic acknowledgement workflow.
            $document = qa_auth_request('POST', $port, '/api/leases.php', $managerToken, [
                'json' => [
                    'action' => 'update',
                    'id' => $leaseId,
                    'document_url' => 'https://res.cloudinary.com/demo/image/upload/sample.jpg',
                ],
            ]);
            Assert::status(200, $document);

            $tenantData = qa_http('GET', $port, '/api/tenant_data.php', [
                'headers' => ['Authorization' => 'Bearer ' . $tenantToken],
            ]);
            Assert::status(200, $tenantData);
            $acceptanceHash = (string) ($tenantData['json']['lease']['acceptance_hash'] ?? '');
            Assert::ok($acceptanceHash !== '', 'tenant lease response did not include its acceptance hash');

            $staffSign = qa_http('POST', $port, '/api/tenant_lease.php', [
                'headers' => ['Authorization' => 'Bearer ' . $managerToken],
                'json' => [
                    'action' => 'sign',
                    'lease_id' => $leaseId,
                    'accept_terms' => true,
                    'acceptance_hash' => $acceptanceHash,
                    'signer_name' => 'QA Phase1 Applicant',
                ],
            ]);
            Assert::status(403, $staffSign, 'staff account used the tenant-only signature route');

            $noConsent = qa_http('POST', $port, '/api/tenant_lease.php', [
                'headers' => ['Authorization' => 'Bearer ' . $tenantToken],
                'json' => [
                    'action' => 'sign',
                    'lease_id' => $leaseId,
                    'accept_terms' => false,
                    'acceptance_hash' => $acceptanceHash,
                    'signer_name' => 'QA Phase1 Applicant',
                ],
            ]);
            Assert::status(400, $noConsent, 'tenant signature was accepted without explicit consent');

            $wrongSigner = qa_http('POST', $port, '/api/tenant_lease.php', [
                'headers' => ['Authorization' => 'Bearer ' . $tenantToken],
                'json' => [
                    'action' => 'sign',
                    'lease_id' => $leaseId,
                    'accept_terms' => true,
                    'acceptance_hash' => $acceptanceHash,
                    'signer_name' => 'Different Person',
                ],
            ]);
            Assert::status(400, $wrongSigner, 'tenant signature accepted a name unrelated to the tenant profile');

            $changeTerms = qa_auth_request('POST', $port, '/api/leases.php', $managerToken, [
                'json' => ['action' => 'update', 'id' => $leaseId, 'monthly_rent' => 4300],
            ]);
            Assert::status(200, $changeTerms);
            $staleSign = qa_http('POST', $port, '/api/tenant_lease.php', [
                'headers' => ['Authorization' => 'Bearer ' . $tenantToken],
                'json' => [
                    'action' => 'sign',
                    'lease_id' => $leaseId,
                    'accept_terms' => true,
                    'acceptance_hash' => $acceptanceHash,
                    'signer_name' => 'QA Phase1 Applicant',
                ],
            ]);
            Assert::status(409, $staleSign, 'tenant signature accepted a stale lease version');
            $restoreTerms = qa_auth_request('POST', $port, '/api/leases.php', $managerToken, [
                'json' => ['action' => 'update', 'id' => $leaseId, 'monthly_rent' => 4200],
            ]);
            Assert::status(200, $restoreTerms);

            $tenantData = qa_http('GET', $port, '/api/tenant_data.php', [
                'headers' => ['Authorization' => 'Bearer ' . $tenantToken],
            ]);
            Assert::status(200, $tenantData);
            $acceptanceHash = (string) ($tenantData['json']['lease']['acceptance_hash'] ?? '');
            $tenantSign = qa_http('POST', $port, '/api/tenant_lease.php', [
                'headers' => ['Authorization' => 'Bearer ' . $tenantToken],
                'json' => [
                    'action' => 'sign',
                    'lease_id' => $leaseId,
                    'accept_terms' => true,
                    'acceptance_hash' => $acceptanceHash,
                    'signer_name' => 'QA Phase1 Applicant',
                ],
            ]);
            Assert::status(201, $tenantSign);
            Assert::same('electronic', qa_value('SELECT method FROM lease_signatures WHERE lease_id = ? AND party = ?', [$leaseId, 'tenant']));
            Assert::same('https://res.cloudinary.com/demo/image/upload/sample.jpg', qa_value('SELECT document_url FROM lease_signatures WHERE lease_id = ? AND party = ?', [$leaseId, 'tenant']));

            $duplicateSign = qa_http('POST', $port, '/api/tenant_lease.php', [
                'headers' => ['Authorization' => 'Bearer ' . $tenantToken],
                'json' => [
                    'action' => 'sign',
                    'lease_id' => $leaseId,
                    'accept_terms' => true,
                    'acceptance_hash' => $acceptanceHash,
                    'signer_name' => 'QA Phase1 Applicant',
                ],
            ]);
            Assert::status(409, $duplicateSign, 'tenant signature was replayable');

            $overwriteTenantSign = qa_auth_request('POST', $port, '/api/leases.php', $managerToken, [
                'json' => [
                    'action' => 'sign',
                    'id' => $leaseId,
                    'party' => 'tenant',
                    'signer_name' => 'Manager attempting overwrite',
                    'method' => 'in_person',
                ],
            ]);
            Assert::status(409, $overwriteTenantSign, 'management overwrote the tenant acknowledgement');

            $editSignedLease = qa_auth_request('POST', $port, '/api/leases.php', $managerToken, [
                'json' => ['action' => 'update', 'id' => $leaseId, 'title' => 'Changed after tenant signature'],
            ]);
            Assert::status(409, $editSignedLease, 'management changed a lease after tenant signature');

            $landlordSign = qa_auth_request('POST', $port, '/api/leases.php', $managerToken, [
                'json' => [
                    'action' => 'sign',
                    'id' => $leaseId,
                    'party' => 'landlord',
                    'signer_name' => 'QA Landlord A',
                    'method' => 'electronic',
                ],
            ]);
            Assert::status(200, $landlordSign);
            Assert::same(2, (int) qa_value('SELECT COUNT(*) FROM lease_signatures WHERE lease_id = ?', [$leaseId]));

            $activate = qa_auth_request('POST', $port, '/api/leases.php', $managerToken, [
                'json' => ['action' => 'activate', 'id' => $leaseId],
            ]);
            Assert::status(200, $activate);
            $moveIn = qa_auth_request('POST', $port, '/api/tenancies.php', $managerToken, [
                'json' => ['id' => $tenantId, 'action' => 'move_in', 'move_in_date' => date('Y-m-d')],
            ]);
            Assert::status(200, $moveIn);
            Assert::same('active', qa_value('SELECT status FROM leases WHERE id = ?', [$leaseId]));
            Assert::same('active', qa_value('SELECT status FROM tenants WHERE id = ?', [$tenantId]));
            Assert::same('Occupied', qa_value('SELECT status FROM units WHERE id = ?', [$unitId]));
            Assert::same(date('Y-m-d'), qa_value('SELECT move_in_date FROM tenants WHERE id = ?', [$tenantId]));

            $tenantAfterMoveIn = qa_http('GET', $port, '/api/tenant_data.php', [
                'headers' => ['Authorization' => 'Bearer ' . $tenantToken],
            ]);
            Assert::status(200, $tenantAfterMoveIn);
            Assert::same('active', $tenantAfterMoveIn['json']['lease']['status'] ?? null);
            $tenantSignature = null;
            foreach ((array) ($tenantAfterMoveIn['json']['lease']['signatures'] ?? []) as $signature) {
                if (($signature['party'] ?? null) === 'tenant') {
                    $tenantSignature = $signature;
                    break;
                }
            }
            Assert::ok(is_array($tenantSignature), 'tenant signature is missing from the tenant lease payload');
            Assert::same(1, (int) ($tenantSignature['lease_version'] ?? 0));

            $foreignSign = qa_http('POST', $port, '/api/tenant_lease.php', [
                'headers' => ['Authorization' => 'Bearer ' . $tokens['tenant.a']],
                'json' => [
                    'action' => 'sign',
                    'lease_id' => $leaseId,
                    'accept_terms' => true,
                    'acceptance_hash' => $acceptanceHash,
                    'signer_name' => 'QA Tenant A',
                ],
            ]);
            Assert::status(404, $foreignSign, 'another tenant could sign this lease');
        } finally {
            if ($applicationId > 0) {
                qa_exec('DELETE FROM application_documents WHERE application_id = ?', [$applicationId]);
                qa_exec('DELETE FROM tenant_applications WHERE id = ?', [$applicationId]);
            }
            if ($unitId > 0) {
                qa_exec('DELETE FROM tenant_applications WHERE unit_id = ?', [$unitId]);
                qa_exec('DELETE FROM rent_records WHERE unit_id = ?', [$unitId]);
                if ($tenantId < 1) {
                    $tenantId = (int) qa_value('SELECT id FROM tenants WHERE email = ?', [$applicantEmail]);
                }
                if ($tenantId > 0) {
                    qa_exec('DELETE FROM lease_signatures WHERE lease_id IN (SELECT id FROM leases WHERE tenant_id = ?)', [$tenantId]);
                    qa_exec('DELETE FROM leases WHERE tenant_id = ?', [$tenantId]);
                    qa_exec('DELETE FROM rent_records WHERE tenant_id = ?', [$tenantId]);
                }
                qa_exec('DELETE FROM tenants WHERE unit_id = ?', [$unitId]);
                qa_exec('DELETE FROM qr_tokens WHERE unit_id = ?', [$unitId]);
                qa_exec('DELETE FROM onboarding_tokens WHERE unit_id = ?', [$unitId]);
                qa_exec('DELETE FROM units WHERE id = ?', [$unitId]);
            }
            if ($buildingId > 0) {
                qa_exec('DELETE FROM buildings WHERE id = ?', [$buildingId]);
            }
            if ($propertyId > 0) {
                qa_exec('DELETE FROM properties WHERE id = ?', [$propertyId]);
            }
            qa_exec('DELETE FROM users WHERE email = ?', [$applicantEmail]);
            qa_reset_rate_limits();
        }
    });

    $reporter->test('Phase 2: lease versions, deposits and tenancy lifecycle', function () use ($port, $tokens): void {
        qa_reset_rate_limits();
        $suffix = bin2hex(random_bytes(4));
        $tenantEmail = 'qa.phase2.' . $suffix . '@qa.local';
        $tenantPassword = 'Phase2!A';
        $tenantId = 0;
        $leaseId = 0;
        $propertyId = 0;
        $unitId = 0;

        try {
            $property = qa_auth_request('POST', $port, '/api/properties.php', $tokens['superadmin'], [
                'json' => [
                    'name' => 'QA Phase2 ' . $suffix,
                    'address' => '2 QA Phase2',
                    'property_type' => 'House',
                ],
            ]);
            Assert::status(201, $property);
            $propertyId = (int) (qa_functional_json($property)['id'] ?? 0);

            $unit = qa_auth_request('POST', $port, '/api/units.php', $tokens['superadmin'], [
                'json' => [
                    'property_id' => $propertyId,
                    'unit_number' => 'P2-' . $suffix,
                    'size_dimensions' => '40sqm',
                    'monthly_rent' => 5000,
                    'status' => 'Vacant',
                ],
            ]);
            Assert::status(201, $unit);
            $unitId = (int) (qa_functional_json($unit)['id'] ?? 0);

            $create = qa_auth_request('POST', $port, '/api/tenants.php', $tokens['superadmin'], [
                'json' => [
                    'unit_id' => $unitId,
                    'name' => 'QA Phase2 Tenant',
                    'phone' => '0712345679',
                    'email' => $tenantEmail,
                    'password' => $tenantPassword,
                    'lease_start' => date('Y-m-d'),
                    'lease_end' => date('Y-m-d', strtotime('+12 months')),
                    'deposit' => 5000,
                    'monthly_rent' => 5000,
                ],
            ]);
            Assert::status(200, $create);

            $tenantId = (int) qa_value('SELECT id FROM tenants WHERE email = ?', [$tenantEmail]);
            Assert::ok($tenantId > 0, 'tenant was not created');
            $leaseId = (int) qa_value('SELECT id FROM leases WHERE tenant_id = ?', [$tenantId]);
            Assert::ok($leaseId > 0, 'onboarding did not create a draft lease');
            Assert::same(1, (int) qa_value('SELECT version FROM leases WHERE id = ?', [$leaseId]));
            Assert::same('draft', qa_value('SELECT status FROM leases WHERE id = ?', [$leaseId]));

            $tenancies = qa_auth_request('GET', $port, '/api/tenancies.php', $tokens['superadmin']);
            Assert::status(200, $tenancies);
            $tenancyRows = qa_functional_json($tenancies);
            $tenantTenancy = null;
            foreach ($tenancyRows as $tenancyRow) {
                if ((int) ($tenancyRow['id'] ?? 0) === $tenantId) {
                    $tenantTenancy = $tenancyRow;
                    break;
                }
            }
            Assert::ok(is_array($tenantTenancy), 'tenancy GET must return the tenant-centric row expected by the UI');
            Assert::same($unitId, (int) ($tenantTenancy['unit_id'] ?? 0));
            Assert::same($leaseId, (int) ($tenantTenancy['current_lease']['id'] ?? 0));
            Assert::same(1, (int) ($tenantTenancy['current_lease']['version'] ?? 0));
            Assert::true(isset($tenantTenancy['deposit_summary']), 'tenancy row is missing its deposit summary');

            // Finance can read leases but cannot manage them.
            $financeList = qa_auth_request('GET', $port, '/api/leases.php', $tokens['finance']);
            Assert::status(200, $financeList);
            $financeCreate = qa_auth_request('POST', $port, '/api/leases.php', $tokens['finance'], [
                'json' => ['action' => 'create', 'tenant_id' => $tenantId],
            ]);
            Assert::status(403, $financeCreate);

            $document = qa_auth_request('POST', $port, '/api/leases.php', $tokens['superadmin'], [
                'json' => [
                    'action' => 'update',
                    'id' => $leaseId,
                    'document_url' => 'https://res.cloudinary.com/demo/image/upload/sample.jpg',
                    'template_reference' => 'Management-approved lease',
                ],
            ]);
            Assert::status(200, $document);

            foreach (['tenant', 'landlord'] as $party) {
                $sign = qa_auth_request('POST', $port, '/api/leases.php', $tokens['superadmin'], [
                    'json' => [
                        'action' => 'sign',
                        'id' => $leaseId,
                        'party' => $party,
                        'signer_name' => 'QA Signer',
                        'method' => 'in_person',
                    ],
                ]);
                Assert::status(200, $sign);
            }
            Assert::same(2, (int) qa_value('SELECT COUNT(*) FROM lease_signatures WHERE lease_id = ?', [$leaseId]));

            $activate = qa_auth_request('POST', $port, '/api/leases.php', $tokens['superadmin'], [
                'json' => ['action' => 'activate', 'id' => $leaseId],
            ]);
            Assert::status(200, $activate);
            Assert::same('active', qa_value('SELECT status FROM leases WHERE id = ?', [$leaseId]));
            Assert::same('Occupied', qa_value('SELECT status FROM units WHERE id = ?', [$unitId]));

            // Deposits: received, deduction, and an over-refund guard.
            $received = qa_auth_request('POST', $port, '/api/deposits.php', $tokens['finance'], [
                'json' => ['tenant_id' => $tenantId, 'type' => 'received', 'amount' => 5000, 'method' => 'eft', 'reference' => 'QA-EFT'],
            ]);
            Assert::status(201, $received);
            $depositLedger = qa_auth_request('GET', $port, '/api/deposits.php?tenant_id=' . $tenantId, $tokens['finance']);
            Assert::status(200, $depositLedger);
            Assert::same(1, count((array) (qa_functional_json($depositLedger)['transactions'] ?? [])));
            Assert::same(5000.0, (float) (qa_functional_json($depositLedger)['summary']['balance'] ?? 0));
            Assert::same(5000.0, (float) (qa_functional_json($received)['summary']['balance'] ?? 0));
            $deduction = qa_auth_request('POST', $port, '/api/deposits.php', $tokens['finance'], [
                'json' => ['tenant_id' => $tenantId, 'type' => 'deduction', 'amount' => 400, 'notes' => 'QA cleaning'],
            ]);
            Assert::status(201, $deduction);
            Assert::same(4600.0, (float) (qa_functional_json($deduction)['summary']['balance'] ?? 0));

            $overRefund = qa_auth_request('POST', $port, '/api/deposits.php', $tokens['finance'], [
                'json' => ['tenant_id' => $tenantId, 'type' => 'refund', 'amount' => 99999],
            ]);
            Assert::status(409, $overRefund);

            $ledger = qa_auth_request('GET', $port, '/api/deposits.php?tenant_id=' . $tenantId, $tokens['finance']);
            Assert::status(200, $ledger);
            Assert::same(2, count((array) (qa_functional_json($ledger)['transactions'] ?? [])));

            // Inspections with a photo, then completion.
            $inspection = qa_auth_request('POST', $port, '/api/inspections.php', $tokens['superadmin'], [
                'json' => [
                    'tenant_id' => $tenantId,
                    'unit_id' => $unitId,
                    'type' => 'move_in',
                    'inspected_at' => date('Y-m-d'),
                    'notes' => 'QA inspection',
                    'photos' => [['url' => 'https://res.cloudinary.com/demo/image/upload/sample.jpg', 'caption' => 'QA']],
                ],
            ]);
            Assert::status(201, $inspection);
            $inspectionId = (int) (qa_functional_json($inspection)['id'] ?? 0);
            Assert::same(1, count((array) (qa_functional_json($inspection)['photos'] ?? [])));

            $complete = qa_auth_request('PATCH', $port, '/api/inspections.php', $tokens['superadmin'], [
                'json' => ['id' => $inspectionId, 'status' => 'completed'],
            ]);
            Assert::status(200, $complete);
            Assert::same('completed', qa_value('SELECT status FROM inspections WHERE id = ?', [$inspectionId]));

            // Lifecycle: move-in, notice, cancel, renewal, end.
            $moveIn = qa_auth_request('POST', $port, '/api/tenancies.php', $tokens['superadmin'], [
                'json' => ['id' => $tenantId, 'action' => 'move_in', 'move_in_date' => date('Y-m-d')],
            ]);
            Assert::status(200, $moveIn);

            $notice = qa_auth_request('POST', $port, '/api/tenancies.php', $tokens['superadmin'], [
                'json' => [
                    'id' => $tenantId,
                    'action' => 'notice',
                    'notice_date' => date('Y-m-d'),
                    'move_out_date' => date('Y-m-d', strtotime('+30 days')),
                    'reason' => 'QA notice',
                ],
            ]);
            Assert::status(200, $notice);
            Assert::same('notice', qa_value('SELECT status FROM tenants WHERE id = ?', [$tenantId]));

            $cancel = qa_auth_request('POST', $port, '/api/tenancies.php', $tokens['superadmin'], [
                'json' => ['id' => $tenantId, 'action' => 'cancel_notice'],
            ]);
            Assert::status(200, $cancel);

            $renew = qa_auth_request('POST', $port, '/api/tenancies.php', $tokens['superadmin'], [
                'json' => [
                    'id' => $tenantId,
                    'action' => 'renew',
                    'start_date' => date('Y-m-d', strtotime('+12 months')),
                    'end_date' => date('Y-m-d', strtotime('+24 months')),
                    'monthly_rent' => 5200,
                    'deposit_required' => 5200,
                ],
            ]);
            Assert::status(201, $renew);
            Assert::same(2, (int) qa_value('SELECT MAX(version) FROM leases WHERE tenant_id = ?', [$tenantId]));

            // Tenant portal reads the active lease, deposit and own inspection.
            $tenantLogin = qa_login($port, $tenantEmail, $tenantPassword);
            Assert::status(200, $tenantLogin);
            $tenantToken = (string) (qa_functional_json($tenantLogin)['token'] ?? '');
            $tenantData = qa_http('GET', $port, '/api/tenant_data.php', [
                'headers' => ['Authorization' => 'Bearer ' . $tenantToken],
            ]);
            Assert::status(200, $tenantData);
            Assert::contains('/sample.jpg', (string) ($tenantData['json']['lease']['document_url'] ?? ''));
            Assert::same(4600.0, (float) ($tenantData['json']['deposit']['balance'] ?? 0));
            Assert::same(1, count((array) ($tenantData['json']['inspections'] ?? [])));

            $tenantLeases = qa_http('GET', $port, '/api/leases.php', [
                'headers' => ['Authorization' => 'Bearer ' . $tenantToken],
            ]);
            Assert::status(403, $tenantLeases);

            $end = qa_auth_request('POST', $port, '/api/tenancies.php', $tokens['superadmin'], [
                'json' => ['id' => $tenantId, 'action' => 'end', 'move_out_date' => date('Y-m-d'), 'reason' => 'QA end'],
            ]);
            Assert::status(200, $end);
            Assert::same('ended', qa_value('SELECT status FROM tenants WHERE id = ?', [$tenantId]));
            Assert::same('Vacant', qa_value('SELECT status FROM units WHERE id = ?', [$unitId]));
            Assert::same(0, (int) qa_value("SELECT COUNT(*) FROM leases WHERE tenant_id = ? AND status = 'active'", [$tenantId]));
        } finally {
            if ($tenantId > 0) {
                qa_exec('DELETE FROM inspection_photos WHERE inspection_id IN (SELECT id FROM inspections WHERE tenant_id = ?)', [$tenantId]);
                qa_exec('DELETE FROM inspections WHERE tenant_id = ?', [$tenantId]);
                qa_exec('DELETE FROM deposit_transactions WHERE tenant_id = ?', [$tenantId]);
                qa_exec('DELETE FROM lease_signatures WHERE lease_id IN (SELECT id FROM leases WHERE tenant_id = ?)', [$tenantId]);
                qa_exec('DELETE FROM leases WHERE tenant_id = ?', [$tenantId]);
                qa_exec('DELETE FROM rent_records WHERE tenant_id = ?', [$tenantId]);
                qa_exec('DELETE FROM tenants WHERE id = ?', [$tenantId]);
            }
            qa_exec('DELETE FROM users WHERE email = ?', [$tenantEmail]);
            if ($unitId > 0) {
                qa_exec('DELETE FROM units WHERE id = ?', [$unitId]);
            }
            if ($propertyId > 0) {
                qa_exec('DELETE FROM properties WHERE id = ?', [$propertyId]);
            }
            qa_reset_rate_limits();
        }
    });

    $reporter->test('Authentication events are written to the append-only audit log', function (): void {
        foreach ([
            'auth.login.success',
            'auth.login.failure',
            'auth.mfa.challenge',
            'auth.mfa.enabled',
            'auth.logout',
            'auth.password.changed',
            'auth.password.reset',
        ] as $action) {
            Assert::ok(
                (int) qa_value('SELECT COUNT(*) FROM audit_logs WHERE action = ?', [$action]) > 0,
                "missing audit event: {$action}"
            );
        }
    });
}
