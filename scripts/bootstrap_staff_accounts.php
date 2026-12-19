<?php
// One-time provisioning for the initial internal staff accounts.

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("This script must be run from the command line.\n");
}

require_once __DIR__ . '/../config/permissions.php';

function bootstrap_staff_usage(): void
{
    echo "Usage:\n";
    echo "  php scripts/bootstrap_staff_accounts.php --plan\n";
    echo "  php scripts/bootstrap_staff_accounts.php --apply\n\n";
    echo "--plan validates the environment values and prints roles/emails only.\n";
    echo "--apply creates missing accounts; it never changes existing accounts.\n";
    echo "Set JPT_BOOTSTRAP_CONFIRM=CREATE_THREE_STAFF_ACCOUNTS before --apply.\n";
    echo "For each role, set JPT_BOOTSTRAP_<ROLE>_NAME, _EMAIL and _PASSWORD.\n";
    echo "Roles: SUPERADMIN, ADMINISTRATOR, PROPERTY_MANAGER.\n";
    echo "Optionally set JPT_BOOTSTRAP_COMPANY_ID to an existing company id.\n";
}

function bootstrap_staff_fail(string $message, int $status = 1): void
{
    fwrite(STDERR, $message . PHP_EOL);
    exit($status);
}

$mode = $argv[1] ?? '--help';
if (count($argv) !== 2 || !in_array($mode, ['--help', '--plan', '--apply'], true)) {
    bootstrap_staff_usage();
    exit(2);
}

if ($mode === '--help') {
    bootstrap_staff_usage();
    exit(0);
}

$definitions = [
    ['role' => 'super_administrator', 'prefix' => 'JPT_BOOTSTRAP_SUPERADMIN'],
    ['role' => 'administrator', 'prefix' => 'JPT_BOOTSTRAP_ADMINISTRATOR'],
    ['role' => 'property_manager', 'prefix' => 'JPT_BOOTSTRAP_PROPERTY_MANAGER'],
];

$accounts = [];
$seenEmails = [];
foreach ($definitions as $definition) {
    $prefix = $definition['prefix'];
    $name = security_clean_text((string) (getenv($prefix . '_NAME') ?: ''), 100);
    $email = strtolower(trim((string) (getenv($prefix . '_EMAIL') ?: '')));
    $password = (string) (getenv($prefix . '_PASSWORD') ?: '');

    if ($name === '' || !security_is_email($email)) {
        bootstrap_staff_fail("A valid name and email are required in {$prefix}_NAME and {$prefix}_EMAIL.");
    }

    $passwordError = security_validate_password($password);
    if ($passwordError !== null) {
        bootstrap_staff_fail("Invalid password in {$prefix}_PASSWORD: {$passwordError}");
    }
    if (isset($seenEmails[$email])) {
        bootstrap_staff_fail('Each staff account must use a different email address.');
    }

    $seenEmails[$email] = true;
    $accounts[] = [
        'role' => $definition['role'],
        'name' => $name,
        'email' => $email,
        'password' => $password,
    ];
}

$companyId = null;
$companyIdValue = getenv('JPT_BOOTSTRAP_COMPANY_ID');
if ($companyIdValue !== false && $companyIdValue !== '') {
    $companyId = filter_var($companyIdValue, FILTER_VALIDATE_INT);
    if ($companyId === false || $companyId < 1) {
        bootstrap_staff_fail('JPT_BOOTSTRAP_COMPANY_ID must be a positive integer.');
    }
}

if ($mode === '--plan') {
    foreach ($accounts as $account) {
        echo '[PLAN] ' . $account['role'] . ' <' . $account['email'] . '>' . PHP_EOL;
    }
    echo "No database connection opened and no accounts changed. Passwords were not printed." . PHP_EOL;
    exit(0);
}

if (getenv('JPT_BOOTSTRAP_CONFIRM') !== 'CREATE_THREE_STAFF_ACCOUNTS') {
    bootstrap_staff_fail('Set JPT_BOOTSTRAP_CONFIRM=CREATE_THREE_STAFF_ACCOUNTS to confirm --apply.');
}

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/audit.php';

$users = getCollection('users');
$plan = [];
try {
    foreach ($accounts as $account) {
        $existing = $users->findOne(['email' => $account['email']]);
        if ($existing === null) {
            $plan[] = ['account' => $account, 'existing' => false];
            continue;
        }

        $existing = docToArray($existing);
        $existingIsTenant = ($existing['role'] ?? null) === 'tenant'
            || ($existing['account_type'] ?? null) === 'tenant';
        if ($existingIsTenant || permission_role_for_user($existing) !== $account['role']) {
            bootstrap_staff_fail(
                'Refusing to overwrite an existing account with a different role: ' . $account['email']
            );
        }
        $plan[] = ['account' => $account, 'existing' => true];
    }
} catch (Throwable $e) {
    bootstrap_staff_fail('Database preflight failed; no accounts were written. Check MongoDB availability.');
}

try {
    foreach ($plan as $entry) {
        $account = $entry['account'];
        if ($entry['existing']) {
            echo '[UNCHANGED] ' . $account['role'] . ' <' . $account['email'] . '>' . PHP_EOL;
            continue;
        }

        $insert = db_insert('users', [
            'full_name' => $account['name'],
            'email' => $account['email'],
            'password_hash' => security_hash_password($account['password']),
            'phone' => null,
            'company_id' => $companyId,
            'role' => permission_legacy_role_for_staff($account['role']),
            'staff_role' => $account['role'],
            'account_type' => 'staff',
            'is_active' => 1,
            'token_version' => 0,
            'mfa_enabled' => 0,
            'mfa_secret' => null,
            'mfa_recovery_codes' => null,
            'mfa_last_step' => null,
            'permissions' => [],
        ]);

        audit_log(null, 'staff.bootstrap.created', [
            'actor_email' => 'command-line bootstrap',
            'entity_type' => 'user',
            'entity_id' => $insert['id'],
            'meta' => [
                'role' => $account['role'],
                'email' => $account['email'],
                'company_id' => $companyId,
            ],
        ]);

        echo '[CREATED] ' . $account['role'] . ' <' . $account['email'] . '>' . PHP_EOL;
    }
} catch (Throwable $e) {
    bootstrap_staff_fail(
        'Provisioning stopped during account creation (' . get_class($e) . ', code ' . (int) $e->getCode()
        . '). Earlier accounts may already exist; rerun --plan before retrying.'
    );
}

echo "Provisioning finished. Passwords were not printed or changed for existing accounts." . PHP_EOL;
