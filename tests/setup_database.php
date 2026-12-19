<?php
/**
 * JumpPropTech backend - QA database setup and seed (MongoDB Atlas).
 *
 * Destructive ONLY against the disposable `jumpproptech_qa` database. The
 * strict database-name guard aborts before any write unless the selected
 * database is exactly `jumpproptech_qa`. Production `jumpproptech` is never
 * referenced, dropped or modified.
 *
 * Usage: php tests/setup_database.php
 */

declare(strict_types=1);

require_once __DIR__ . '/Support.php';

// Load real connection settings (MONGO_URI) without printing values.
qa_load_dotenv();

// Force the QA database and safe QA-only runtime settings.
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
    'TRUSTED_PROXIES' => '127.0.0.1,::1,10.0.0.0/8',
] as $key => $value) {
    putenv($key . '=' . $value);
    $_ENV[$key] = $value;
}

function out(string $message): void
{
    fwrite(STDOUT, $message . PHP_EOL);
}

function fail(string $message): void
{
    fwrite(STDERR, "SETUP FAILED: {$message}" . PHP_EOL);
    exit(1);
}

try {
    // Strict guard runs inside qa_mongo_db() before any connection is used.
    $db = qa_mongo_db(QA_DB);
    if ($db->getDatabaseName() !== QA_DB) {
        fail('Database-name guard refused a non-QA target.');
    }

    out('Resetting disposable QA database: ' . QA_DB);
    $db->drop();

    out('Seeding deterministic fixtures...');
    $hash = password_hash(QA_PASSWORD, PASSWORD_BCRYPT, ['cost' => 12]);
    $now = new DateTime();
    $today = new DateTimeImmutable('now');
    $currentMonth = $today->format('Y-m-01');
    $prevMonth = $today->modify('-1 month')->format('Y-m-01');
    $leaseStart = $today->modify('-6 months')->format('Y-m-01');
    $leaseEnd = $today->modify('+6 months')->format('Y-m-t');
    $todayDate = $today->format('Y-m-d');

    $users = [
        [1, 'QA Super Admin', 'superadmin@qa.local', 'superadmin', null, 'staff', 'active'],
        [2, 'QA Landlord A', 'landlord.a@qa.local', 'landlord', null, 'staff', 'active'],
        [3, 'QA Landlord B', 'landlord.b@qa.local', 'landlord', null, 'staff', 'active'],
        [4, 'QA Agent A', 'agent.a@qa.local', 'agent', null, 'staff', 'active'],
        [5, 'QA Tenant A', 'tenant.a@qa.local', 'tenant', null, 'tenant', 'active'],
        [6, 'QA Tenant B', 'tenant.b@qa.local', 'tenant', null, 'tenant', 'active'],
        [7, 'QA Maintenance', 'maintenance@qa.local', 'maintenance', 'maintenance_technician', 'staff', 'active'],
        [8, 'QA Expired Landlord', 'landlord.expired@qa.local', 'landlord', null, 'staff', 'expired'],
        [9, 'QA Self Tenant', 'tenant.self@qa.local', 'tenant', null, 'tenant', 'active'],
        [10, 'QA MFA Landlord', 'mfa.landlord@qa.local', 'landlord', null, 'staff', 'active'],
        [11, 'QA Password User', 'password.user@qa.local', 'landlord', null, 'staff', 'active'],
        [12, 'QA Logout User', 'logout.user@qa.local', 'landlord', null, 'staff', 'active'],
        [13, 'QA Reset User', 'reset.user@qa.local', 'landlord', null, 'staff', 'active'],
        [14, 'QA Extra Landlord', 'extra.landlord@qa.local', 'landlord', null, 'staff', 'active'],
        [15, 'QA Finance', 'finance@qa.local', 'landlord', 'finance_accountant', 'staff', 'active'],
        [16, 'QA Administrator', 'administrator@qa.local', 'landlord', 'administrator', 'staff', 'active'],
    ];

    $userDocs = [];
    foreach ($users as [$id, $name, $email, $role, $staffRole, $accountType, $subscription]) {
        $userDocs[] = [
            'legacy_id' => $id,
            'full_name' => $name,
            'email' => $email,
            'password_hash' => $hash,
            'phone' => '0710000000',
            'phone_number' => '+27710000000',
            'role' => $role,
            'staff_role' => $staffRole,
            'account_type' => $accountType,
            'company_id' => null,
            'subscription_status' => $subscription,
            'is_active' => 1,
            'token_version' => 0,
            'mfa_enabled' => 0,
            'mfa_secret' => null,
            'mfa_recovery_codes' => null,
            'mfa_last_step' => null,
            'sms_mfa_enabled' => 0,
            'email_verified' => true,
            'phone_verified' => true,
            'permissions' => [],
            'created_at' => $now,
            'updated_at' => $now,
        ];
    }
    $db->selectCollection('users')->insertMany($userDocs);

    $db->selectCollection('properties')->insertMany([
        [
            'legacy_id' => 1,
            'landlord_id' => 2,
            'agent_id' => 4,
            'company_id' => null,
            'name' => 'Prop A',
            'address' => '1 QA Street',
            'city' => 'Johannesburg',
            'province' => 'Gauteng',
            'suburb' => 'Central',
            'postal_code' => '2000',
            'description' => null,
            'property_type' => 'House',
            'archived_at' => null,
            'created_at' => $now,
            'updated_at' => $now,
        ],
        [
            'legacy_id' => 2,
            'landlord_id' => 3,
            'agent_id' => null,
            'company_id' => null,
            'name' => 'Prop B',
            'address' => '2 QA Street',
            'city' => 'Johannesburg',
            'province' => 'Gauteng',
            'suburb' => 'Central',
            'postal_code' => '2000',
            'description' => null,
            'property_type' => 'Apartment Block',
            'archived_at' => null,
            'created_at' => $now,
            'updated_at' => $now,
        ],
    ]);

    $extraProperties = [];
    $extraUnits = [];
    $qrTokenDocs = [];
    $onboardingTokenDocs = [];
    $unitLabels = ['C1', 'D1', 'E1', 'F1', 'G1'];
    foreach ($unitLabels as $index => $unitLabel) {
        $propertyId = 3 + $index;
        $unitId = 4 + $index;
        $extraProperties[] = [
            'legacy_id' => $propertyId,
            'landlord_id' => $index % 2 === 0 ? 2 : 3,
            'agent_id' => null,
            'company_id' => null,
            'name' => 'QA QR Property ' . $unitLabel,
            'address' => ($propertyId) . ' QA Street',
            'city' => 'Johannesburg',
            'province' => 'Gauteng',
            'suburb' => 'Central',
            'postal_code' => '2000',
            'description' => 'Disposable QA property fixture.',
            'property_type' => 'House',
            'archived_at' => null,
            'created_at' => $now,
            'updated_at' => $now,
        ];
        $extraUnits[] = [
            'legacy_id' => $unitId,
            'property_id' => $propertyId,
            'building_id' => null,
            'unit_number' => $unitLabel,
            'size_dimensions' => '45sqm',
            'is_furnished' => false,
            'included_items' => 'QA fixture',
            'prepaid_meter_number' => null,
            'monthly_rent' => 4500.0 + ($index * 500),
            'status' => 'Vacant',
            'archived_at' => null,
            'created_at' => $now,
            'updated_at' => $now,
        ];

        $token = hash('sha256', 'jumpproptech-qa-unit-' . $unitId);
        $tokenHash = hash('sha256', $token);
        $tokenId = $index + 1;
        $expiresAt = new MongoDB\BSON\UTCDateTime($today->modify('+30 days'));
        $url = QA_FRONTEND . '/apply/' . $token;
        $tokenFields = [
            'unit_id' => $unitId,
            'token_hash' => $tokenHash,
            'expires_at' => $expiresAt,
            'revoked_at' => null,
            'used_at' => null,
            'route' => null,
            'url' => $url,
            'created_at' => new MongoDB\BSON\UTCDateTime($now),
        ];
        $qrTokenDocs[] = ['legacy_id' => $tokenId] + $tokenFields + ['created_by' => 1];
        $onboardingTokenDocs[] = ['legacy_id' => $tokenId] + $tokenFields;
    }
    $db->selectCollection('properties')->insertMany($extraProperties);
    $db->selectCollection('units')->insertMany([
        [
            'legacy_id' => 1,
            'property_id' => 1,
            'building_id' => null,
            'unit_number' => 'A1',
            'size_dimensions' => '50sqm',
            'is_furnished' => false,
            'included_items' => 'Nothing',
            'prepaid_meter_number' => null,
            'monthly_rent' => 5000.0,
            'status' => 'Occupied',
            'archived_at' => null,
            'created_at' => $now,
            'updated_at' => $now,
        ],
        [
            'legacy_id' => 2,
            'property_id' => 1,
            'building_id' => null,
            'unit_number' => 'A2',
            'size_dimensions' => '45sqm',
            'is_furnished' => false,
            'included_items' => 'Nothing',
            'prepaid_meter_number' => null,
            'monthly_rent' => 6000.0,
            'status' => 'Vacant',
            'archived_at' => null,
            'created_at' => $now,
            'updated_at' => $now,
        ],
        [
            'legacy_id' => 3,
            'property_id' => 2,
            'building_id' => null,
            'unit_number' => 'B1',
            'size_dimensions' => '60sqm',
            'is_furnished' => true,
            'included_items' => 'Fridge',
            'prepaid_meter_number' => null,
            'monthly_rent' => 7000.0,
            'status' => 'Occupied',
            'archived_at' => null,
            'created_at' => $now,
            'updated_at' => $now,
        ],
    ]);
    $db->selectCollection('units')->insertMany($extraUnits);
    $db->selectCollection('qr_tokens')->insertMany($qrTokenDocs);
    $db->selectCollection('onboarding_tokens')->insertMany($onboardingTokenDocs);
    $db->selectCollection('lease_contract_templates')->insertMany([
        [
            'legacy_id' => 1,
            'name' => 'QA placeholder — new lease',
            'template_type' => 'new_lease',
            'content' => 'QA fixture placeholder only. Replace with management-supplied, legally approved text before use.',
            'approval_status' => 'pending',
            'is_default' => false,
            'created_by' => 1,
            'created_at' => $now,
            'updated_at' => $now,
        ],
        [
            'legacy_id' => 2,
            'name' => 'QA placeholder — renewal',
            'template_type' => 'renewal',
            'content' => 'QA fixture placeholder only. Replace with management-supplied, legally approved text before use.',
            'approval_status' => 'pending',
            'is_default' => false,
            'created_by' => 1,
            'created_at' => $now,
            'updated_at' => $now,
        ],
    ]);

    $db->selectCollection('tenants')->insertMany([
        [
            'legacy_id' => 5,
            'owner_id' => 2,
            'unit_id' => 1,
            'user_id' => 5,
            'name' => 'QA Tenant A',
            'phone' => '0711111111',
            'email' => 'tenant.a@qa.local',
            'lease_start' => $leaseStart,
            'lease_end' => $leaseEnd,
            'deposit' => 5000.0,
            'monthly_rent' => 5000.0,
            'rent_due_day' => 1,
            'status' => 'active',
            'id_number' => null,
            'occupants' => 1,
            'id_document' => null,
            'move_in_date' => null,
            'move_out_date' => null,
            'terminated_at' => null,
            'termination_reason' => null,
            'created_at' => $now,
            'updated_at' => $now,
        ],
        [
            'legacy_id' => 6,
            'owner_id' => 3,
            'unit_id' => 3,
            'user_id' => 6,
            'name' => 'QA Tenant B',
            'phone' => '0722222222',
            'email' => 'tenant.b@qa.local',
            'lease_start' => $leaseStart,
            'lease_end' => $leaseEnd,
            'deposit' => 7000.0,
            'monthly_rent' => 7000.0,
            'rent_due_day' => 1,
            'status' => 'active',
            'id_number' => null,
            'occupants' => 1,
            'id_document' => null,
            'move_in_date' => null,
            'move_out_date' => null,
            'terminated_at' => null,
            'termination_reason' => null,
            'created_at' => $now,
            'updated_at' => $now,
        ],
        [
            'legacy_id' => 9,
            'owner_id' => 2,
            'unit_id' => null,
            'user_id' => 9,
            'name' => 'QA Self Tenant',
            'phone' => '0744444444',
            'email' => 'tenant.self@qa.local',
            'lease_start' => null,
            'lease_end' => null,
            'deposit' => 0.0,
            'monthly_rent' => 0.0,
            'rent_due_day' => 1,
            'status' => 'active',
            'id_number' => null,
            'occupants' => 1,
            'id_document' => null,
            'move_in_date' => null,
            'move_out_date' => null,
            'terminated_at' => null,
            'termination_reason' => null,
            'created_at' => $now,
            'updated_at' => $now,
        ],
    ]);

    $db->selectCollection('leases')->insertOne([
        'legacy_id' => 1,
        'tenant_id' => 5,
        'unit_id' => 1,
        'version' => 1,
        'status' => 'active',
        'supersedes_id' => null,
        'title' => null,
        'template_reference' => null,
        'document_url' => null,
        'start_date' => $leaseStart,
        'end_date' => $leaseEnd,
        'monthly_rent' => 5000.0,
        'deposit_required' => 5000.0,
        'notes' => null,
        'created_by' => 2,
        'activated_at' => $now,
        'created_at' => $now,
        'updated_at' => $now,
    ]);

    $db->selectCollection('rent_records')->insertMany([
        [
            'legacy_id' => 1,
            'tenant_id' => 5,
            'unit_id' => 1,
            'lease_id' => 1,
            'month_for' => $currentMonth,
            'due_date' => $currentMonth,
            'amount' => 5000.0,
            'status' => 'Pending',
            'effective_status' => 'Pending',
            'payment_method' => null,
            'paid_date' => null,
            'receipt_number' => null,
            'payments' => [],
            'created_at' => $now,
            'updated_at' => $now,
        ],
        [
            'legacy_id' => 2,
            'tenant_id' => 6,
            'unit_id' => 3,
            'lease_id' => null,
            'month_for' => $currentMonth,
            'due_date' => $currentMonth,
            'amount' => 7000.0,
            'status' => 'Pending',
            'effective_status' => 'Pending',
            'payment_method' => null,
            'paid_date' => null,
            'receipt_number' => null,
            'payments' => [],
            'created_at' => $now,
            'updated_at' => $now,
        ],
        [
            'legacy_id' => 3,
            'tenant_id' => 5,
            'unit_id' => 1,
            'lease_id' => 1,
            'month_for' => $prevMonth,
            'due_date' => $prevMonth,
            'amount' => 5000.0,
            'status' => 'Paid',
            'effective_status' => 'Paid',
            'payment_method' => 'EFT',
            'paid_date' => $prevMonth,
            'receipt_number' => 'RCP-SEED-0001',
            'payments' => [],
            'created_at' => $now,
            'updated_at' => $now,
        ],
    ]);

    $db->selectCollection('receipts')->insertOne([
        'legacy_id' => 1,
        'receipt_number' => 'RCP-SEED-0001',
        'rent_record_id' => 3,
        'payment_id' => null,
        'tenant_id' => 5,
        'amount' => 5000.0,
        'method' => 'eft',
        'status' => 'issued',
        'issued_by' => 15,
        'issued_at' => $prevMonth,
        'voided_by' => null,
        'void_reason' => null,
        'created_at' => $now,
        'updated_at' => $now,
    ]);

    $db->selectCollection('counters')->insertOne([
        '_id' => 'receipts-' . $today->format('Y'),
        'seq' => 1,
    ]);

    $db->selectCollection('maintenance')->insertOne([
        'legacy_id' => 1,
        'unit_id' => 1,
        'tenant_id' => 5,
        'description' => 'Seeded leaking tap',
        'priority' => 'Medium',
        'status' => 'Open',
        'category' => 'Plumbing',
        'technician_id' => null,
        'actual_cost' => null,
        'completion_notes' => null,
        'resolved_at' => null,
        'photo' => null,
        'created_by' => 5,
        'created_at' => $now,
        'updated_at' => $now,
    ]);

    $db->selectCollection('contractors')->insertOne([
        'legacy_id' => 1,
        'name' => 'QA Plumber',
        'trade' => 'Plumbing',
        'phone' => '0733333333',
        'owner_id' => 2,
        'created_at' => $now,
        'updated_at' => $now,
    ]);

    $db->selectCollection('expenses')->insertOne([
        'legacy_id' => 1,
        'owner_id' => 2,
        'property_id' => 1,
        'supplier_id' => null,
        'category' => 'Repairs',
        'amount' => 1250.0,
        'expense_date' => $todayDate,
        'description' => 'Seeded expense',
        'attachment_url' => null,
        'approval_status' => 'pending',
        'approved_by' => null,
        'approved_at' => null,
        'reversed_by' => null,
        'reversed_at' => null,
        'created_by' => 2,
        'created_at' => $now,
        'updated_at' => $now,
    ]);

    $db->selectCollection('suppliers')->insertOne([
        'legacy_id' => 1,
        'name' => 'QA Plumbing Supplies',
        'trade' => 'Plumbing',
        'contact_name' => 'QA Contact',
        'phone' => '0733333333',
        'email' => 'qa.supplier@qa.local',
        'is_active' => 1,
        'created_at' => $now,
        'updated_at' => $now,
    ]);

    // Ensure all collections the API can touch exist and indexes are created
    // through the application's idempotent index builder.
    foreach ([
        'companies', 'messages', 'notifications', 'payments', 'rent_payments',
        'deposit_transactions', 'lease_signatures', 'inspections', 'inspection_photos',
        'buildings', 'qr_tokens', 'onboarding_tokens', 'tenant_applications',
        'application_documents', 'budgets', 'password_resets', 'rate_limits',
        'revoked_tokens', 'audit_logs', 'user_sessions', 'lease_contract_templates',
        'lease_contracts',
    ] as $collectionName) {
        $db->createCollection($collectionName);
    }

    require_once QA_ROOT . '/config/db.php';
    $indexResults = db_create_indexes();
    $failedIndexes = array_filter($indexResults, static fn (array $r): bool => empty($r['ok']));
    if ($failedIndexes !== []) {
        fail('Index creation failed for: ' . implode(', ', array_keys($failedIndexes)));
    }

    out('Database ready: ' . QA_DB . ' (' . count($users) . ' users seeded, ' . count($indexResults) . ' indexes ensured).');
    out('Fixture credentials are defined in tests/Support.php; no secrets were printed.');
} catch (Throwable $e) {
    fail($e->getMessage());
}
