<?php
/**
 * 2026-12-09_normalize_legacy_ids.php
 *
 * The API and frontend speak in integer public ids (`id: number`). The first
 * Atlas seed wrote MongoDB ObjectIds and referenced them directly, so every
 * list/update endpoint looked up `legacy_id` and found nothing.
 *
 * This migration is idempotent:
 *   1. Assigns a sequential `legacy_id` to every document.
 *   2. Rewrites foreign-key fields from ObjectId -> target `legacy_id`.
 *   3. Links tenant accounts to their `users` row (`tenants.user_id`).
 *   4. Initialises the `counters` collection for future inserts.
 *
 * Run: php migrations/2026-12-09_normalize_legacy_ids.php
 */

declare(strict_types=1);

require_once __DIR__ . '/../config/db.php';

$db = getDatabase();

// Order matters: parents before children.
$collections = [
    'companies',
    'users',
    'properties',
    'buildings',
    'units',
    'tenants',
    'suppliers',
    'leases',
    'deposit_transactions',
    'rent_records',
    'receipts',
    'maintenance',
    'inspections',
    'budgets',
    'expenses',
    'onboarding_tokens',
    'notifications',
    'tenant_applications',
    'tenant_invitations',
    'lease_contract_templates',
    'lease_contracts',
    'contract_documents',
    'marketing_qr_codes',
    'user_sessions',
];

function oid_str($value): ?string
{
    if ($value instanceof \MongoDB\BSON\ObjectId) {
        return (string) $value;
    }
    if (is_string($value) && strlen($value) === 24 && ctype_xdigit($value)) {
        return $value;
    }
    return null;
}

function as_id($value): ?int
{
    if ($value instanceof \MongoDB\BSON\ObjectId) {
        return null;
    }
    if (is_int($value)) {
        return $value > 0 ? $value : null;
    }
    if (is_float($value)) {
        $int = (int) $value;
        return $int > 0 ? $int : null;
    }
    if (is_string($value) && ctype_digit($value)) {
        $int = (int) $value;
        return $int > 0 ? $int : null;
    }
    return null;
}

/** @var array<string, array<string,int>> $map  collection => [oid => legacy_id] */
$map = [];
/** @var array<string, array<int,int>> $legacyOf  collection => [index => legacy_id] */
$legacyOf = [];

// ---------------------------------------------------------------------------
// 1. Assign legacy_id per collection (sorted by created_at, then _id)
// ---------------------------------------------------------------------------
foreach ($collections as $name) {
    $col = $db->selectCollection($name);
    if ($col->countDocuments() === 0) {
        $map[$name] = [];
        continue;
    }

    $docs = $col->find([], ['sort' => ['created_at' => 1, '_id' => 1]])->toArray();
    $next = 1;
    foreach ($docs as $doc) {
        $existing = as_id($doc['legacy_id'] ?? null);
        if ($existing !== null && $existing >= $next) {
            $next = $existing + 1;
        }
    }
    // Use the highest existing id as the starting floor so reruns don't renumber.
    $maxExisting = 0;
    foreach ($docs as $doc) {
        $existing = as_id($doc['legacy_id'] ?? null);
        if ($existing !== null) {
            $maxExisting = max($maxExisting, $existing);
        }
    }
    $seq = $maxExisting;

    $map[$name] = [];
    foreach ($docs as $doc) {
        $existing = as_id($doc['legacy_id'] ?? null);
        if ($existing === null) {
            $seq++;
            $col->updateOne(['_id' => $doc['_id']], ['$set' => ['legacy_id' => $seq]]);
            $doc['legacy_id'] = $seq;
        }
        $oid = oid_str($doc['_id']);
        if ($oid !== null) {
            $map[$name][$oid] = (int) $doc['legacy_id'];
        }
    }
    echo str_pad($name, 30) . " ids 1..{$seq}\n";
}

// ---------------------------------------------------------------------------
// 2. Rewrite foreign keys ObjectId -> integer legacy_id
// ---------------------------------------------------------------------------
$relations = [
    'users'                   => ['company_id' => 'companies'],
    'properties'              => ['company_id' => 'companies', 'created_by' => 'users', 'landlord_id' => 'users'],
    'buildings'               => ['property_id' => 'properties', 'created_by' => 'users'],
    'units'                   => ['property_id' => 'properties', 'building_id' => 'buildings', 'created_by' => 'users'],
    'tenants'                 => ['unit_id' => 'units', 'created_by' => 'users'],
    'leases'                  => ['tenant_id' => 'tenants', 'unit_id' => 'units', 'created_by' => 'users'],
    'deposit_transactions'    => ['tenant_id' => 'tenants', 'lease_id' => 'leases', 'recorded_by' => 'users'],
    'rent_records'            => ['tenant_id' => 'tenants', 'unit_id' => 'units', 'lease_id' => 'leases'],
    'receipts'                => ['tenant_id' => 'tenants', 'issued_by' => 'users'],
    'maintenance'             => ['tenant_id' => 'tenants', 'unit_id' => 'units', 'lease_id' => 'leases', 'technician_id' => 'users', 'created_by' => 'users'],
    'inspections'             => ['tenant_id' => 'tenants', 'unit_id' => 'units', 'lease_id' => 'leases', 'created_by' => 'users'],
    'budgets'                 => ['property_id' => 'properties', 'created_by' => 'users'],
    'expenses'                => ['property_id' => 'properties', 'supplier_id' => 'suppliers', 'approved_by' => 'users'],
    'onboarding_tokens'       => ['unit_id' => 'units', 'created_by' => 'users'],
    'notifications'           => ['user_id' => 'users'],
    'tenant_applications'     => ['unit_id' => 'units'],
    'tenant_invitations'      => ['application_id' => 'tenant_applications', 'unit_id' => 'units', 'created_by' => 'users'],
    'lease_contract_templates'=> ['created_by' => 'users'],
    'lease_contracts'         => ['landlord_id' => 'users', 'tenant_id' => 'tenants', 'unit_id' => 'units', 'template_id' => 'lease_contract_templates', 'created_by' => 'users'],
    'contract_documents'      => ['unit_id' => 'units', 'tenant_id' => 'tenants', 'lease_contract_id' => 'lease_contracts', 'created_by' => 'users'],
    'marketing_qr_codes'      => ['property_id' => 'properties', 'created_by' => 'users'],
    'user_sessions'           => ['user_id' => 'users'],
];

foreach ($relations as $name => $fields) {
    $col = $db->selectCollection($name);
    $docs = $col->find()->toArray();
    foreach ($docs as $doc) {
        $set = [];
        foreach ($fields as $field => $target) {
            if (!array_key_exists($field, $doc)) {
                continue;
            }
            $value = $doc[$field];
            $int = as_id($value);
            if ($int !== null) {
                if (!is_int($value)) {
                    $set[$field] = $int;
                }
                continue;
            }
            $oid = oid_str($value);
            if ($oid !== null && isset($map[$target][$oid])) {
                $set[$field] = $map[$target][$oid];
                continue;
            }
            // Unmappable object reference: blank it rather than leave a raw ObjectId.
            if ($value !== null && $value !== '') {
                $set[$field] = null;
            }
        }
        if ($set) {
            $col->updateOne(['_id' => $doc['_id']], ['$set' => $set]);
        }
    }
    echo str_pad($name, 30) . " foreign keys normalised\n";
}

// ---------------------------------------------------------------------------
// 3. Link tenant documents to user accounts by email
// ---------------------------------------------------------------------------
$usersByEmail = [];
foreach ($db->selectCollection('users')->find() as $u) {
    if (!empty($u['email'])) {
        $usersByEmail[strtolower((string) $u['email'])] = (int) $u['legacy_id'];
    }
}
foreach ($db->selectCollection('tenants')->find() as $t) {
    $email = strtolower((string) ($t['email'] ?? ''));
    $userId = $usersByEmail[$email] ?? null;
    if ($userId !== null && (string) ($t['user_id'] ?? '') !== (string) $userId) {
        $db->selectCollection('tenants')->updateOne(
            ['_id' => $t['_id']],
            ['$set' => ['user_id' => (string) $userId]]
        );
    }
}
echo "tenant accounts linked\n";

// ---------------------------------------------------------------------------
// 4. Backfill properties.landlord_id from created_by
// ---------------------------------------------------------------------------
foreach ($db->selectCollection('properties')->find() as $p) {
    $landlord = as_id($p['landlord_id'] ?? null) ?? as_id($p['created_by'] ?? null);
    if ($landlord !== null && as_id($p['landlord_id'] ?? null) !== $landlord) {
        $db->selectCollection('properties')->updateOne(
            ['_id' => $p['_id']],
            ['$set' => ['landlord_id' => $landlord]]
        );
    }
}

// ---------------------------------------------------------------------------
// 5. Initialise counters to the current maximum id
// ---------------------------------------------------------------------------
$counters = $db->selectCollection('counters');
foreach ($collections as $name) {
    $highest = $db->selectCollection($name)->find([], [
        'sort' => ['legacy_id' => -1],
        'limit' => 1,
        'projection' => ['legacy_id' => 1],
    ])->current();
    $max = $highest ? (int) ($highest['legacy_id'] ?? 0) : 0;
    $counters->updateOne(['_id' => $name], ['$set' => ['seq' => $max]], ['upsert' => true]);
}
echo "counters initialised\n";

echo "\n=== NORMALISATION COMPLETE ===\n";
