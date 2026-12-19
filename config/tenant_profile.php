<?php
// config/tenant_profile.php
// Helpers for tenant profile provisioning (MongoDB).
//
// A tenant who self-registers has a user account but no `tenants` document
// until a landlord links them to a unit. Provisioning that document lazily lets
// the tenant complete their personal/emergency details first; the lease fields
// (unit_id, lease start/end) stay unset until a unit is assigned.

require_once __DIR__ . '/db.php';
require_once __DIR__ . '/security.php';

/**
 * Fetch the tenant document that belongs to a user, if it exists.
 *
 * `tenants.user_id` is the string form of the user's integer `legacy_id`.
 * Older provisioning code wrote the user's ObjectId string instead, so that
 * form is accepted as a fallback to avoid creating a duplicate tenant row.
 */
function tenant_profile_fetch(int $userId): ?array
{
    $tenantsCol = getCollection('tenants');

    $tenant = $tenantsCol->findOne([
        '$or' => [
            ['user_id' => $userId],
            ['user_id' => (string) $userId],
        ],
    ], ['sort' => ['legacy_id' => 1]]);

    if ($tenant === null) {
        $account = getCollection('users')->findOne(['legacy_id' => $userId]);
        if ($account !== null && isset($account['_id'])) {
            $tenant = $tenantsCol->findOne(
                ['user_id' => (string) $account['_id']],
                ['sort' => ['legacy_id' => 1]]
            );
        }
    }

    return $tenant !== null ? docToArray($tenant) : null;
}

/**
 * Return the tenant document for a user, creating an unlinked profile document
 * on first use. Name, email and phone are seeded from the account so the
 * profile is usable before a lease exists.
 *
 * Returns null only when the user account itself is missing.
 */
function tenant_profile_ensure(int $userId): ?array
{
    $tenant = tenant_profile_fetch($userId);
    if ($tenant !== null) {
        return $tenant;
    }

    $account = getCollection('users')->findOne(['legacy_id' => $userId]);
    if ($account === null) {
        return null;
    }

    try {
        db_insert('tenants', [
            'user_id' => $userId,
            'name' => security_clean_text($account['full_name'] ?? '', 100),
            'email' => (string) ($account['email'] ?? ''),
            'phone' => security_clean_text($account['phone'] ?? ($account['phone_number'] ?? ''), 20),
            'status' => 'active',
            'unit_id' => null,
            'monthly_rent' => 0,
            'deposit' => 0,
        ]);
    } catch (Throwable $e) {
        error_log('Tenant profile provisioning failed: ' . $e->getMessage());
    }

    return tenant_profile_fetch($userId);
}
