<?php
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/security.php';
require_once __DIR__ . '/../config/tenant_profile.php';
require_once __DIR__ . '/../config/leases.php';
require_once __DIR__ . '/../config/rent.php';
require_once __DIR__ . '/../middleware/check_role.php';

$user = authenticate();
$method = $_SERVER['REQUEST_METHOD'];

// This endpoint serves the tenant portal only. Without this gate a staff
// request would lazily provision a tenant row for itself.
if ($user->role !== 'tenant') {
    security_json_response(403, ["message" => "Unauthorized. Tenant access required."]);
}

if ($method === 'GET') {
    // Provision a profile row for a tenant who registered before being linked
    // to a unit, then join the unit/building/property details (an unassigned
    // tenant still gets a usable payload with null/0 values).
    $profile = tenant_profile_ensure((int) $user->user_id);
    if ($profile === null) {
        error_log('Tenant data row could not be provisioned for user ' . $user->user_id);
        security_json_response(404, ["message" => "Tenant profile not found."]);
    }

    $tenantsCol = getCollection('tenants');
    $unitsCol = getCollection('units');
    $buildingsCol = getCollection('buildings');
    $propertiesCol = getCollection('properties');
    $rentCol = getCollection('rent_records');
    $paymentsCol = getCollection('rent_payments');
    $receiptsCol = getCollection('receipts');
    $maintCol = getCollection('maintenance');
    $inspectionsCol = getCollection('inspections');
    $photosCol = getCollection('inspection_photos');

    $tenant = tenant_profile_fetch((int) $user->user_id);
    if ($tenant === null) {
        security_json_response(404, ["message" => "Tenant profile not found."]);
    }
    $tenantId = (int) $tenant['legacy_id'];

    $unit = !empty($tenant['unit_id']) ? $unitsCol->findOne(['legacy_id' => (int) $tenant['unit_id']]) : null;
    $building = $unit && !empty($unit['building_id']) ? $buildingsCol->findOne(['legacy_id' => (int) $unit['building_id']]) : null;
    $property = $unit && !empty($unit['property_id']) ? $propertiesCol->findOne(['legacy_id' => (int) $unit['property_id']]) : null;

    $tenant['unit_number'] = $unit['unit_number'] ?? null;
    $tenant['size_dimensions'] = $unit['size_dimensions'] ?? null;
    $tenant['included_items'] = $unit['included_items'] ?? null;
    $tenant['prepaid_meter_number'] = $unit['prepaid_meter_number'] ?? null;
    $tenant['unit_rent'] = $unit['monthly_rent'] ?? null;
    $tenant['building_name'] = $building['name'] ?? null;
    $tenant['property_name'] = $property['name'] ?? null;
    $tenant['property_address'] = $property['address'] ?? null;
    $tenant['id'] = $tenantId;

    // Rent records with the tenant and property details needed for receipts.
    $rent = [];
    foreach ($rentCol->find(['tenant_id' => $tenantId], ['sort' => ['legacy_id' => -1]]) as $row) {
        $row = docToArray($row);
        $row['tenant_name'] = $tenant['name'] ?? null;
        $row['tenant_email'] = $tenant['email'] ?? null;
        $row['unit_number'] = $tenant['unit_number'];
        $row['property_name'] = $tenant['property_name'];
        $row['effective_status'] = rent_effective_status($row);
        $row['eft_upload_allowed'] = rent_eft_period_allowed(
            substr((string) ($row['month_for'] ?? ''), 0, 7)
        );

        // Attach the tenant-visible payment state and proof metadata. Staff
        // ids and internal verification notes are never exposed.
        $payments = [];
        foreach ($paymentsCol->find(
            ['rent_record_id' => (int) $row['legacy_id']],
            ['sort' => ['legacy_id' => -1], 'limit' => 5]
        ) as $p) {
            $p = docToArray($p);
            $payments[] = [
                'id' => (int) ($p['legacy_id'] ?? 0),
                'method' => $p['method'] ?? null,
                'status' => $p['status'] ?? null,
                'proof_url' => $p['proof_url'] ?? null,
                'reference' => $p['reference'] ?? null,
                'submitted_at' => $p['submitted_at'] ?? null,
                'rejection_reason' => $p['rejection_reason'] ?? null,
            ];
        }
        $row['payments'] = $payments;
        $rent[] = $row;
    }

    // Issued receipts for the tenant (voided receipts stay visible for audit).
    $receipts = [];
    foreach ($receiptsCol->find(['tenant_id' => $tenantId], ['sort' => ['legacy_id' => -1], 'limit' => 100]) as $rc) {
        $rc = docToArray($rc);
        $rentRecord = !empty($rc['rent_record_id']) ? $rentCol->findOne(['legacy_id' => (int) $rc['rent_record_id']]) : null;
        $receipts[] = [
            'id' => (int) ($rc['legacy_id'] ?? 0),
            'receipt_number' => $rc['receipt_number'] ?? null,
            'amount' => $rc['amount'] ?? 0,
            'method' => $rc['method'] ?? null,
            'status' => $rc['status'] ?? null,
            'issued_at' => $rc['issued_at'] ?? null,
            'voided_at' => $rc['voided_at'] ?? null,
            'void_reason' => $rc['void_reason'] ?? null,
            'month_for' => $rentRecord['month_for'] ?? null,
        ];
    }

    $arrears = rent_arrears_for(null, $tenantId);

    // Maintenance tickets.
    $maintenance = [];
    foreach ($maintCol->find(['tenant_id' => $tenantId], ['sort' => ['legacy_id' => -1]]) as $m) {
        $maintenance[] = docToArray($m);
    }

    // Current lease version. Only the tenant's own document and signatures are
    // exposed; internal notes and staff identifiers are not.
    $lease = lease_current($tenantId);
    $leasePayload = null;
    if ($lease !== null) {
        $leasePayload = [
            'id' => (int) ($lease['legacy_id'] ?? 0),
            'version' => (int) ($lease['version'] ?? 1),
            'status' => $lease['status'] ?? null,
            'title' => $lease['title'] ?? null,
            'document_url' => $lease['document_url'] ?? null,
            'acceptance_hash' => lease_acceptance_hash($lease),
            'start_date' => normalize_bson($lease['start_date'] ?? null),
            'end_date' => normalize_bson($lease['end_date'] ?? null),
            'monthly_rent' => $lease['monthly_rent'] ?? null,
            'deposit_required' => $lease['deposit_required'] ?? null,
            'activated_at' => normalize_bson($lease['activated_at'] ?? null),
            'signatures' => array_map(
                static fn (array $signature): array => [
                    'party' => $signature['party'] ?? null,
                    'signer_name' => $signature['signer_name'] ?? null,
                    'method' => $signature['method'] ?? null,
                    'signed_at' => normalize_bson($signature['signed_at'] ?? null),
                    'lease_version' => isset($signature['lease_version']) ? (int) $signature['lease_version'] : null,
                    'document_url' => $signature['document_url'] ?? null,
                ],
                lease_signatures((int) ($lease['legacy_id'] ?? 0))
            ),
        ];
    }

    // Deposit position and append-only ledger.
    $deposit = deposit_summary($tenantId);
    $deposit['transactions'] = deposit_transactions($tenantId);

    // The tenant's own inspections and photos.
    $inspections = [];
    foreach ($inspectionsCol->find(['tenant_id' => $tenantId], ['sort' => ['legacy_id' => -1]]) as $inspection) {
        $inspection = docToArray($inspection);
        $photos = [];
        foreach ($photosCol->find(['inspection_id' => (int) ($inspection['legacy_id'] ?? 0)], ['sort' => ['legacy_id' => 1]]) as $photo) {
            $photo = docToArray($photo);
            $photos[] = [
                'id' => (int) ($photo['legacy_id'] ?? 0),
                'url' => $photo['file_url'] ?? null,
                'caption' => $photo['caption'] ?? null,
                'created_at' => normalize_bson($photo['created_at'] ?? null),
            ];
        }
        $inspection['photos'] = $photos;
        $inspections[] = $inspection;
    }

    json_out([
        "tenant" => $tenant,
        "rent" => $rent,
        "maintenance" => $maintenance,
        "lease" => $leasePayload,
        "deposit" => $deposit,
        "inspections" => $inspections,
        "receipts" => $receipts,
        "arrears" => $arrears
    ]);
    exit();
}
?>