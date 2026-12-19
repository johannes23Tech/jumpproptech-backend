<?php
// config/leases.php
//
// Helpers for tenancy, lease-version and deposit calculations.
//
// Lease documents are supplied by management. The platform stores and versions
// the document; it never generates legal clauses on its own.

require_once __DIR__ . '/security.php';

use MongoDB\BSON\ObjectId;

/**
 * The most relevant lease for a tenant: the active one if present, otherwise
 * the newest version.
 *
 * @return array<string,mixed>|null
 */
function lease_current(int $tenantId): ?array
{
    $leasesCol = getCollection('leases');
    $active = $leasesCol->findOne(
        ['tenant_id' => $tenantId, 'status' => 'active'],
        ['sort' => ['version' => -1]]
    );
    if ($active !== null) {
        return docToArray($active);
    }
    $latest = $leasesCol->findOne(
        ['tenant_id' => $tenantId],
        ['sort' => ['version' => -1]]
    );
    return $latest ? docToArray($latest) : null;
}

/**
 * @return array<int,array<string,mixed>>
 */
function lease_signatures(int $leaseId): array
{
    $signaturesCol = getCollection('lease_signatures');
    $cursor = $signaturesCol->find(['lease_id' => $leaseId], ['sort' => ['signed_at' => 1]]);

    return array_map('docToArray', iterator_to_array($cursor));
}

/**
 * Hash the current lease document and terms so a tenant cannot sign a stale
 * version after reviewing it in the portal.
 *
 * @param array<string,mixed> $lease
 */
function lease_acceptance_hash(array $lease): string
{
    $terms = [
        'id' => (int) ($lease['legacy_id'] ?? 0),
        'version' => (int) ($lease['version'] ?? 1),
        'document_url' => (string) ($lease['document_url'] ?? ''),
        'start_date' => (string) normalize_bson($lease['start_date'] ?? ''),
        'end_date' => (string) normalize_bson($lease['end_date'] ?? ''),
        'monthly_rent' => number_format((float) ($lease['monthly_rent'] ?? 0), 2, '.', ''),
        'deposit_required' => number_format((float) ($lease['deposit_required'] ?? 0), 2, '.', ''),
    ];

    return hash('sha256', json_encode($terms, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR));
}

function lease_next_version(int $tenantId): int
{
    $leasesCol = getCollection('leases');
    $leases = $leasesCol->find(
        ['tenant_id' => $tenantId],
        ['sort' => ['version' => -1], 'limit' => 1]
    )->toArray();
    $doc = $leases[0] ?? null;
    if (!$doc) {
        return 1;
    }
    $doc = docToArray($doc);
    return (int) ($doc['version'] ?? 0) + 1;
}

/**
 * Create the next draft lease version for a tenant. Any currently active lease
 * stays active until the new version is explicitly activated.
 */
function lease_create_draft_mongo(
    int $tenantId,
    int $unitId,
    string $startDate,
    string $endDate,
    float $monthlyRent,
    float $depositRequired,
    ?int $createdBy = null,
    ?string $title = null,
    ?string $templateReference = null,
    ?string $notes = null
): int {
    $leasesCol = getCollection('leases');

    $current = lease_current($tenantId);
    $supersedesId = ($current !== null && $current['status'] === 'active') ? (int) ($current['legacy_id'] ?? 0) : null;

    $doc = [
        'tenant_id' => $tenantId,
        'unit_id' => $unitId,
        'version' => lease_next_version($tenantId),
        'status' => 'draft',
        'supersedes_id' => $supersedesId,
        'title' => $title !== null && $title !== '' ? $title : null,
        'template_reference' => $templateReference !== null && $templateReference !== '' ? $templateReference : null,
        'start_date' => $startDate,
        'end_date' => $endDate,
        'monthly_rent' => $monthlyRent,
        'deposit_required' => $depositRequired,
        'notes' => $notes !== null && $notes !== '' ? $notes : null,
        'created_by' => $createdBy,
        'created_at' => new DateTime(),
        'updated_at' => new DateTime(),
    ];

    $insert = db_insert('leases', $doc);
    return (int) $insert['id'];
}

/**
 * Deposit position for a tenant.
 *
 * Balance = received + adjustments - deductions - refunds.
 *
 * @return array{required:float,received:float,deductions:float,refunds:float,adjustments:float,balance:float,status:string}
 */
function deposit_summary(int $tenantId): array
{
    $depositsCol = getCollection('deposit_transactions');
    $tenantsCol = getCollection('tenants');
    $leasesCol = getCollection('leases');

    $required = 0.0;

    $lease = lease_current($tenantId);
    if ($lease !== null && $lease['status'] !== 'draft') {
        $required = (float) ($lease['deposit_required'] ?? 0.0);
    }

    if ($required <= 0.0) {
        $tenantDoc = $tenantsCol->findOne(['legacy_id' => $tenantId]);
        if ($tenantDoc) {
            $required = (float) ($tenantDoc['monthly_rent'] ?? 0.0);
        }
    }

    $stats = $depositsCol->aggregate([
        ['$match' => ['tenant_id' => $tenantId]],
        ['$group' => [
            '_id' => null,
            'received' => ['$sum' => ['$cond' => [['$eq' => ['$type', 'received']], '$amount', 0]]],
            'deductions' => ['$sum' => ['$cond' => [['$eq' => ['$type', 'deduction']], '$amount', 0]]],
            'refunds' => ['$sum' => ['$cond' => [['$eq' => ['$type', 'refund']], '$amount', 0]]],
            'adjustments' => ['$sum' => ['$cond' => [['$eq' => ['$type', 'adjustment']], '$amount', 0]]],
        ]],
    ])->toArray();

    $statsDoc = $stats[0] ?? [];
    $received = (float) ($statsDoc['received'] ?? 0);
    $deductions = (float) ($statsDoc['deductions'] ?? 0);
    $refunds = (float) ($statsDoc['refunds'] ?? 0);
    $adjustments = (float) ($statsDoc['adjustments'] ?? 0);
    $balance = round($received + $adjustments - $deductions - $refunds, 2);

    if ($required <= 0.0 && $received <= 0.0 && $deductions <= 0.0 && $refunds <= 0.0) {
        $status = 'not_required';
    } elseif ($received + $adjustments < $required) {
        $status = 'outstanding';
    } elseif ($balance <= 0.0 && ($received > 0.0 || $refunds > 0.0)) {
        $status = 'settled';
    } else {
        $status = 'held';
    }

    return [
        'required' => round($required, 2),
        'received' => round($received, 2),
        'deductions' => round($deductions, 2),
        'refunds' => round($refunds, 2),
        'adjustments' => round($adjustments, 2),
        'balance' => $balance,
        'status' => $status,
    ];
}

/**
 * @return array<int,array<string,mixed>>
 */
function deposit_transactions(int $tenantId): array
{
    $depositsCol = getCollection('deposit_transactions');
    $cursor = $depositsCol->find(
        ['tenant_id' => $tenantId],
        ['sort' => ['recorded_at' => -1, 'legacy_id' => -1]]
    );

    return array_map('docToArray', iterator_to_array($cursor));
}
