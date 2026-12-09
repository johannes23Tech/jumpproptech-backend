<?php
// api/deposits.php
//
// Deposit ledger for a tenancy. Every movement is append-only and audited.
//
// GET  ?tenant_id=<id>  ledger plus computed position (permission: deposits.view)
// POST { id|tenant_id, action } (permission: deposits.manage)

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/security.php';
require_once __DIR__ . '/../config/audit.php';
require_once __DIR__ . '/../config/permissions.php';
require_once __DIR__ . '/../config/leases.php';
require_once __DIR__ . '/../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;
$method = $_SERVER['REQUEST_METHOD'];

if (!permission_is_staff($actor)) {
    security_json_response(403, ['message' => 'Unauthorized. Staff access required.']);
}

if ($method === 'GET') {
    permission_require($actor, 'deposits.view');

    $tenantsCol = getCollection('tenants');
    $unitsCol = getCollection('units');
    $propertiesCol = getCollection('properties');
    $depositsCol = getCollection('deposit_transactions');

    $tenantId = filter_var($_GET['tenant_id'] ?? 0, FILTER_VALIDATE_INT);

    if ($tenantId !== false && $tenantId !== null && $tenantId > 0) {
        $tenant = $tenantsCol->findOne(['legacy_id' => $tenantId]);
        if (!$tenant) {
            security_json_response(404, ['message' => 'Tenant not found.']);
        }
        $tenant = docToArray($tenant);

        $unitNumber = '';
        $propertyName = '';
        if (isset($tenant['unit_id'])) {
            $unit = $unitsCol->findOne(['_id' => $tenant['unit_id']]);
            if ($unit) {
                $unit = docToArray($unit);
                $unitNumber = $unit['unit_number'] ?? '';
                $prop = $propertiesCol->findOne(['legacy_id' => $unit['property_id']]);
                if ($prop) {
                    $prop = docToArray($prop);
                    $propertyName = $prop['name'] ?? '';
                }
            }
        }

        $tenant['unit_number'] = $unitNumber;
        $tenant['property_name'] = $propertyName;

        $tenant['summary'] = deposit_summary((int) $tenantId);
        $tenant['transactions'] = deposit_transactions((int) $tenantId);

        json_out($tenant);
        exit();
    }

    // Portfolio view: one summary per tenant, without dumping every ledger row.
    $cursor = $tenantsCol->find(['unit_id' => ['$exists' => true]], ['sort' => ['name' => 1]]);
    $rows = [];
    foreach ($cursor as $row) {
        $row = docToArray($row);
        $row['summary'] = deposit_summary((int) $row['legacy_id']);
        $rows[] = $row;
    }

    json_out($rows);
    exit();
}

if ($method === 'POST') {
    permission_require($actor, 'deposits.manage');

    $data = json_decode(file_get_contents('php://input'));
    if (!is_object($data)) {
        security_json_response(400, ['message' => 'Invalid request body.']);
    }

    $tenantId = strToObjectId($data->tenant_id ?? '');
    if (!$tenantId) {
        security_json_response(400, ['message' => 'A valid tenant is required.']);
    }

    $tenantsCol = getCollection('tenants');
    $tenant = $tenantsCol->findOne(['_id' => $tenantId]);
    if (!$tenant) {
        security_json_response(404, ['message' => 'Tenant not found.']);
    }

    $type = isset($data->type) && is_string($data->type) ? strtolower(trim($data->type)) : '';
    if (!in_array($type, ['received', 'deduction', 'refund', 'adjustment'], true)) {
        security_json_response(400, ['message' => 'Deposit type must be received, deduction, refund or adjustment.']);
    }

    $amount = filter_var($data->amount ?? null, FILTER_VALIDATE_FLOAT);
    if ($amount === false || $amount <= 0) {
        security_json_response(400, ['message' => 'A positive amount is required.']);
    }

    $methodName = isset($data->method) && is_string($data->method) ? strtolower(trim($data->method)) : '';
    if ($methodName !== '' && !in_array($methodName, ['cash', 'eft', 'other'], true)) {
        security_json_response(400, ['message' => 'Invalid payment method.']);
    }
    if ($type === 'received' && $methodName === '') {
        security_json_response(400, ['message' => 'A payment method is required for a deposit received.']);
    }

    $reference = security_clean_text($data->reference ?? '', 100);
    $notes = security_clean_text($data->notes ?? '', 2000);

    $leaseId = strToObjectId($data->lease_id ?? '');
    if (!$leaseId) {
        $leaseId = null;
    }

    if (in_array($type, ['deduction', 'refund'], true)) {
        $summary = deposit_summary((int) $tenantId);
        if ($amount > $summary['balance']) {
            security_json_response(409, [
                'message' => 'A ' . $type . ' cannot exceed the held deposit balance of R '
                    . number_format($summary['balance'], 2, '.', '') . '.',
            ]);
        }
    }

    $depositsCol = getCollection('deposit_transactions');
    $result = $depositsCol->insertOne([
        'legacy_id' => null,
        'tenant_id' => $tenantId,
        'lease_id' => $leaseId,
        'type' => $type,
        'amount' => $amount,
        'method' => $methodName !== '' ? $methodName : null,
        'reference' => $reference !== '' ? $reference : null,
        'notes' => $notes !== '' ? $notes : null,
        'recorded_by' => (int) $user->user_id,
        'recorded_at' => new DateTime(),
    ]);

    $transactionId = (string) $result->getInsertedId();
    $depositsCol->updateOne(
        ['_id' => $result->getInsertedId()],
        ['$set' => ['legacy_id' => (int) $result->getInsertedId()]]
    );

    audit_log((int) $user->user_id, 'deposit.' . $type, [
        'entity_type' => 'tenant',
        'entity_id' => (int) $tenantId,
        'meta' => ['amount' => $amount, 'method' => $methodName ?: null, 'transaction_id' => (string) $result->getInsertedId()],
    ]);

    security_json_response(201, [
        'message' => 'Deposit movement recorded.',
        'id' => (int) $result->getInsertedId(),
        'summary' => deposit_summary((int) $tenantId),
    ]);
}

security_json_response(405, ['message' => 'Method not allowed.']);
