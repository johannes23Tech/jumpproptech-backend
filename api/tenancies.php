<?php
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
    security_json_response(403, ["message" => "Unauthorized. Staff access required."]);
}

$tenantsCol = getCollection('tenants');
$unitsCol = getCollection('units');
$propertiesCol = getCollection('properties');
$leasesCol = getCollection('leases');
$buildingsCol = getCollection('buildings');

if ($method === 'GET') {
    permission_require($actor, 'leases.view');

    $cursor = $tenantsCol->find([], ['sort' => ['legacy_id' => -1]]);

    $tenancies = [];

    foreach ($cursor as $tenantDoc) {
        $tenant = docToArray($tenantDoc);
        $tenantId = (int) ($tenant['legacy_id'] ?? 0);
        $unit = null;
        $property = null;
        $building = null;

        if (!empty($tenant['unit_id'])) {
            $unitDoc = $unitsCol->findOne(['legacy_id' => (int) $tenant['unit_id']]);
            if ($unitDoc) {
                $unit = docToArray($unitDoc);
                $propertyDoc = $propertiesCol->findOne(['legacy_id' => (int) ($unit['property_id'] ?? 0)]);
                $buildingDoc = !empty($unit['building_id'])
                    ? $buildingsCol->findOne(['legacy_id' => (int) $unit['building_id']])
                    : null;
                $property = $propertyDoc ? docToArray($propertyDoc) : null;
                $building = $buildingDoc ? docToArray($buildingDoc) : null;
            }
        }

        $lease = lease_current($tenantId);
        $tenant['id'] = $tenantId;
        $tenant['unit_id'] = isset($tenant['unit_id']) ? (int) $tenant['unit_id'] : null;
        $tenant['unit_number'] = $unit['unit_number'] ?? null;
        $tenant['unit_status'] = $unit['status'] ?? null;
        $tenant['property_name'] = $property['name'] ?? null;
        $tenant['building_name'] = $building['name'] ?? null;
        $tenant['current_lease'] = $lease ? [
            'id' => (int) ($lease['legacy_id'] ?? 0),
            'version' => (int) ($lease['version'] ?? 1),
            'status' => (string) ($lease['status'] ?? ''),
            'start_date' => $lease['start_date'] ?? '',
            'end_date' => $lease['end_date'] ?? '',
            'document_url' => $lease['document_url'] ?? null,
            'signature_count' => count(lease_signatures((int) ($lease['legacy_id'] ?? 0))),
        ] : null;
        $tenant['deposit_summary'] = deposit_summary($tenantId);
        $tenancies[] = $tenant;
    }

    json_out($tenancies);
    exit();
}

if ($method === 'POST') {
    permission_require($actor, 'leases.manage');

    $data = json_decode(file_get_contents("php://input"));
    if (!is_object($data)) {
        security_json_response(400, ["message" => "Invalid request body."]);
    }

    $action = isset($data->action) ? (string) $data->action : '';

    // Tenancy lifecycle actions
    if (in_array($action, ['move_in', 'notice', 'cancel_notice', 'end', 'renew'], true)) {
        $tenancyId = to_legacy_id($data->id ?? null);
        if (!$tenancyId) {
            security_json_response(400, ["message" => "A valid tenancy id is required."]);
        }

        $leasesCol = getCollection('leases');
        $tenantDoc = $tenantsCol->findOne(['legacy_id' => $tenancyId]);
        $tenantId = $tenantDoc ? $tenancyId : 0;
        $lease = $tenantId > 0
            ? $leasesCol->findOne(['tenant_id' => $tenantId], ['sort' => ['version' => -1]])
            : $leasesCol->findOne(['legacy_id' => $tenancyId]);
        if (!$lease) {
            security_json_response(404, ["message" => "Tenancy/lease not found."]);
        }
        $lease = docToArray($lease);
        $tenantId = (int) ($lease['tenant_id'] ?? $tenantId);
        if (!$tenantsCol->findOne(['legacy_id' => $tenantId])) {
            security_json_response(404, ["message" => "Tenant not found."]);
        }

        $updateSet = [];
        $renewal = null;

        if ($action === 'move_in') {
            $moveInDate = trim((string) ($data->move_in_date ?? ''));
            if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $moveInDate)) {
                security_json_response(400, ["message" => "A valid move-in date is required."]);
            }
            $updateSet['status'] = 'active';
            $updateSet['move_in_date'] = $moveInDate;
            $updateSet['activated_at'] = new DateTime();
        } elseif ($action === 'notice') {
            $noticeDate = trim((string) ($data->notice_date ?? date('Y-m-d')));
            $moveOutDate = trim((string) ($data->move_out_date ?? ''));
            $reason = security_clean_text($data->reason ?? '', 500);
            if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $noticeDate)
                || !preg_match('/^\d{4}-\d{2}-\d{2}$/', $moveOutDate)
                || $moveOutDate < $noticeDate) {
                security_json_response(400, ["message" => "A valid notice and move-out date are required."]);
            }
            $updateSet['status'] = 'notice';
            $updateSet['notice_date'] = $noticeDate;
            $updateSet['move_out_date'] = $moveOutDate;
            $updateSet['notice_reason'] = $reason;
        } elseif ($action === 'cancel_notice') {
            $updateSet['status'] = 'active';
            $updateSet['notice_date'] = null;
            $updateSet['notice_reason'] = null;
            $updateSet['move_out_date'] = null;
        } elseif ($action === 'end') {
            $endDate = trim((string) ($data->end_date ?? $data->move_out_date ?? ''));
            $reason = security_clean_text($data->reason ?? '', 500);
            if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $endDate)) {
                security_json_response(400, ["message" => "A move-out date is required."]);
            }
            $updateSet['status'] = 'ended';
            $updateSet['move_out_date'] = $endDate;
            $updateSet['termination_reason'] = $reason;
            $updateSet['terminated_at'] = new DateTime();
        } elseif ($action === 'renew') {
            $newStartDate = trim((string) ($data->new_start_date ?? $data->start_date ?? ''));
            $newEndDate = trim((string) ($data->new_end_date ?? $data->end_date ?? ''));
            $newRent = filter_var($data->new_rent ?? $data->monthly_rent ?? null, FILTER_VALIDATE_FLOAT);
            $newDeposit = filter_var($data->deposit_required ?? $lease['deposit_required'] ?? 0, FILTER_VALIDATE_FLOAT);
            $startParts = explode('-', $newStartDate);
            $endParts = explode('-', $newEndDate);
            if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $newStartDate)
                || count($startParts) !== 3 || !checkdate((int) $startParts[1], (int) $startParts[2], (int) $startParts[0])
                || !preg_match('/^\d{4}-\d{2}-\d{2}$/', $newEndDate)
                || count($endParts) !== 3 || !checkdate((int) $endParts[1], (int) $endParts[2], (int) $endParts[0])
                || $newEndDate <= $newStartDate) {
                security_json_response(400, ["message" => "Valid renewal start and end dates are required."]);
            }
            if ($newRent === false || $newRent < 0 || $newDeposit === false || $newDeposit < 0) {
                security_json_response(400, ["message" => "A valid new rent amount is required."]);
            }
            $renewal = [
                'start_date' => $newStartDate,
                'end_date' => $newEndDate,
                'monthly_rent' => (float) $newRent,
                'deposit_required' => (float) $newDeposit,
            ];
        }

        $updateSet['updated_at'] = new DateTime();

        if (!in_array($action, ['renew', 'notice', 'cancel_notice'], true)) {
            $leasesCol->updateOne(
                ['legacy_id' => (int) ($lease['legacy_id'] ?? 0)],
                ['$set' => $updateSet]
            );
        }

        $unitId = (int) ($lease['unit_id'] ?? 0);
        if ($action === 'move_in') {
            $tenantsCol->updateOne(['legacy_id' => $tenantId], ['$set' => ['status' => 'active', 'move_in_date' => $updateSet['move_in_date'], 'updated_at' => new DateTime()]]);
            $unitsCol->updateOne(['legacy_id' => $unitId], ['$set' => ['status' => 'Occupied', 'updated_at' => new DateTime()]]);
        } elseif ($action === 'notice') {
            $tenantsCol->updateOne(['legacy_id' => $tenantId], ['$set' => [
                'status' => 'notice',
                'notice_date' => $updateSet['notice_date'],
                'move_out_date' => $updateSet['move_out_date'],
                'termination_reason' => $updateSet['notice_reason'],
                'updated_at' => new DateTime(),
            ]]);
        } elseif ($action === 'cancel_notice') {
            $tenantsCol->updateOne(['legacy_id' => $tenantId], ['$set' => [
                'status' => 'active',
                'notice_date' => null,
                'move_out_date' => null,
                'termination_reason' => null,
                'updated_at' => new DateTime(),
            ]]);
        } elseif ($action === 'renew') {
            $newLeaseId = lease_create_draft_mongo(
                $tenantId,
                $unitId,
                $renewal['start_date'],
                $renewal['end_date'],
                $renewal['monthly_rent'],
                $renewal['deposit_required'],
                (int) $user->user_id
            );
            $updateSet['new_lease_id'] = $newLeaseId;
        } elseif ($action === 'end') {
            $tenantsCol->updateOne(['legacy_id' => $tenantId], ['$set' => ['status' => 'ended', 'move_out_date' => $updateSet['move_out_date'], 'terminated_at' => $updateSet['terminated_at'], 'termination_reason' => $updateSet['termination_reason'], 'updated_at' => new DateTime()]]);
            $unitsCol->updateOne(['legacy_id' => $unitId], ['$set' => ['status' => 'Vacant', 'updated_at' => new DateTime()]]);
            $leasesCol->updateMany(
                ['tenant_id' => $tenantId, 'status' => 'active'],
                ['$set' => ['status' => 'ended', 'ended_at' => new DateTime(), 'updated_at' => new DateTime()]]
            );
        }

        audit_log((int) $user->user_id, 'tenancy.' . $action, [
            'entity_type' => 'lease',
            'entity_id' => (string) $tenancyId,
            'meta' => ['action' => $action, 'update' => $updateSet],
        ]);

        security_json_response($action === 'renew' ? 201 : 200, ["message" => "Tenancy action completed.", "id" => $tenantId]);
    }

    security_json_response(400, ["message" => "Invalid action."]);
}

security_json_response(405, ["message" => "Method not allowed."]);
