<?php
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/security.php';
require_once __DIR__ . '/../config/audit.php';
require_once __DIR__ . '/../config/permissions.php';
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

if ($method === 'GET') {
    permission_require($actor, 'leases.view');

    $cursor = $tenanciesCol = getCollection('tenancies');
    // Actually tenancies uses leases collection in MongoDB model
    $cursor = $leasesCol->find([], ['sort' => ['created_at' => -1]]);

    $tenancies = [];

    foreach ($cursor as $l) {
        $l = docToArray($l);

        $tenantDoc = $tenantsCol->findOne(['legacy_id' => (int) $l['tenant_id']]);
        if ($tenantDoc) {
            $tenantDoc = docToArray($tenantDoc);
        }

        $unitDoc = $unitsCol->findOne(['_id' => $l['unit_id']]);
        if ($unitDoc) {
            $unitDoc = docToArray($unitDoc);
        }

        $propDoc = $propertiesCol->findOne(['legacy_id' => $unitDoc['property_id'] ?? $unitDoc['property_id'] ?? null]);
        if ($propDoc) {
            $propDoc = docToArray($propDoc);
        }

        $l['tenant'] = $tenantDoc;
        $l['unit'] = $unitDoc;
        $l['property'] = $propDoc;

        $tenancies[] = $l;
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
        $tenancyId = strToObjectId($data->id ?? '');
        if (!$tenancyId) {
            security_json_response(400, ["message" => "A valid tenancy id is required."]);
        }

        $leasesCol = getCollection('leases');
        $lease = $leasesCol->findOne(['_id' => $tenancyId]);
        if (!$lease) {
            security_json_response(404, ["message" => "Tenancy/lease not found."]);
        }

        $updateSet = [];

        if ($action === 'move_in') {
            $moveInDate = trim((string) ($data->move_in_date ?? ''));
            if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $moveInDate)) {
                security_json_response(400, ["message" => "A valid move-in date is required."]);
            }
            $updateSet['status'] = 'active';
            $updateSet['move_in_date'] = $moveInDate;
            $updateSet['activated_at'] = new DateTime();
        } elseif ($action === 'notice') {
            $noticeDate = trim((string) ($data->notice_date ?? ''));
            $reason = security_clean_text($data->reason ?? '', 500);
            if ($noticeDate === '') {
                security_json_response(400, ["message" => "A notice date is required."]);
            }
            $updateSet['status'] = 'notice';
            $updateSet['notice_date'] = $noticeDate;
            $updateSet['notice_reason'] = $reason;
            $updateSet['notice_date'] = $noticeDate;
        } elseif ($action === 'cancel_notice') {
            $updateSet['status'] = 'active';
            $updateSet['notice_date'] = null;
            $updateSet['notice_reason'] = null;
        } elseif ($action === 'end') {
            $endDate = trim((string) ($data->end_date ?? ''));
            $reason = security_clean_text($data->reason ?? '', 500);
            if ($endDate === '') {
                security_json_response(400, ["message" => "A move-out date is required."]);
            }
            $updateSet['status'] = 'ended';
            $updateSet['move_out_date'] = $endDate;
            $updateSet['termination_reason'] = $reason;
            $updateSet['terminated_at'] = new DateTime();
        } elseif ($action === 'renew') {
            $newEndDate = trim((string) ($data->new_end_date ?? ''));
            $newRent = filter_var($data->new_rent ?? null, FILTER_VALIDATE_FLOAT);
            if ($newEndDate === '' || !preg_match('/^\d{4}-\d{2}-\d{2}$/', $newEndDate)) {
                security_json_response(400, ["message" => "A valid renewal end date is required."]);
            }
            if ($newRent === false || $newRent < 0) {
                security_json_response(400, ["message" => "A valid new rent amount is required."]);
            }
            $updateSet['termination_date'] = $newEndDate;
            $updateSet['monthly_rent'] = $newRent;
            $updateSet['status'] = 'active';
        }

        $updateSet['updated_at'] = new DateTime();

        $leasesCol->updateOne(
            ['_id' => $tenancyId],
            ['$set' => $updateSet]
        );

        audit_log((int) $user->user_id, 'tenancy.' . $action, [
            'entity_type' => 'lease',
            'entity_id' => (string) $tenancyId,
            'meta' => ['action' => $action, 'update' => $updateSet],
        ]);

        security_json_response(200, ["message" => "Tenancy action completed."]);
    }

    security_json_response(400, ["message" => "Invalid action."]);
}

security_json_response(405, ["message" => "Method not allowed."]);
