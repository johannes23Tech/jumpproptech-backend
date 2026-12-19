<?php
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/security.php';
require_once __DIR__ . '/../config/audit.php';
require_once __DIR__ . '/../config/permissions.php';
require_once __DIR__ . '/../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;
$method = $_SERVER['REQUEST_METHOD'];
$isStaff = permission_is_staff($actor);
$isTenant = ($user->role === 'tenant');
if (!$isStaff && !$isTenant) {
    security_json_response(403, ["message" => "Unauthorized access."]);
}

$maintenanceCol = getCollection('maintenance');
$unitsCol = getCollection('units');
$propertiesCol = getCollection('properties');
$tenantsCol = getCollection('tenants');
$usersCol = getCollection('users');

function maintenance_tenant_for_user(array $user): ?array
{
    $tenant = getCollection('tenants')->findOne([
        '$or' => [
            ['user_id' => (int) $user['user_id']],
            ['user_id' => (string) $user['user_id']],
        ],
    ]);
    return $tenant ? docToArray($tenant) : null;
}

if ($method === 'GET') {
    if ($isStaff) {
        permission_require($actor, 'maintenance.view');
    }
    $filter = [];
    if ($isTenant) {
        $tenant = maintenance_tenant_for_user((array) $user);
        if (!$tenant) {
            json_out(['tickets' => [], 'staff' => []]);
            exit();
        }
        $filter['tenant_id'] = (int) ($tenant['legacy_id'] ?? 0);
    } elseif (permission_role_for_user($actor) === 'maintenance_technician') {
        $filter['technician_id'] = (int) $user->user_id;
    }

    $tickets = [];
    foreach ($maintenanceCol->find($filter, ['sort' => ['created_at' => -1]]) as $m) {
        $m = docToArray($m);
        $tenantDoc = $tenantsCol->findOne(['legacy_id' => (int) ($m['tenant_id'] ?? 0)]);
        $unitDoc = $unitsCol->findOne(['legacy_id' => (int) ($m['unit_id'] ?? 0)]);
        $technicianDoc = !empty($m['technician_id'])
            ? $usersCol->findOne(['legacy_id' => (int) $m['technician_id']])
            : null;
        $propDoc = null;
        if ($unitDoc) {
            $propDoc = $propertiesCol->findOne(['legacy_id' => (int) ($unitDoc['property_id'] ?? 0)]);
        }
        $m['id'] = (int) ($m['legacy_id'] ?? 0);
        $m['tenant_name'] = $tenantDoc ? (docToArray($tenantDoc)['full_name'] ?? docToArray($tenantDoc)['name'] ?? '') : '';
        $m['unit_number'] = $unitDoc ? (string) (docToArray($unitDoc)['unit_number'] ?? '') : '';
        $m['property_name'] = $propDoc ? (string) (docToArray($propDoc)['name'] ?? '') : '';
        $m['technician_name'] = $technicianDoc ? (string) (docToArray($technicianDoc)['full_name'] ?? '') : null;
        $m['tenant'] = $tenantDoc ? docToArray($tenantDoc) : null;
        $m['unit'] = $unitDoc ? docToArray($unitDoc) : null;
        $m['property'] = $propDoc ? docToArray($propDoc) : null;
        $tickets[] = $m;
    }

    $staff = [];
    if ($isStaff) {
        foreach ($usersCol->find(['role' => ['$in' => ['maintenance', 'agent', 'landlord', 'superadmin']]]) as $member) {
            $member = docToArray($member);
            $staff[] = [
                'id' => (int) ($member['legacy_id'] ?? 0),
                'full_name' => $member['full_name'] ?? '',
                'role' => $member['staff_role'] ?? $member['role'] ?? '',
            ];
        }
    }

    json_out(['tickets' => $tickets, 'staff' => $staff]);
    exit();
}

if ($method === 'POST') {
    $data = json_decode(file_get_contents('php://input'));
    if (!is_object($data)) {
        security_json_response(400, ["message" => "Invalid request body."]);
    }

    if (isset($data->action) && is_string($data->action) && in_array($data->action, ['assign', 'assign_technician', 'resolve'], true)) {
        $isAssign = in_array($data->action, ['assign', 'assign_technician'], true);
        permission_require($actor, $isAssign ? 'maintenance.assign' : 'maintenance.update');
        $ticketId = to_legacy_id($data->ticket_id ?? $data->id ?? null);
        $ticket = $ticketId ? $maintenanceCol->findOne(['legacy_id' => $ticketId]) : null;
        if (!$ticket) {
            security_json_response(404, ["message" => "Maintenance ticket not found."]);
        }

        if ($isAssign) {
            $technicianId = to_legacy_id($data->technician_id ?? null);
            $technician = $technicianId ? $usersCol->findOne(['legacy_id' => $technicianId]) : null;
            if (!$technician || !in_array(permission_role_for_user(docToArray($technician)), ['maintenance_technician', 'maintenance_manager'], true)) {
                security_json_response(400, ["message" => "Invalid technician."]);
            }
            $severity = security_clean_text($data->severity ?? 'Routine', 20);
            $maintenanceCol->updateOne(
                ['legacy_id' => $ticketId],
                ['$set' => ['status' => 'In Progress', 'technician_id' => $technicianId, 'severity' => $severity, 'updated_at' => new DateTime()]]
            );
            security_json_response(200, ["message" => "Technician assigned.", "id" => $ticketId]);
        }

        $ticket = docToArray($ticket);
        if (
            permission_role_for_user($actor) === 'maintenance_technician'
            && (int) ($ticket['technician_id'] ?? 0) !== (int) $user->user_id
        ) {
            security_json_response(403, ["message" => "You can only resolve tickets assigned to you."]);
        }
        if ((int) ($ticket['technician_id'] ?? 0) < 1) {
            security_json_response(409, ["message" => "A technician must be assigned before resolution."]);
        }
        if (strtolower((string) ($ticket['status'] ?? '')) === 'resolved') {
            security_json_response(409, ["message" => "This maintenance ticket is already resolved."]);
        }
        $notes = security_clean_text($data->completion_notes ?? '', 2000);
        if ($notes === '') {
            security_json_response(400, ["message" => "Completion notes are required."]);
        }
        $maintenanceCol->updateOne(
            ['legacy_id' => $ticketId],
            ['$set' => ['status' => 'Resolved', 'completion_notes' => $notes, 'resolved_at' => new DateTime(), 'updated_at' => new DateTime()]]
        );
        security_json_response(200, ["message" => "Maintenance ticket resolved.", "id" => $ticketId]);
    }

    if ($isTenant) {
        $tenant = maintenance_tenant_for_user((array) $user);
        if (!$tenant || (int) ($tenant['unit_id'] ?? 0) < 1) {
            security_json_response(400, ["message" => "No unit has been assigned to this tenant."]);
        }
        $unitId = (int) $tenant['unit_id'];
    } else {
        if (!permission_can($actor, 'maintenance.create')) {
            security_json_response(403, ["message" => "Unauthorized."]);
        }
        $unitId = to_legacy_id($data->unit_id ?? null);
    }
    $category = security_clean_text($data->category ?? '', 50);
    $description = security_clean_text($data->description ?? '', 2000);
    if ($unitId < 1 || $category === '' || $description === '') {
        security_json_response(400, ["message" => "Unit, category and description are required."]);
    }
    $unitDoc = $unitsCol->findOne(['legacy_id' => $unitId]);
    if (!$unitDoc) {
        security_json_response(404, ["message" => "Unit not found."]);
    }
    $tenantId = $isTenant ? (int) ($tenant['legacy_id'] ?? 0) : to_legacy_id($data->tenant_id ?? null);
    if ($tenantId > 0) {
        $tenantDoc = $tenantsCol->findOne(['legacy_id' => $tenantId]);
        if (!$tenantDoc || (int) ($tenantDoc['unit_id'] ?? 0) !== $unitId) {
            security_json_response(400, ["message" => "The tenant is not linked to the selected unit."]);
        }
    }
    $insert = db_insert('maintenance', [
        'tenant_id' => $tenantId,
        'unit_id' => $unitId,
        'category' => $category,
        'description' => $description,
        'priority' => security_clean_text($data->priority ?? 'Routine', 20),
        'photo' => security_clean_text($data->photo ?? '', 500) ?: null,
        'status' => 'Open',
        'created_by' => (int) $user->user_id,
    ]);
    audit_log((int) $user->user_id, 'maintenance.created', [
        'entity_type' => 'maintenance',
        'entity_id' => (int) $insert['id'],
    ]);
    security_json_response(200, ["message" => "Maintenance request created.", "id" => (int) $insert['id']]);
}

security_json_response(405, ["message" => "Method not allowed."]);
