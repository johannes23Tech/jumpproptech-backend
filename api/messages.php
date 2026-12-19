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

/**
 * The staff user a tenant's messages are addressed to: the tenant's owner when
 * set, otherwise the first active administrator (then any staff account).
 */
function messages_counterpart_id(array $tenant): int
{
    $ownerId = isset($tenant['owner_id']) ? (int) $tenant['owner_id'] : 0;
    if ($ownerId > 0) {
        return $ownerId;
    }

    $usersCol = getCollection('users');
    foreach (['administrator', 'property_manager'] as $staffRole) {
        $staff = $usersCol->findOne(
            ['staff_role' => $staffRole, 'is_active' => 1],
            ['sort' => ['legacy_id' => 1]]
        );
        if ($staff) {
            return (int) ($staff['legacy_id'] ?? 0);
        }
    }
    $staff = $usersCol->findOne(
        ['role' => ['$ne' => 'tenant'], 'is_active' => 1],
        ['sort' => ['legacy_id' => 1]]
    );
    return $staff ? (int) ($staff['legacy_id'] ?? 0) : 0;
}

if (!$isStaff && !$isTenant) {
    security_json_response(403, ["message" => "Unauthorized access."]);
}

if ($method === 'GET') {
    // Staff without a tenant_id get the company-wide tenant inbox.
    if ($isStaff && !isset($_GET['tenant_id'])) {
        permission_require($actor, 'messages.view');

        $tenantsCol = getCollection('tenants');
        $unitsCol = getCollection('units');

        $inbox = [];
        foreach ($tenantsCol->find([], ['sort' => ['name' => 1]]) as $t) {
            $t = docToArray($t);
            $unit = null;
            if (!empty($t['unit_id'])) {
                $unit = $unitsCol->findOne(['legacy_id' => (int) $t['unit_id']]);
            }
            $inbox[] = [
                'id' => (int) ($t['legacy_id'] ?? 0),
                'name' => $t['name'] ?? '',
                'unit_number' => $unit ? ($unit['unit_number'] ?? null) : null,
            ];
        }

        json_out(["inbox" => $inbox]);
        exit();
    }

    $tenantId = 0;
    $otherUserId = 0;
    $chatTitle = "";

    if ($isTenant) {
        // The tenant's own thread: find the tenant linked to this user account.
        $tenantsCol = getCollection('tenants');
        $t = $tenantsCol->findOne([
            '$or' => [
                ['user_id' => (int) $user->user_id],
                ['user_id' => (string) $user->user_id],
            ],
        ]);
        if ($t) {
            $t = docToArray($t);
            $tenantId = (int) ($t['legacy_id'] ?? 0);
            $otherUserId = messages_counterpart_id($t);
            $chatTitle = "JUMP Support";
        }
    } else {
        permission_require($actor, 'messages.view');

        $tenantId = filter_var($_GET['tenant_id'] ?? 0, FILTER_VALIDATE_INT) ?: 0;
        $tenantsCol = getCollection('tenants');
        $t = $tenantId > 0 ? $tenantsCol->findOne(['legacy_id' => $tenantId]) : null;
        if ($t) {
            $t = docToArray($t);
            $otherUserId = isset($t['user_id']) ? (int) $t['user_id'] : 0;
            $chatTitle = (string) ($t['name'] ?? '');
        }
    }

    if (!$tenantId) {
        json_out(["messages" => [], "my_id" => (int) $user->user_id, "tenant_id" => 0, "other_id" => 0, "chat_title" => "No Chat Found"]);
        exit();
    }

    // A thread is only visible to its two participants.
    $messagesCol = getCollection('messages');
    $myId = (int) $user->user_id;
    $cursor = $messagesCol->find([
        'tenant_id' => $tenantId,
        '$or' => [
            ['sender_id' => $myId],
            ['receiver_id' => $myId],
        ],
    ], ['sort' => ['created_at' => 1]]);

    $messages = [];
    foreach ($cursor as $m) {
        $messages[] = docToArray($m);
    }

    json_out([
        "messages" => $messages,
        "my_id" => $myId,
        "tenant_id" => $tenantId,
        "other_id" => $otherUserId,
        "chat_title" => $chatTitle
    ]);
    exit();
}

if ($method === 'POST') {
    $data = json_decode(file_get_contents('php://input'));
    if (!is_object($data)) {
        security_json_response(400, ["message" => "Invalid request body."]);
    }

    $dataTenantId = isset($data->tenant_id) ? (int) $data->tenant_id : 0;
    $dataReceiverId = isset($data->receiver_id) ? (int) $data->receiver_id : 0;

    if ($dataTenantId < 1 || $dataReceiverId < 1 || !isset($data->message)) {
        security_json_response(400, ["message" => "Tenant, receiver and message are required."]);
    }

    // Authorize the sender, the thread and the receiver together.
    if ($isTenant) {
        $tenantsCol = getCollection('tenants');
        $t = $tenantsCol->findOne([
            '$or' => [
                ['user_id' => (int) $user->user_id],
                ['user_id' => (string) $user->user_id],
            ],
        ]);
        if (!$t || (int) $t['legacy_id'] !== $dataTenantId) {
            security_json_response(403, ["message" => "Unauthorized."]);
        }
        if ($dataReceiverId !== messages_counterpart_id(docToArray($t))) {
            security_json_response(403, ["message" => "Unauthorized."]);
        }
    } else {
        permission_require($actor, 'messages.send');

        $tenantsCol = getCollection('tenants');
        $t = $tenantsCol->findOne(['legacy_id' => $dataTenantId]);
        if (!$t || $dataReceiverId !== (int) $t['user_id']) {
            security_json_response(403, ["message" => "Unauthorized."]);
        }
    }

    // Strip tags/control characters so message bodies cannot store markup.
    $message = security_clean_text($data->message, 5000);
    if ($message === '') {
        security_json_response(400, ["message" => "Message is required."]);
    }

    $myId = (int) $user->user_id;
    $messagesCol = getCollection('messages');
    $result = $messagesCol->insertOne([
        'sender_id' => $myId,
        'receiver_id' => $dataReceiverId,
        'tenant_id' => $dataTenantId,
        'message' => $message,
        'created_at' => new DateTime(),
    ]);

    audit_log($myId, 'message.sent', [
        'entity_type' => 'tenant',
        'entity_id' => $dataTenantId,
    ]);

    json_out(["message" => "Sent"]);
    exit();
}

security_json_response(405, ["message" => "Method not allowed."]);
