<?php
// api/notifications.php
//
// Automated notification system (Module 11).
//
// GET   list notifications for the authenticated user (permission: notifications.view)
// POST  create a notification + send via email/WhatsApp/SMS (permission: notifications.manage)
// POST  { action: 'mark_read', id } mark a notification as read
// POST  { action: 'mark_all_read' } mark all notifications as read

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/security.php';
require_once __DIR__ . '/../config/audit.php';
require_once __DIR__ . '/../config/permissions.php';
require_once __DIR__ . '/../config/mailer.php';
require_once __DIR__ . '/../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;
$isStaff = permission_is_staff($actor);
$method = $_SERVER['REQUEST_METHOD'];

if (!permission_is_staff($actor) && !isset($user->user_id)) {
    security_json_response(403, ['message' => 'Unauthorized.']);
}

$notificationsCollection = getCollection('notifications');

// ---------------------------------------------------------------------------
// Helper: create a notification record + send via configured channel
// ---------------------------------------------------------------------------
function createNotification(array $data): int
{
    $insert = db_insert('notifications', [
        'user_id' => $data['user_id'] ?? null,
        'email' => $data['email'] ?? null,
        'phone' => $data['phone'] ?? null,
        'type' => $data['type'],
        'subject' => $data['subject'] ?? null,
        'message' => $data['message'],
        'channel' => $data['channel'] ?? 'in_app',
        'status' => 'pending',
    ]);
    $id = (int) $insert['id'];

    // Attempt delivery based on channel
    $delivered = false;
    $channel = $data['channel'] ?? 'in_app';

    if ($channel === 'email' && !empty($data['email'])) {
        $delivered = sendEmail(
            $data['email'],
            $data['subject'] ?? 'Jump PropTech Notification',
            $data['message']
        );
    } elseif ($channel === 'sms' && !empty($data['phone'])) {
        $delivered = sendSMS($data['phone'], $data['message']);
    } elseif ($channel === 'whatsapp' && !empty($data['phone'])) {
        $delivered = sendWhatsApp($data['phone'], $data['message']);
    } elseif ($channel === 'in_app') {
        $delivered = true; // In-app notifications are always "delivered"
    }

    // Update status based on delivery result
    $newStatus = $delivered ? 'sent' : 'failed';
    $sentAt = $delivered ? new DateTime() : null;

    getCollection('notifications')->updateOne(
        ['_id' => $insert['_id']],
        ['$set' => ['status' => $newStatus, 'sent_at' => $sentAt]]
    );

    return $id;
}

// ---------------------------------------------------------------------------
// SMS delivery (placeholder - integrate with your SMS provider)
// ---------------------------------------------------------------------------
function sendSMS(string $phone, string $message): bool
{
    error_log("SMS to $phone: $message");
    return true;
}

// ---------------------------------------------------------------------------
// WhatsApp delivery (placeholder - integrate with WhatsApp Business API)
// ---------------------------------------------------------------------------
function sendWhatsApp(string $phone, string $message): bool
{
    error_log("WhatsApp to $phone: $message");
    return true;
}

// ---------------------------------------------------------------------------
// GET: list notifications
// ---------------------------------------------------------------------------
if ($method === 'GET') {
    // Staff need the module permission; a tenant may always read their own
    // notifications (the query below is scoped to their user id).
    if ($isStaff) {
        permission_require($actor, 'notifications.view');
    }

    // Pagination
    $page = filter_var($_GET['page'] ?? 1, FILTER_VALIDATE_INT) ?: 1;
    $limit = filter_var($_GET['limit'] ?? 50, FILTER_VALIDATE_INT);
    if ($limit === false || $limit < 1 || $limit > 200) {
        $limit = 50;
    }
    $skip = ($page - 1) * $limit;

    $userId = isset($user->user_id) ? (int) $user->user_id : null;
    $filter = [];
    if ($userId !== null) {
        $filter['$or'] = [
            ['user_id' => $userId],
            ['email' => null]
        ];
    }

    $unreadOnly = isset($_GET['unread_only']) && $_GET['unread_only'] === '1';
    if ($unreadOnly) {
        $filter['status'] = ['$in' => ['pending', 'sent']];
    }

    $cursor = $notificationsCollection->find($filter, ['sort' => ['created_at' => -1], 'skip' => $skip, 'limit' => $limit]);

    $notifications = [];
    foreach ($cursor as $doc) {
        $doc = docToArray($doc);
        $notifications[] = $doc;
    }

    // Count total for pagination metadata
    $total = $notificationsCollection->countDocuments($filter);

    json_out([
        'page' => $page,
        'limit' => $limit,
        'total' => $total,
        'notifications' => $notifications,
    ]);
    exit();
}

// ---------------------------------------------------------------------------
// POST: create notification or mark as read
// ---------------------------------------------------------------------------
if ($method === 'POST') {
    $data = json_decode(file_get_contents('php://input'));
    if (!is_object($data)) {
        security_json_response(400, ['message' => 'Invalid request body.']);
    }

    $action = isset($data->action) && is_string($data->action)
        ? strtolower(trim($data->action))
        : 'create';

    if ($action === 'mark_read') {
        if ($isStaff) {
            permission_require($actor, 'notifications.view');
        }

        $notificationId = to_legacy_id($data->id ?? null);
        if ($notificationId === null) {
            security_json_response(400, ['message' => 'A valid notification id is required.']);
        }

        $userId = isset($user->user_id) ? (int) $user->user_id : null;

        $notificationsCollection->updateOne(
            ['legacy_id' => $notificationId, 'user_id' => $userId],
            ['$set' => ['status' => 'sent', 'sent_at' => new DateTime()]]
        );

        security_json_response(200, ['message' => 'Notification marked as read.']);
    }

    if ($action === 'mark_all_read') {
        if ($isStaff) {
            permission_require($actor, 'notifications.view');
        }

        $userId = isset($user->user_id) ? (int) $user->user_id : null;

        $filter = ['status' => ['$in' => ['pending', 'failed']]];
        if ($userId !== null) {
            $filter['user_id'] = $userId;
        } else {
            $filter['user_id'] = null;
        }

        $notificationsCollection->updateMany($filter, ['$set' => ['status' => 'sent', 'sent_at' => new DateTime()]]);

        security_json_response(200, ['message' => 'All notifications marked as read.']);
    }

    if ($action !== 'create') {
        security_json_response(400, ['message' => 'Unsupported action.']);
    }

    permission_require($actor, 'notifications.manage');

    $type = isset($data->type) && is_string($data->type) ? trim($data->type) : '';
    $allowedTypes = [
        'viewing_confirmed', 'viewing_rescheduled', 'application_submitted',
        'application_approved', 'application_rejected', 'corrections_requested',
        'invitation_sent', 'contract_ready', 'payment_received', 'lease_active',
    ];
    if (!in_array($type, $allowedTypes, true)) {
        security_json_response(400, ['message' => 'Invalid notification type.']);
    }

    $subject = isset($data->subject) && is_string($data->subject)
        ? security_clean_text(trim($data->subject), 255)
        : '';
    $message = isset($data->message) && is_string($data->message)
        ? security_clean_text(trim($data->message), 2000)
        : '';
    if ($message === '') {
        security_json_response(400, ['message' => 'A notification message is required.']);
    }

    $channel = isset($data->channel) && is_string($data->channel)
        ? strtolower(trim($data->channel))
        : 'in_app';
    if (!in_array($channel, ['email', 'whatsapp', 'sms', 'in_app'], true)) {
        $channel = 'in_app';
    }

    $userId = isset($data->user_id) && is_numeric($data->user_id)
        ? (int) $data->user_id
        : null;
    $email = isset($data->email) && is_string($data->email)
        ? security_clean_text(trim($data->email), 150)
        : null;
    $phone = isset($data->phone) && is_string($data->phone)
        ? security_clean_text(trim($data->phone), 20)
        : null;

    $notificationId = createNotification([
        'user_id' => $userId,
        'email' => $email,
        'phone' => $phone,
        'type' => $type,
        'subject' => $subject,
        'message' => $message,
        'channel' => $channel,
    ]);

    audit_log((int) $user->user_id, 'notification.created', [
        'entity_type' => 'notification',
        'entity_id' => $notificationId,
        'meta' => ['type' => $type, 'channel' => $channel],
    ]);

    security_json_response(201, [
        'message' => 'Notification created and sent.',
        'id' => $notificationId
    ]);
}

security_json_response(405, ['message' => 'Method not allowed.']);