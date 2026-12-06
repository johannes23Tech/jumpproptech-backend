<?php
// api/notifications.php
//
// Automated notification system (Module 11).
//
// GET   list notifications for the authenticated user (permission: notifications.view)
// POST  create a notification + send via email/WhatsApp/SMS (permission: notifications.manage)
// POST  { action: 'mark_read', id } mark a notification as read
// POST  { action: 'mark_all_read' } mark all notifications as read

require_once '../config/db.php';
require_once '../config/security.php';
require_once '../config/audit.php';
require_once '../config/permissions.php';
require_once '../config/mailer.php';
require_once '../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;
$method = $_SERVER['REQUEST_METHOD'];

if (!permission_is_staff($actor) && !isset($user->user_id)) {
    security_json_response(403, ['message' => 'Unauthorized.']);
}

// ---------------------------------------------------------------------------
// Helper: create a notification record + send via configured channel
// ---------------------------------------------------------------------------
function createNotification(PDO $conn, array $data): int
{
    $stmt = $conn->prepare(
        "INSERT INTO notifications
            (user_id, email, phone, type, subject, message, channel, status)
         VALUES
            (:user_id, :email, :phone, :type, :subject, :message, :channel, :status)"
    );
    $stmt->execute([
        ':user_id' => $data['user_id'] ?? null,
        ':email' => $data['email'] ?? null,
        ':phone' => $data['phone'] ?? null,
        ':type' => $data['type'],
        ':subject' => $data['subject'] ?? null,
        ':message' => $data['message'],
        ':channel' => $data['channel'] ?? 'in_app',
        ':status' => 'pending',
    ]);
    $id = (int) $conn->lastInsertId();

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
    $sentAt = $delivered ? 'NOW()' : 'NULL';

    $conn->prepare(
        "UPDATE notifications SET status = :status, sent_at = $sentAt WHERE id = :id"
    )->execute([':status' => $newStatus, ':id' => $id]);

    return $id;
}

// ---------------------------------------------------------------------------
// SMS delivery (placeholder - integrate with your SMS provider)
// ---------------------------------------------------------------------------
function sendSMS(string $phone, string $message): bool
{
    // TODO: Integrate with your SMS provider (Twilio, Africa's Talking, etc.)
    // Example:
    // $apiKey = getenv('SMS_API_KEY');
    // $url = "https://api.smsprovider.com/send?api_key=$apiKey&to=$phone&message=" . urlencode($message);
    // $response = file_get_contents($url);
    error_log("SMS to $phone: $message");
    return true; // Return true in development mode
}

// ---------------------------------------------------------------------------
// WhatsApp delivery (placeholder - integrate with WhatsApp Business API)
// ---------------------------------------------------------------------------
function sendWhatsApp(string $phone, string $message): bool
{
    // TODO: Integrate with WhatsApp Business API
    // Example: POST to https://graph.facebook.com/v18.0/$phone_number_id/messages
    error_log("WhatsApp to $phone: $message");
    return true; // Return true in development mode
}

// ---------------------------------------------------------------------------
// GET: list notifications
// ---------------------------------------------------------------------------
if ($method === 'GET') {
    $permission = isset($user->user_id) ? 'notifications.view' : null;
    if ($permission) {
        permission_require($actor, $permission);
    }

    $userId = isset($user->user_id) ? (int) $user->user_id : null;
    $limit = filter_var($_GET['limit'] ?? 50, FILTER_VALIDATE_INT);
    if ($limit === false || $limit < 1 || $limit > 200) {
        $limit = 50;
    }

    $sql = "SELECT id, user_id, email, phone, type, subject, message, channel,
                   status, sent_at, created_at
            FROM notifications";
    $params = [];
    $conditions = [];

    if ($userId !== null) {
        $conditions[] = '(user_id = :user_id OR email IS NULL)';
        $params[':user_id'] = $userId;
    }

    $unreadOnly = isset($_GET['unread_only']) && $_GET['unread_only'] === '1';
    if ($unreadOnly) {
        $conditions[] = "status IN ('pending', 'sent')";
    }

    if ($conditions) {
        $sql .= ' WHERE ' . implode(' AND ', $conditions);
    }
    $sql .= ' ORDER BY created_at DESC LIMIT :limit';
    $params[':limit'] = (int) $limit;

    $stmt = $conn->prepare($sql);
    foreach ($params as $key => $val) {
        $stmt->bindValue($key, $val, \PDO::PARAM_INT);
    }
    $stmt->execute();

    echo json_encode($stmt->fetchAll(PDO::FETCH_ASSOC));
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
        permission_require($actor, 'notifications.view');

        $notificationId = filter_var($data->id ?? 0, FILTER_VALIDATE_INT);
        if ($notificationId === false || $notificationId < 1) {
            security_json_response(400, ['message' => 'A valid notification id is required.']);
        }

        $userId = isset($user->user_id) ? (int) $user->user_id : null;
        $conn->prepare(
            "UPDATE notifications
             SET status = 'sent', sent_at = NOW()
             WHERE id = :id AND (user_id = :user_id OR user_id IS NULL)"
        )->execute([':id' => $notificationId, ':user_id' => $userId]);

        security_json_response(200, ['message' => 'Notification marked as read.']);
    }

    if ($action === 'mark_all_read') {
        permission_require($actor, 'notifications.view');

        $userId = isset($user->user_id) ? (int) $user->user_id : null;
        $conn->prepare(
            "UPDATE notifications
             SET status = 'sent', sent_at = NOW()
             WHERE status IN ('pending', 'failed') AND (user_id = :user_id OR user_id IS NULL)"
        )->execute([':user_id' => $userId]);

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

    $notificationId = createNotification($conn, [
        'user_id' => $userId,
        'email' => $email,
        'phone' => $phone,
        'type' => $type,
        'subject' => $subject,
        'message' => $message,
        'channel' => $channel,
    ]);

    audit_log($conn, (int) $user->user_id, 'notification.created', [
        'entity_type' => 'notification',
        'entity_id' => $notificationId,
        'meta' => ['type' => $type, 'channel' => $channel],
    ]);

    security_json_response(201, [
        'message' => 'Notification created and sent.',
        'id' => $notificationId,
        'status' => $delivered ? 'sent' : 'failed',
    ]);
}

security_json_response(405, ['message' => 'Method not allowed.']);
