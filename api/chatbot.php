<?php
// api/chatbot.php
//
// Intelligent Chatbot API for Jump PropTech
//
// Handles:
//   - Staff commands: /approve, /reject, /correct, /pending, /unit, /viewing
//   - Prospect queries: available units, book viewing, application status
//   - Natural language intent recognition
//   - Audit logging for all chatbot actions
//
// Authentication: Staff actions require Bearer JWT token
// Public queries (units, viewings) require no session

require_once '../config/db.php';
require_once '../config/security.php';
require_once '../config/audit.php';
require_once '../config/permissions.php';
require_once '../middleware/check_role.php';

$user = authenticate(); // May return null for public endpoints
$actor = $user ? (array) $user : [];
$method = $_SERVER['REQUEST_METHOD'];

if ($method !== 'POST') {
    security_json_response(405, ['message' => 'Method not allowed.']);
}

$data = json_decode(file_get_contents('php://input'));
if (!is_object($data)) {
    security_json_response(400, ['message' => 'Invalid request body.']);
}

$message = isset($data->message) && is_string($data->message) ? trim($data->message) : '';
$channel = isset($data->channel) && is_string($data->channel)
    ? strtolower(trim($data->channel))
    : 'web';
$userId = isset($data->user_id) && is_numeric($data->user_id)
    ? (int) $data->user_id
    : null;
$email = isset($data->email) && is_string($data->email)
    ? security_clean_text(trim($data->email), 150)
    : null;

if ($message === '') {
    security_json_response(400, ['message' => 'Message is required.']);
}

// ---------------------------------------------------------------------------
// Intent Recognition
// ---------------------------------------------------------------------------
function detectIntent(string $message): array
{
    $msg = strtolower(trim($message));

    // Staff commands (start with /)
    if (strpos($msg, '/') === 0) {
        $parts = preg_split('/\s+/', $msg, 2);
        $command = strtolower($parts[0]);
        $args = isset($parts[1]) ? trim($parts[1]) : '';

        return [
            'intent' => 'staff_command',
            'command' => $command,
            'args' => $args,
            'raw' => $msg,
        ];
    }

    // Prospect intents
    $intents = [
        'available_units' => [
            'patterns' => ['available units', 'vacant units', 'units available', 'any units', 'free rooms', 'empty rooms', 'show units', 'list units'],
            'response' => null,
        ],
        'book_viewing' => [
            'patterns' => ['book viewing', 'schedule viewing', 'view unit', 'see unit', 'appointment', 'book appointment'],
            'response' => null,
        ],
        'application_status' => [
            'patterns' => ['application status', 'my application', 'check application', 'application status', 'status of my application'],
            'response' => null,
        ],
        'next_steps' => [
            'patterns' => ['next steps', 'what happens next', 'process', 'how to apply', 'apply process'],
            'response' => null,
        ],
        'hello' => [
            'patterns' => ['hello', 'hi', 'hey', 'good morning', 'good afternoon', 'good evening'],
            'response' => null,
        ],
        'help' => [
            'patterns' => ['help', 'menu', 'options', 'what can you do', 'commands'],
            'response' => null,
        ],
    ];

    foreach ($intents as $intent => $config) {
        foreach ($config['patterns'] as $pattern) {
            if (strpos($msg, $pattern) !== false) {
                return [
                    'intent' => $intent,
                    'command' => null,
                    'args' => $msg,
                    'raw' => $msg,
                ];
            }
        }
    }

    return [
        'intent' => 'unknown',
        'command' => null,
        'args' => $msg,
        'raw' => $msg,
    ];
}

$intent = detectIntent($message);

// ---------------------------------------------------------------------------
// Helper: Send notification
// ---------------------------------------------------------------------------
function sendNotification(PDO $conn, array $data): void
{
    $stmt = $conn->prepare(
        "INSERT INTO notifications
            (user_id, email, phone, type, subject, message, channel, status)
         VALUES
            (:user_id, :email, :phone, :type, :subject, :message, :channel, 'sent')"
    );
    $stmt->execute([
        ':user_id' => $data['user_id'] ?? null,
        ':email' => $data['email'] ?? null,
        ':phone' => $data['phone'] ?? null,
        ':type' => $data['type'],
        ':subject' => $data['subject'],
        ':message' => $data['message'],
        ':channel' => $data['channel'],
    ]);
}

// ---------------------------------------------------------------------------
// Helper: Format money
// ---------------------------------------------------------------------------
function formatMoney(float $value): string
{
    return new \Intl.NumberFormat('en-ZA', [
        'style' => 'currency',
        'currency' => 'ZAR',
        'maximumFractionDigits' => 2,
    ])->format($value);
}

// ---------------------------------------------------------------------------
// Process Intent
// ---------------------------------------------------------------------------
$response = [];
$httpCode = 200;

switch ($intent['intent']) {

    // -----------------------------------------------------------------------
    // STAFF COMMANDS (require authentication)
    // -----------------------------------------------------------------------
    case 'staff_command':
        if (!isset($user->user_id)) {
            security_json_response(401, ['message' => 'Authentication required for staff commands.']);
        }

        $command = $intent['command'];
        $args = $intent['args'];

        switch ($command) {
            case '/approve':
                // /approve APP-0001 lease_start lease_end deposit monthly_rent
                $argsArr = explode(' ', $args);
                $appRef = strtoupper(trim($argsArr[0] ?? ''));
                $leaseStart = $argsArr[1] ?? '';
                $leaseEnd = $argsArr[2] ?? '';
                $deposit = $argsArr[3] ?? '';
                $monthlyRent = $argsArr[4] ?? '';

                if (!$appRef) {
                    security_json_response(400, ['message' => 'Usage: /approve APP-0001 lease_start lease_end deposit monthly_rent']);
                }

                // Get application by reference
                $appStmt = $conn->prepare(
                    "SELECT id, unit_id, unit_number, property_name, full_name, email, status,
                            monthly_rent as unit_rent
                     FROM tenant_applications
                     WHERE contract_reference = :ref OR id = :id
                     LIMIT 1"
                );
                $appStmt->execute([
                    ':ref' => $appRef,
                    ':id' => is_numeric($appRef) ? (int) $appRef : 0,
                ]);
                $application = $appStmt->fetch(PDO::FETCH_ASSOC);

                if (!$application) {
                    security_json_response(404, ['message' => "Application {$appRef} not found."]);
                }

                if ($application['status'] !== 'submitted' && $application['status'] !== 'reviewing') {
                    security_json_response(409, ['message' => "Application {$appRef} is already {$application['status']}."]);
                }

                // Approve
                $conn->prepare(
                    "UPDATE tenant_applications
                     SET status = 'approved', reviewed_by = :uid, reviewed_at = NOW(),
                         lease_start = :ls, lease_end = :le, deposit = :dep, monthly_rent = :mr
                     WHERE id = :id"
                )->execute([
                    ':uid' => (int) $user->user_id,
                    ':ls' => $leaseStart,
                    ':le' => $leaseEnd,
                    ':dep' => $deposit,
                    ':mr' => $monthlyRent,
                    ':id' => $application['id'],
                ]);

                // Status history
                $conn->prepare(
                    "INSERT INTO application_status_history
                        (application_id, from_status, to_status, changed_by, reason)
                     VALUES (:aid, :from, :to, :uid, :reason)"
                )->execute([
                    ':aid' => $application['id'],
                    ':from' => $application['status'],
                    ':to' => 'approved',
                    ':uid' => (int) $user->user_id,
                    ':reason' => 'Approved via chatbot',
                ]);

                // Create invitation
                $rawToken = bin2hex(random_bytes(32));
                $tokenHash = hash('sha256', $rawToken);
                $expiresAt = (new DateTimeImmutable('now'))->modify('+14 days')->format('Y-m-d H:i:s');
                $conn->prepare(
                    "INSERT INTO tenant_invitations
                        (application_id, unit_id, email, token, expires_at, created_by)
                     VALUES (:aid, :uid, :email, :token, :expires, :created)"
                )->execute([
                    ':aid' => $application['id'],
                    ':uid' => $application['unit_id'],
                    ':email' => $application['email'],
                    ':token' => $tokenHash,
                    ':expires' => $expiresAt,
                    ':created' => (int) $user->user_id,
                ]);

                $conn->commit();

                // Notification
                sendNotification($conn, [
                    'user_id' => null,
                    'email' => $application['email'],
                    'phone' => null,
                    'type' => 'application_approved',
                    'subject' => 'Application Approved',
                    'message' => "Your application for Unit {$application['unit_number']} at {$application['property_name']} has been approved. Check your email for the activation link.",
                    'channel' => 'email',
                ]);

                audit_log($conn, (int) $user->user_id, 'chatbot.approve', [
                    'entity_type' => 'tenant_application',
                    'entity_id' => $application['id'],
                    'meta' => ['channel' => $channel],
                ]);

                $response = [
                    'intent' => 'approve',
                    'success' => true,
                    'message' => "✅ Application {$appRef} approved. Invitation sent to {$application['email']}.",
                    'data' => [
                        'application_id' => $application['id'],
                        'unit_number' => $application['unit_number'],
                        'tenant_email' => $application['email'],
                        'invitation_token' => $rawToken,
                    ],
                ];
                break;

            case '/reject':
                // /reject APP-0001 reason
                $argsArr = explode(' ', $args, 2);
                $appRef = strtoupper(trim($argsArr[0] ?? ''));
                $reason = trim($argsArr[1] ?? '');

                if (!$appRef || !$reason) {
                    security_json_response(400, ['message' => 'Usage: /reject APP-0001 reason']);
                }

                $appStmt = $conn->prepare(
                    "SELECT id, unit_id, unit_number, property_name, full_name, email, status
                     FROM tenant_applications
                     WHERE contract_reference = :ref OR id = :id
                     LIMIT 1"
                );
                $appStmt->execute([
                    ':ref' => $appRef,
                    ':id' => is_numeric($appRef) ? (int) $appRef : 0,
                ]);
                $application = $appStmt->fetch(PDO::FETCH_ASSOC);

                if (!$application) {
                    security_json_response(404, ['message' => "Application {$appRef} not found."]);
                }

                $conn->prepare(
                    "UPDATE tenant_applications
                     SET status = 'rejected', rejection_reason = :reason,
                         reviewed_by = :uid, reviewed_at = NOW()
                     WHERE id = :id"
                )->execute([
                    ':reason' => $reason,
                    ':uid' => (int) $user->user_id,
                    ':id' => $application['id'],
                ]);

                $conn->prepare(
                    "INSERT INTO application_status_history
                        (application_id, from_status, to_status, changed_by, reason)
                     VALUES (:aid, :from, :to, :uid, :reason)"
                )->execute([
                    ':aid' => $application['id'],
                    ':from' => $application['status'],
                    ':to' => 'rejected',
                    ':uid' => (int) $user->user_id,
                    ':reason' => $reason,
                ]);

                sendNotification($conn, [
                    'user_id' => null,
                    'email' => $application['email'],
                    'phone' => null,
                    'type' => 'application_rejected',
                    'subject' => 'Application Rejected',
                    'message' => "Your application for Unit {$application['unit_number']} at {$application['property_name']} was rejected. Reason: {$reason}",
                    'channel' => 'email',
                ]);

                audit_log($conn, (int) $user->user_id, 'chatbot.reject', [
                    'entity_type' => 'tenant_application',
                    'entity_id' => $application['id'],
                    'meta' => ['channel' => $channel, 'reason' => $reason],
                ]);

                $response = [
                    'intent' => 'reject',
                    'success' => true,
                    'message' => "❌ Application {$appRef} rejected. Reason: {$reason}",
                    'data' => [
                        'application_id' => $application['id'],
                        'tenant_email' => $application['email'],
                    ],
                ];
                break;

            case '/correct':
                // /correct APP-0001 reason
                $argsArr = explode(' ', $args, 2);
                $appRef = strtoupper(trim($argsArr[0] ?? ''));
                $reason = trim($argsArr[1] ?? '');

                if (!$appRef || !$reason) {
                    security_json_response(400, ['message' => 'Usage: /correct APP-0001 reason']);
                }

                $appStmt = $conn->prepare(
                    "SELECT id, unit_id, unit_number, property_name, full_name, email, status
                     FROM tenant_applications
                     WHERE contract_reference = :ref OR id = :id
                     LIMIT 1"
                );
                $appStmt->execute([
                    ':ref' => $appRef,
                    ':id' => is_numeric($appRef) ? (int) $appRef : 0,
                ]);
                $application = $appStmt->fetch(PDO::FETCH_ASSOC);

                if (!$application) {
                    security_json_response(404, ['message' => "Application {$appRef} not found."]);
                }

                $conn->prepare(
                    "UPDATE tenant_applications
                     SET status = 'corrections_requested', corrections_reason = :reason,
                         corrections_requested_by = :uid, corrections_requested_at = NOW(),
                         reviewed_by = :uid, reviewed_at = NOW()
                     WHERE id = :id"
                )->execute([
                    ':reason' => $reason,
                    ':uid' => (int) $user->user_id,
                    ':id' => $application['id'],
                ]);

                $conn->prepare(
                    "INSERT INTO application_status_history
                        (application_id, from_status, to_status, changed_by, reason)
                     VALUES (:aid, :from, :to, :uid, :reason)"
                )->execute([
                    ':aid' => $application['id'],
                    ':from' => $application['status'],
                    ':to' => 'corrections_requested',
                    ':uid' => (int) $user->user_id,
                    ':reason' => $reason,
                ]);

                sendNotification($conn, [
                    'user_id' => null,
                    'email' => $application['email'],
                    'phone' => null,
                    'type' => 'corrections_requested',
                    'subject' => 'Corrections Requested',
                    'message' => "Your application for Unit {$application['unit_number']} needs corrections. Reason: {$reason}",
                    'channel' => 'email',
                ]);

                audit_log($conn, (int) $user->user_id, 'chatbot.corrections', [
                    'entity_type' => 'tenant_application',
                    'entity_id' => $application['id'],
                    'meta' => ['channel' => $channel, 'reason' => $reason],
                ]);

                $response = [
                    'intent' => 'correct',
                    'success' => true,
                    'message' => "✏️ Corrections requested for {$appRef}. Reason: {$reason}",
                    'data' => [
                        'application_id' => $application['id'],
                        'tenant_email' => $application['email'],
                    ],
                ];
                break;

            case '/pending':
                // /pending - list submitted applications
                $stmt = $conn->prepare(
                    "SELECT id, contract_reference, full_name, email, unit_number, property_name,
                            monthly_rent as unit_rent, status, created_at
                     FROM tenant_applications
                     WHERE status = 'submitted'
                     ORDER BY created_at DESC
                     LIMIT 20"
                );
                $stmt->execute();
                $apps = $stmt->fetchAll(PDO::FETCH_ASSOC);

                if (count($apps) === 0) {
                    $response = [
                        'intent' => 'pending',
                        'success' => true,
                        'message' => '📋 No pending applications.',
                        'data' => [],
                    ];
                } else {
                    $lines = [];
                    foreach ($apps as $a) {
                        $lines[] = "• APP-{$a['id']} - {$a['full_name']} - Unit {$a['unit_number']} - R" . number_format($a['unit_rent'], 2);
                    }
                    $response = [
                        'intent' => 'pending',
                        'success' => true,
                        'message' => "📋 Pending Applications:\n" . implode("\n", $lines),
                        'data' => $apps,
                    ];
                }
                break;

            case '/unit':
                // /unit ROOM 1B - check unit availability
                $unitNumber = strtoupper(trim($args));
                if (!$unitNumber) {
                    security_json_response(400, ['message' => 'Usage: /unit ROOM 1B']);
                }

                $unitStmt = $conn->prepare(
                    "SELECT u.id, u.unit_number, u.status, u.monthly_rent, u.size_dimensions,
                            p.name as property_name
                     FROM units u
                     JOIN properties p ON u.property_id = p.id
                     WHERE u.unit_number = :un
                     LIMIT 1"
                );
                $unitStmt->execute([':un' => $unitNumber]);
                $unit = $unitStmt->fetch(PDO::FETCH_ASSOC);

                if (!$unit) {
                    $response = [
                        'intent' => 'unit',
                        'success' => false,
                        'message' => "❌ Unit {$unitNumber} not found.",
                    ];
                } else {
                    $statusEmoji = $unit['status'] === 'Vacant' ? '✅' : '❌';
                    $response = [
                        'intent' => 'unit',
                        'success' => true,
                        'message' => "{$statusEmoji} Unit {$unit['unit_number']} at {$unit['property_name']}\nStatus: {$unit['status']}\nRent: R" . number_format($unit['monthly_rent'], 2) . "\nSize: " . ($unit['size_dimensions'] ?? 'N/A'),
                        'data' => $unit,
                    ];
                }
                break;

            case '/viewing':
                // /viewing unit_id slot_id - staff booking viewing
                $argsArr = explode(' ', $args);
                $unitId = $argsArr[0] ?? '';
                $slotId = $argsArr[1] ?? '';

                if (!$unitId || !$slotId) {
                    security_json_response(400, ['message' => 'Usage: /viewing unit_id slot_id']);
                }

                $slotStmt = $conn->prepare(
                    "SELECT id, unit_id, slot_date, start_time, end_time, is_available
                     FROM viewing_slots
                     WHERE id = :sid AND unit_id = :uid AND is_available = 1
                     LIMIT 1"
                );
                $slotStmt->execute([':sid' => $slotId, ':uid' => $unitId]);
                $slot = $slotStmt->fetch(PDO::FETCH_ASSOC);

                if (!$slot) {
                    security_json_response(404, ['message' => 'Viewing slot not found or unavailable.']);
                }

                $conn->prepare(
                    "UPDATE viewing_slots SET is_available = 0 WHERE id = :sid"
                )->execute([':sid' => $slotId]);

                $conn->prepare(
                    "INSERT INTO viewing_bookings
                        (unit_id, slot_id, tenant_name, tenant_email, tenant_phone, status, created_by)
                     VALUES (:uid, :sid, :name, :email, :phone, 'confirmed', :uid2)"
                )->execute([
                    ':uid' => $unitId,
                    ':sid' => $slotId,
                    ':name' => $user->full_name ?? 'Staff',
                    ':email' => $user->email ?? '',
                    ':phone' => $user->phone ?? '',
                    ':uid2' => (int) $user->user_id,
                ]);

                audit_log($conn, (int) $user->user_id, 'chatbot.viewing_booked', [
                    'entity_type' => 'viewing_booking',
                    'entity_id' => $slotId,
                    'meta' => ['channel' => $channel],
                ]);

                $response = [
                    'intent' => 'viewing',
                    'success' => true,
                    'message' => "✅ Viewing booked for Unit {$unitId} on {$slot['slot_date']} at {$slot['start_time']}.",
                    'data' => $slot,
                ];
                break;

            default:
                $response = [
                    'intent' => 'unknown_command',
                    'success' => false,
                    'message' => "❓ Unknown command: {$command}\n\nAvailable commands:\n/approve APP-0001 lease_start lease_end deposit monthly_rent\n/reject APP-0001 reason\n/correct APP-0001 reason\n/pending\n/unit ROOM 1B\n/viewing unit_id slot_id",
                ];
        }
        break;

    // -----------------------------------------------------------------------
    // PROSPECT INQUIRIES (no auth required)
    // -----------------------------------------------------------------------
    case 'available_units':
        $stmt = $conn->query(
            "SELECT u.id, u.unit_number, u.size_dimensions, u.monthly_rent,
                    p.name as property_name, b.name as building_name
             FROM units u
             JOIN properties p ON u.property_id = p.id
             LEFT JOIN buildings b ON u.building_id = b.id
             WHERE u.status = 'Vacant' AND u.archived_at IS NULL AND p.archived_at IS NULL
             ORDER BY p.name ASC, u.unit_number ASC
             LIMIT 20"
        );
        $units = $stmt->fetchAll(PDO::FETCH_ASSOC);

        if (count($units) === 0) {
            $response = [
                'intent' => 'available_units',
                'success' => true,
                'message' => "🏠 All units are currently occupied. Please check back later.",
                'data' => [],
            ];
        } else {
            $lines = [];
            foreach ($units as $u) {
                $lines[] = "• Unit {$u['unit_number']} at {$u['property_name']} - R" . number_format($u['monthly_rent'], 2) . "/month";
            }
            $response = [
                'intent' => 'available_units',
                'success' => true,
                'message' => "🏠 Available Units:\n" . implode("\n", $lines) . "\n\nReply with 'book viewing' to schedule an appointment.",
                'data' => $units,
            ];
        }
        break;

    case 'book_viewing':
        $response = [
            'intent' => 'book_viewing',
            'success' => true,
            'message' => "📅 To book a viewing, please visit our website or provide:\n1. Unit number you want to view\n2. Your preferred date and time\n3. Your full name\n4. Your email and phone\n\nOr visit our leasing office in person.",
            'data' => [],
        ];
        break;

    case 'application_status':
        if (!$email) {
            $response = [
                'intent' => 'application_status',
                'success' => false,
                'message' => "📋 Please provide your email address to check your application status.",
                'data' => [],
            ];
        } else {
            $appStmt = $conn->prepare(
                "SELECT id, contract_reference, full_name, unit_number, property_name, status,
                        created_at
                 FROM tenant_applications
                 WHERE email = :email
                 ORDER BY created_at DESC
                 LIMIT 5"
            );
            $appStmt->execute([':email' => $email]);
            $apps = $appStmt->fetchAll(PDO::FETCH_ASSOC);

            if (count($apps) === 0) {
                $response = [
                    'intent' => 'application_status',
                    'success' => true,
                    'message' => "📋 No applications found for {$email}.",
                    'data' => [],
                ];
            } else {
                $lines = [];
                foreach ($apps as $a) {
                    $statusEmoji = $a['status'] === 'approved' ? '✅' : ($a['status'] === 'rejected' ? '❌' : '⏳');
                    $lines[] = "• {$a['contract_reference']} - Unit {$a['unit_number']} - {$statusEmoji} {$a['status']}";
                }
                $response = [
                    'intent' => 'application_status',
                    'success' => true,
                    'message' => "📋 Your Applications:\n" . implode("\n", $lines),
                    'data' => $apps,
                ];
            }
        }
        break;

    case 'next_steps':
        $response = [
            'intent' => 'next_steps',
            'success' => true,
            'message' => "📝 Application Process:\n1. Scan our QR code or visit our office\n2. Select an available unit\n3. Book a viewing appointment\n4. View the unit in person\n5. Complete the digital application\n6. Wait for landlord approval\n7. Receive activation invitation\n8. Sign the lease contract\n9. Pay deposit and first month's rent\n10. Move in!",
            'data' => [],
        ];
        break;

    case 'hello':
        $response = [
            'intent' => 'hello',
            'success' => true,
            'message' => "👋 Hello! Welcome to Jump PropTech. I can help you:\n• Check available units\n• Book a viewing\n• Check your application status\n• Get approved for a unit\n\nWhat would you like to do?",
            'data' => [],
        ];
        break;

    case 'help':
        $response = [
            'intent' => 'help',
            'success' => true,
            'message' => "🤖 Jump PropTech Chatbot Help\n\n🔍 Available Units: 'Show available units'\n📅 Book Viewing: 'Book a viewing for ROOM 1B'\n📋 Application Status: 'Check my application status'\n📝 Next Steps: 'What happens next?'\n\n👨‍💼 Staff Commands:\n/approve APP-0001 2027-01-01 2027-12-31 4500 4500\n/reject APP-0001 reason\n/correct APP-0001 reason\n/pending\n/unit ROOM 1B\n/viewing unit_id slot_id",
            'data' => [],
        ];
        break;

    case 'unknown':
    default:
        $response = [
            'intent' => 'unknown',
            'success' => false,
            'message' => "🤔 I didn't understand that. Try:\n• 'Show available units'\n• 'Book a viewing'\n• 'Check my application status'\n• 'What happens next?'\n• 'Help'",
            'data' => [],
        ];
}

// ---------------------------------------------------------------------------
// Log chatbot interaction
// ---------------------------------------------------------------------------
try {
    $conn->prepare(
        "INSERT INTO audit_logs
            (actor_user_id, action, entity_type, entity_id, outcome, ip, user_agent, meta)
         VALUES (:uid, :action, 'chatbot', :entity, :outcome, :ip, :ua, :meta)"
    )->execute([
        ':uid' => isset($user->user_id) ? (int) $user->user_id : null,
        ':action' => 'chatbot.' . $intent['intent'],
        ':entity' => $intent['intent'],
        ':outcome' => $response['success'] ? 'success' : 'failure',
        ':ip' => security_client_ip(),
        ':ua' => $_SERVER['HTTP_USER_AGENT'] ?? '',
        ':meta' => json_encode(['intent' => $intent, 'channel' => $channel, 'response' => $response]),
    ]);
} catch (Throwable $e) {
    error_log('Chatbot audit log failed: ' . $e->getMessage());
}

echo json_encode($response);
exit();