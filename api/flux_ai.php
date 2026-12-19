<?php
// api/flux_ai.php
// JUMP FLUX AI: conversations, chat (provider-independent), and learning captures.
// Secure, role-aware, server-side.

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/security.php';
require_once __DIR__ . '/../config/audit.php';
require_once __DIR__ . '/../config/permissions.php';
require_once __DIR__ . '/../config/flux_ai.php';
require_once __DIR__ . '/../config/faq.php';
require_once __DIR__ . '/../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;
$userId = (int) $user->user_id;
$method = $_SERVER['REQUEST_METHOD'];

function flux_json(int $status, array $payload, array $headers = []): void
{
    security_json_response($status, $payload, $headers);
}

function flux_actor_array($user): array
{
    $a = (array) $user;
    // normalize keys expected by permission helpers
    if (!isset($a['id']) && isset($a['user_id'])) $a['id'] = $a['user_id'];
    if (!isset($a['role']) && isset($a['legacy_role'])) $a['role'] = $a['legacy_role'];
    return $a;
}

$actor = flux_actor_array($user);

function flux_get_conversation(int $id, int $userId): ?array
{
    $row = getCollection('flux_conversations')->findOne(['legacy_id' => $id, 'user_id' => $userId]);
    return $row ? docToArray($row) : null;
}

function flux_conversation_payload(array $row): array
{
    return [
        'id' => (int) ($row['legacy_id'] ?? ($row['id'] ?? 0)),
        'title' => (string) ($row['title'] ?? ''),
        'created_at' => (string) normalize_bson($row['created_at'] ?? ''),
        'updated_at' => (string) normalize_bson($row['updated_at'] ?? ''),
    ];
}

function flux_message_payload(array $row): array
{
    $meta = null;
    if (isset($row['meta']) && $row['meta'] !== null && $row['meta'] !== '') {
        $decoded = json_decode((string) $row['meta'], true);
        $meta = is_array($decoded) ? $decoded : null;
    }
    return [
        'id' => (int) ($row['legacy_id'] ?? ($row['id'] ?? 0)),
        'role' => (string) ($row['role'] ?? ''),
        'content' => (string) ($row['content'] ?? ''),
        'created_at' => (string) normalize_bson($row['created_at'] ?? ''),
        'meta' => $meta,
    ];
}

function flux_log_usage(?int $userId, ?int $conversationId, array $cfg, array $result, string $status, ?string $error = null): void
{
    try {
        $usage = is_array($result['usage'] ?? null) ? $result['usage'] : [];
        db_insert('flux_usage_logs', [
            'user_id' => $userId,
            'conversation_id' => $conversationId,
            'provider' => $cfg['provider'] ?? null,
            'model' => $cfg['model'] ?? null,
            'prompt_tokens' => $usage['prompt_tokens'] ?? null,
            'completion_tokens' => $usage['completion_tokens'] ?? null,
            'total_tokens' => $usage['total_tokens'] ?? null,
            'latency_ms' => isset($result['latency_ms']) ? (int) $result['latency_ms'] : null,
            'status' => substr($status, 0, 20),
            'error_message' => $error !== null ? substr($error, 0, 255) : null,
        ]);
    } catch (Throwable $e) {
        error_log('FLUX usage log failed: ' . $e->getMessage());
    }
}

function flux_is_unanswered_like(string $content): bool
{
    $c = mb_strtolower($content);
    $markers = [
        'i do not have', "i don't have", 'not available', 'unavailable',
        'cannot access', "can't access", 'no specific database records',
        'no records were retrieved', 'missing', 'not configured', 'connect the ai service',
    ];
    foreach ($markers as $m) {
        if (mb_strpos($c, $m) !== false) return true;
    }
    return false;
}

/**
 * Persist a message and return its integer id.
 */
function flux_insert_message(int $conversationId, int $userId, string $role, string $content, ?array $meta = null): int
{
    $insert = db_insert('flux_messages', [
        'conversation_id' => $conversationId,
        'user_id' => $userId,
        'role' => $role,
        'content' => $content,
        'meta' => $meta === null ? null : json_encode($meta, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
    ]);
    return (int) $insert['id'];
}

function flux_capture(int $userId, ?int $conversationId, ?int $messageId, ?string $question, ?string $response, string $type, ?string $detail): void
{
    try {
        db_insert('flux_learning_captures', [
            'user_id' => $userId,
            'conversation_id' => $conversationId,
            'message_id' => $messageId,
            'question' => $question,
            'assistant_response' => $response,
            'capture_type' => $type,
            'detail' => $detail,
            'status' => 'pending_review',
        ]);
    } catch (Throwable $e) {
        // best effort
    }
}

$cfg = flux_ai_config();

if ($method === 'GET') {
    $action = isset($_GET['action']) ? strtolower(trim((string) $_GET['action'])) : 'status';

    if ($action === 'status' || $action === '') {
        $configured = flux_ai_is_configured($cfg);
        flux_json(200, [
            'configured' => $configured,
            'provider' => $cfg['provider'],
            'model' => $configured ? $cfg['model'] : null,
            'message' => $configured
                ? 'JUMP FLUX AI is ready.'
                : 'JUMP FLUX AI is not configured. Set FLUX_AI_PROVIDER, FLUX_AI_API_KEY, and FLUX_AI_MODEL to enable live, data-aware responses.',
        ]);
    }

    if ($action === 'conversations') {
        $conversations = [];
        $cursor = getCollection('flux_conversations')->find(
            ['user_id' => $userId],
            ['sort' => ['updated_at' => -1, 'legacy_id' => -1], 'limit' => 100]
        );
        foreach ($cursor as $row) {
            $conversations[] = flux_conversation_payload(docToArray($row));
        }
        flux_json(200, ['conversations' => $conversations]);
    }

    if ($action === 'conversation') {
        $id = filter_var($_GET['id'] ?? 0, FILTER_VALIDATE_INT);
        if ($id === false || $id < 1) flux_json(400, ['message' => 'A valid conversation id is required.']);
        $conv = flux_get_conversation((int) $id, $userId);
        if (!$conv) flux_json(404, ['message' => 'Conversation not found.']);

        $messages = [];
        $cursor = getCollection('flux_messages')->find(
            ['conversation_id' => (int) $id, 'user_id' => $userId],
            ['sort' => ['legacy_id' => 1]]
        );
        foreach ($cursor as $row) {
            $messages[] = flux_message_payload(docToArray($row));
        }

        flux_json(200, [
            'conversation' => flux_conversation_payload($conv),
            'messages' => $messages,
        ]);
    }

    if ($action === 'suggestions') {
        flux_json(200, [
            'suggestions' => [
                'How much rent did we collect this month?',
                'Which tenants are behind on rent?',
                'Which properties have vacancies?',
                'What are our total monthly expenses?',
                'Which property generates the highest rental income?',
                'How many leases expire next month?',
                'What maintenance cases remain unresolved?',
                'How is the overall portfolio performing?',
            ],
        ]);
    }

    flux_json(400, ['message' => 'Unsupported action.']);
}

if ($method !== 'POST') {
    flux_json(405, ['message' => 'Method not allowed.'], ['Allow' => 'GET, POST']);
}

$data = json_decode(file_get_contents('php://input'));
if (!is_object($data)) {
    flux_json(400, ['message' => 'Invalid request body.']);
}

$action = isset($data->action) ? strtolower(trim((string) $data->action)) : '';

if ($action === 'conversation_create') {
    $title = isset($data->title) ? security_clean_text((string) $data->title, 120) : 'New conversation';
    if ($title === '') $title = 'New conversation';

    $insert = db_insert('flux_conversations', ['user_id' => $userId, 'title' => $title]);
    $id = (int) $insert['id'];
    $conv = flux_get_conversation($id, $userId);

    audit_log($userId, 'flux.conversation_created', ['entity_type' => 'flux_conversation', 'entity_id' => $id]);
    flux_json(201, ['conversation' => flux_conversation_payload($conv ?? ['legacy_id' => $id, 'title' => $title])]);
}

if ($action === 'conversation_update') {
    $id = filter_var($data->id ?? 0, FILTER_VALIDATE_INT);
    $title = isset($data->title) ? security_clean_text((string) $data->title, 120) : '';
    if ($id === false || $id < 1 || $title === '') flux_json(400, ['message' => 'A valid id and title are required.']);
    $conv = flux_get_conversation((int) $id, $userId);
    if (!$conv) flux_json(404, ['message' => 'Conversation not found.']);

    getCollection('flux_conversations')->updateOne(
        ['legacy_id' => (int) $id, 'user_id' => $userId],
        ['$set' => ['title' => $title, 'updated_at' => new DateTime()]]
    );
    $conv = flux_get_conversation((int) $id, $userId);
    audit_log($userId, 'flux.conversation_renamed', ['entity_type' => 'flux_conversation', 'entity_id' => (int) $id]);
    flux_json(200, ['conversation' => flux_conversation_payload($conv)]);
}

if ($action === 'conversation_delete') {
    $id = filter_var($data->id ?? 0, FILTER_VALIDATE_INT);
    if ($id === false || $id < 1) flux_json(400, ['message' => 'A valid conversation id is required.']);
    $conv = flux_get_conversation((int) $id, $userId);
    if (!$conv) flux_json(404, ['message' => 'Conversation not found.']);

    getCollection('flux_conversations')->deleteOne(['legacy_id' => (int) $id, 'user_id' => $userId]);
    getCollection('flux_messages')->deleteMany(['conversation_id' => (int) $id, 'user_id' => $userId]);
    audit_log($userId, 'flux.conversation_deleted', ['entity_type' => 'flux_conversation', 'entity_id' => (int) $id]);
    flux_json(200, ['message' => 'Conversation deleted.']);
}

if ($action === 'conversation_clear') {
    $id = filter_var($data->id ?? 0, FILTER_VALIDATE_INT);
    if ($id === false || $id < 1) flux_json(400, ['message' => 'A valid conversation id is required.']);
    $conv = flux_get_conversation((int) $id, $userId);
    if (!$conv) flux_json(404, ['message' => 'Conversation not found.']);

    getCollection('flux_messages')->deleteMany(['conversation_id' => (int) $id, 'user_id' => $userId]);
    getCollection('flux_conversations')->updateOne(
        ['legacy_id' => (int) $id, 'user_id' => $userId],
        ['$set' => ['updated_at' => new DateTime()]]
    );
    audit_log($userId, 'flux.conversation_cleared', ['entity_type' => 'flux_conversation', 'entity_id' => (int) $id]);
    flux_json(200, ['message' => 'Conversation cleared.']);
}

if ($action === 'chat') {
    $message = isset($data->message) ? trim((string) $data->message) : '';
    if ($message === '') flux_json(400, ['message' => 'A message is required.']);
    $message = security_clean_text($message, 4000);
    if ($message === '') flux_json(400, ['message' => 'A message is required.']);

    // Rate limit (per user)
    $bucket = 'flux_chat';
    $ident = 'user:' . $userId . ':ip:' . security_client_ip();
    $retry = security_rate_limit_retry($bucket, $ident);
    if ($retry > 0) {
        flux_json(429, ['message' => 'Too many requests. Please try again shortly.', 'retry_after' => $retry], ['Retry-After' => (string) $retry]);
    }
    $lock = security_rate_limit_hit($bucket, $ident, max(1, (int) $cfg['rate_limit_per_minute']), 60, 60);
    if ($lock > 0) {
        flux_json(429, ['message' => 'Too many requests. Please try again shortly.', 'retry_after' => $lock], ['Retry-After' => (string) $lock]);
    }

    // Resolve/create conversation
    $conversationId = filter_var($data->conversation_id ?? 0, FILTER_VALIDATE_INT);
    $conv = null;
    if ($conversationId !== false && $conversationId > 0) {
        $conv = flux_get_conversation((int) $conversationId, $userId);
        if (!$conv) flux_json(404, ['message' => 'Conversation not found.']);
    } else {
        $title = mb_substr($message, 0, 42) . (mb_strlen($message) > 42 ? '…' : '');
        $insert = db_insert('flux_conversations', ['user_id' => $userId, 'title' => $title !== '' ? $title : 'New conversation']);
        $conversationId = (int) $insert['id'];
        $conv = flux_get_conversation($conversationId, $userId);
    }

    // Persist user message
    $userMessageId = flux_insert_message((int) $conversationId, $userId, 'user', $message);

    // If title is default and this is first meaningful message, update title
    $conversationsCol = getCollection('flux_conversations');
    if ($conv && ($conv['title'] === 'New conversation')) {
        $title = mb_substr($message, 0, 42) . (mb_strlen($message) > 42 ? '…' : '');
        $conversationsCol->updateOne(
            ['legacy_id' => (int) $conversationId, 'user_id' => $userId],
            ['$set' => ['title' => $title, 'updated_at' => new DateTime()]]
        );
        $conv['title'] = $title;
    } else {
        $conversationsCol->updateOne(
            ['legacy_id' => (int) $conversationId, 'user_id' => $userId],
            ['$set' => ['updated_at' => new DateTime()]]
        );
    }

    $faqAnswer = faq_answer_for_question($message);
    if ($faqAnswer !== null) {
        $assistantMessageId = flux_insert_message(
            (int) $conversationId,
            $userId,
            'assistant',
            $faqAnswer['answer'],
            ['type' => 'faq', 'faq_id' => $faqAnswer['faq_id']]
        );

        audit_log($userId, 'flux.faq_answered', [
            'entity_type' => 'flux_conversation',
            'entity_id' => (int) $conversationId,
            'meta' => ['faq_id' => $faqAnswer['faq_id']],
        ]);

        flux_json(200, [
            'conversation' => flux_conversation_payload(flux_get_conversation((int) $conversationId, $userId) ?: $conv),
            'user_message' => ['id' => $userMessageId, 'role' => 'user', 'content' => $message, 'created_at' => date('c')],
            'assistant_message' => [
                'id' => $assistantMessageId,
                'role' => 'assistant',
                'content' => $faqAnswer['answer'],
                'created_at' => date('c'),
                'meta' => ['type' => 'faq', 'faq_id' => $faqAnswer['faq_id']],
            ],
            'configured' => flux_ai_is_configured($cfg),
        ]);
    }

    // Not configured: return clear setup message (do NOT simulate real AI response).
    if (!flux_ai_is_configured($cfg)) {
        $requestId = faq_queue_assistance($userId, $message);
        $setup = "JUMP FLUX AI is not configured yet.\n\n"
            . "To enable live, data-aware responses, a server administrator must configure the AI provider (FLUX_AI_PROVIDER, FLUX_AI_API_KEY, FLUX_AI_MODEL, and FLUX_AI_BASE_URL/FLUX_AI_API_VERSION if required) in the server environment, then reload the service.\n\n"
            . "Your question has also been queued for property-team assistance (request {$requestId}).";

        $assistance = ['status' => 'queued', 'request_id' => $requestId];
        $assistantMessageId = flux_insert_message((int) $conversationId, $userId, 'assistant', $setup, [
            'type' => 'setup_required',
            'assistance' => $assistance,
        ]);

        audit_log($userId, 'flux.chat_unconfigured', ['entity_type' => 'flux_conversation', 'entity_id' => (int) $conversationId]);

        flux_json(200, [
            'conversation' => flux_conversation_payload(flux_get_conversation((int) $conversationId, $userId) ?: $conv),
            'user_message' => ['id' => $userMessageId, 'role' => 'user', 'content' => $message, 'created_at' => date('c')],
            'assistant_message' => [
                'id' => $assistantMessageId,
                'role' => 'assistant',
                'content' => $setup,
                'created_at' => date('c'),
                'meta' => ['type' => 'setup_required', 'assistance' => $assistance],
            ],
            'configured' => false,
        ]);
    }

    // Build context and call model
    $context = flux_ai_build_context(null, $actor, $message);
    $system = flux_ai_system_prompt($actor, $context);

    // Recent history (last ~12 messages) for continuity
    $history = [];
    $histCursor = getCollection('flux_messages')->find(
        ['conversation_id' => (int) $conversationId, 'user_id' => $userId, 'legacy_id' => ['$lt' => $userMessageId]],
        ['sort' => ['legacy_id' => -1], 'limit' => 12]
    );
    foreach ($histCursor as $h) {
        $history[] = docToArray($h);
    }
    $history = array_reverse($history);

    $messages = [['role' => 'system', 'content' => $system]];
    foreach ($history as $h) {
        $r = $h['role'] ?? '';
        if (!in_array($r, ['user', 'assistant'], true)) continue;
        $messages[] = ['role' => $r, 'content' => (string) ($h['content'] ?? '')];
    }
    $messages[] = ['role' => 'user', 'content' => $message];

    $result = flux_ai_call($messages, $cfg);

    if (!($result['ok'] ?? false)) {
        $errCode = (string) ($result['error'] ?? 'provider_error');
        $requestId = faq_queue_assistance($userId, $message);
        $friendly = "I couldn’t complete that request right now because the AI service is unavailable. Your question has been queued for property-team assistance (request {$requestId}).";
        if ($errCode === 'not_configured') {
            $friendly = "JUMP FLUX AI is not configured yet. Your question has been queued for property-team assistance (request {$requestId}).";
        }

        $assistance = ['status' => 'queued', 'request_id' => $requestId];
        $assistantMessageId = flux_insert_message((int) $conversationId, $userId, 'assistant', $friendly, [
            'type' => 'error',
            'error' => $errCode,
            'assistance' => $assistance,
        ]);

        flux_log_usage($userId, (int) $conversationId, $cfg, $result, 'error', $errCode);
        audit_log($userId, 'flux.chat_error', ['entity_type' => 'flux_conversation', 'entity_id' => (int) $conversationId, 'outcome' => 'failure', 'meta' => ['error' => $errCode]]);

        // Capture as potential learning signal (service/answer issue)
        flux_capture($userId, (int) $conversationId, $assistantMessageId, $message, $friendly, 'unanswered', 'provider_error:' . $errCode);

        flux_json(200, [
            'conversation' => flux_conversation_payload(flux_get_conversation((int) $conversationId, $userId) ?: $conv),
            'user_message' => ['id' => $userMessageId, 'role' => 'user', 'content' => $message, 'created_at' => date('c')],
            'assistant_message' => [
                'id' => $assistantMessageId,
                'role' => 'assistant',
                'content' => $friendly,
                'created_at' => date('c'),
                'meta' => ['type' => 'error', 'error' => $errCode, 'assistance' => $assistance],
            ],
            'configured' => true,
            'error' => $errCode,
        ]);
    }

    $answer = (string) $result['content'];
    $needsAssistance = flux_is_unanswered_like($answer);
    $assistance = null;
    if ($needsAssistance) {
        $requestId = faq_queue_assistance($userId, $message);
        $assistance = ['status' => 'queued', 'request_id' => $requestId];
        $answer .= "\n\nI could not confidently resolve this. Your question has been queued for property-team assistance (request {$requestId}).";
    }
    $assistantMeta = ['type' => $needsAssistance ? 'handoff' : 'answer'];
    if ($assistance !== null) {
        $assistantMeta['assistance'] = $assistance;
    }
    $assistantMessageId = flux_insert_message((int) $conversationId, $userId, 'assistant', $answer, $assistantMeta);

    flux_log_usage($userId, (int) $conversationId, $cfg, $result, 'success', null);
    audit_log($userId, 'flux.chat', ['entity_type' => 'flux_conversation', 'entity_id' => (int) $conversationId, 'meta' => ['provider' => $cfg['provider'], 'model' => $cfg['model']]]);

    // "Learn from past mistakes": capture likely-unanswered responses for review.
    if ($needsAssistance) {
        flux_capture($userId, (int) $conversationId, $assistantMessageId, $message, $answer, 'unanswered', 'auto_detected_unavailable_or_unanswered');
    }

    flux_json(200, [
        'conversation' => flux_conversation_payload(flux_get_conversation((int) $conversationId, $userId) ?: $conv),
        'user_message' => ['id' => $userMessageId, 'role' => 'user', 'content' => $message, 'created_at' => date('c')],
        'assistant_message' => [
            'id' => $assistantMessageId,
            'role' => 'assistant',
            'content' => $answer,
            'created_at' => date('c'),
            'meta' => $assistantMeta,
        ],
        'configured' => true,
    ]);
}

if ($action === 'capture' || $action === 'feedback') {
    $conversationId = filter_var($data->conversation_id ?? 0, FILTER_VALIDATE_INT);
    $messageId = filter_var($data->message_id ?? 0, FILTER_VALIDATE_INT);
    $question = isset($data->question) ? security_clean_text((string) $data->question, 2000) : null;
    $assistantResponse = isset($data->assistant_response) ? security_clean_text((string) $data->assistant_response, 8000) : null;
    $captureType = isset($data->capture_type) ? security_clean_text((string) $data->capture_type, 40) : 'feedback';
    $detail = isset($data->detail) ? security_clean_text((string) $data->detail, 2000) : null;

    $allowedTypes = ['unanswered', 'correction', 'feedback', 'mistake'];
    if (!in_array($captureType, $allowedTypes, true)) $captureType = 'feedback';

    // If conversation provided, ensure ownership
    if ($conversationId !== false && $conversationId > 0) {
        $conv = flux_get_conversation((int) $conversationId, $userId);
        if (!$conv) flux_json(404, ['message' => 'Conversation not found.']);
    } else {
        $conversationId = null;
    }
    if ($messageId === false || $messageId < 1) $messageId = null;

    try {
        $insert = db_insert('flux_learning_captures', [
            'user_id' => $userId,
            'conversation_id' => $conversationId,
            'message_id' => $messageId,
            'question' => $question !== '' ? $question : null,
            'assistant_response' => $assistantResponse !== '' ? $assistantResponse : null,
            'capture_type' => $captureType,
            'detail' => $detail !== '' ? $detail : null,
            'status' => 'pending_review',
        ]);
        $id = (int) $insert['id'];
        audit_log($userId, 'flux.learning_captured', ['entity_type' => 'flux_learning_capture', 'entity_id' => $id, 'meta' => ['type' => $captureType]]);
        flux_json(201, ['message' => 'Feedback captured for review.', 'id' => $id]);
    } catch (Throwable $e) {
        error_log('FLUX capture failed: ' . $e->getMessage());
        flux_json(500, ['message' => 'Could not capture feedback right now.']);
    }
}

flux_json(400, ['message' => 'Unsupported action.']);
