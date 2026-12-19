<?php
require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/security.php';
require_once __DIR__ . '/../config/permissions.php';
require_once __DIR__ . '/../config/faq.php';
require_once __DIR__ . '/../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;

$method = $_SERVER['REQUEST_METHOD'];
if ($method === 'GET') {
    if (isset($_GET['view']) && $_GET['view'] === 'assistance_queue') {
        permission_require($actor, 'messages.view');
        $requests = [];
        foreach (getCollection('faq_assistance_requests')->find(
            ['status' => 'pending'],
            ['sort' => ['created_at' => 1], 'limit' => 100]
        ) as $request) {
            $request = docToArray($request);
            $requests[] = [
                'id' => (int) ($request['legacy_id'] ?? 0),
                'user_id' => (int) ($request['user_id'] ?? 0),
                'question' => (string) ($request['question'] ?? ''),
                'created_at' => normalize_bson($request['created_at'] ?? null),
            ];
        }
        json_out(['requests' => $requests]);
        exit();
    }

    security_json_response(200, ['faqs' => faq_bot_questions()]);
}

if ($method !== 'POST') {
    security_json_response(405, ['message' => 'Method not allowed.'], ['Allow' => 'GET, POST']);
}

$data = json_decode(file_get_contents('php://input'));
if (!is_object($data) || !isset($data->question) || !is_string($data->question)) {
    security_json_response(400, ['message' => 'A question is required.']);
}

$question = security_clean_text($data->question, 500);
if ($question === '') {
    security_json_response(400, ['message' => 'A question is required.']);
}

$faqAnswer = faq_answer_for_question($question);
if ($faqAnswer !== null) {
    security_json_response(200, $faqAnswer);
}

$requestId = faq_queue_assistance((int) $user->user_id, $question);
security_json_response(200, [
    'faq_id' => null,
    'answer' => 'I could not confidently answer that. Your question has been queued for the property team to assist you.',
    'assistance' => [
        'status' => 'queued',
        'request_id' => $requestId,
    ],
]);
