<?php
// api/chatbot.php
//
// Intelligent Chatbot API - PHP Proxy to Node.js Chatbot Service
//
// Proxies requests to the Node.js chatbot microservice running on port 3001.
// This avoids CORS issues and keeps the frontend calling /api/chatbot.php.
// Both PHP and Node.js share the same MongoDB database and JWT secret.

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/security.php';
require_once __DIR__ . '/../config/audit.php';
require_once __DIR__ . '/../middleware/check_role.php';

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

if ($message === '') {
    security_json_response(400, ['message' => 'Message is required.']);
}

// Build payload for Node.js chatbot
$payload = json_encode([
    'message' => $message,
    'channel' => $channel,
    'user_id' => isset($user->user_id) ? (int) $user->user_id : null,
    'email' => isset($user->email) ? (string) $user->email : null,
    'full_name' => isset($user->full_name) ? (string) $user->full_name : null
]);

// Proxy to Node.js chatbot service
$ch = curl_init();
$nodeUrl = getenv('CHATBOT_API_URL') ?: 'http://127.0.0.1:3001/chatbot';

curl_setopt_array($ch, [
    CURLOPT_URL => $nodeUrl,
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_POST => true,
    CURLOPT_POSTFIELDS => $payload,
    CURLOPT_HTTPHEADER => [
        'Content-Type: application/json',
        'Authorization: ' . (isset($_SERVER['HTTP_AUTHORIZATION']) ? $_SERVER['HTTP_AUTHORIZATION'] : ''),
        'Accept: application/json'
    ],
    CURLOPT_TIMEOUT => 10,
    CURLOPT_CONNECTTIMEOUT => 5
]);

$response = curl_exec($ch);
$httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
$curlError = curl_error($ch);
curl_close($ch);

if ($curlError) {
    error_log('Chatbot proxy cURL error: ' . $curlError);
    security_json_response(502, ['message' => 'Chatbot service unavailable.']);
}

if ($httpCode !== 200) {
    security_json_response($httpCode, ['message' => 'Chatbot service error.']);
}

header('Content-Type: application/json');
echo $response;
exit();