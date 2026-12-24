/eff<?php

require_once __DIR__ . '/db.php';
require_once __DIR__ . '/security.php';
require_once __DIR__ . '/audit.php';

/**
 * Return the FAQ answer for a supported, directly phrased question.
 *
 * @return array{faq_id:string,answer:string}|null
 */
function faq_answer_for_question(string $question): ?array
{
    $faqs = [
        [
            'id' => 'rent',
            'pattern' => '/\b(?:how do i|how can i)\s+(?:check|pay|view|see)\s+(?:my\s+)?rent\b|\b(?:rent|payment)\s+(?:amount|due date|balance)\b/i',
            'answer' => 'Your rent amount and due date are set by your lease. Check the Payments section or your lease for details. If you need help with a payment, request assistance from your property team.',
        ],
        [
            'id' => 'maintenance',
            'pattern' => '/\b(?:how do i|how can i)\s+(?:report|submit|request)\s+(?:a\s+)?(?:maintenance|repair)\b|\b(?:report|submit)\s+(?:a\s+)?(?:leak|broken|damage)\b/i',
            'answer' => 'Submit a maintenance request in the Maintenance section and include a clear description of the problem. For urgent issues, request assistance from your property team.',
        ],
        [
            'id' => 'lease',
            'pattern' => '/\bwhere\s+(?:can|do)\s+i\s+(?:find|view|get)\s+(?:my\s+)?(?:lease|contract|agreement)\b/i',
            'answer' => 'Check the lease or documents area in your account. If your lease is not available there, request assistance from your property team.',
        ],
        [
            'id' => 'messages',
            'pattern' => '/\bhow\s+(?:do|can)\s+i\s+contact\s+(?:my\s+)?(?:landlord|property\s+manager|property\s+team)\b/i',
            'answer' => 'Use the AI Assistant section to ask a question. If it cannot help, your request will be queued for the property team.',
        ],
        [
            'id' => 'password',
            'pattern' => '/\bhow\s+(?:do|can)\s+i\s+(?:change|reset)\s+(?:my\s+)?password\b|\bforgot\s+password\b/i',
            'answer' => 'If you can sign in, use the Change Password option in your account. If you cannot sign in, use Forgot Password on the login screen.',
        ],
        [
            'id' => 'property',
            'pattern' => '/\bwhere\s+(?:can|do)\s+i\s+(?:see|find|view)\s+(?:my\s+)?(?:property|unit)\s+details\b/i',
            'answer' => 'Your available property and unit information is shown in your account. If details are missing or incorrect, request assistance from your property team.',
        ],
    ];

    foreach ($faqs as $faq) {
        if (preg_match($faq['pattern'], $question) === 1) {
            return ['faq_id' => $faq['id'], 'answer' => $faq['answer']];
        }
    }

    return null;
}

/**
 * Return the FAQ suggestions shown to users.
 *
 * @return array<array{id:string,question:string}>
 */
function faq_bot_questions(): array
{
    return [
        ['id' => 'rent', 'question' => 'How do I check or pay my rent?'],
        ['id' => 'maintenance', 'question' => 'How do I report a maintenance problem?'],
        ['id' => 'lease', 'question' => 'Where can I find my lease?'],
        ['id' => 'messages', 'question' => 'How do I contact my landlord or property manager?'],
        ['id' => 'password', 'question' => 'How do I change or reset my password?'],
        ['id' => 'property', 'question' => 'Where can I see my property or unit details?'],
    ];
}

/**
 * Queue an unanswered user question for authorized staff follow-up.
 */
function faq_queue_assistance(int $userId, string $question): int
{
    $insert = db_insert('faq_assistance_requests', [
        'user_id' => $userId,
        'question' => security_clean_text($question, 500),
        'status' => 'pending',
        'created_at' => new DateTime(),
    ]);

    $requestId = (int) $insert['id'];
    audit_log($userId, 'faq.assistance_requested', [
        'entity_type' => 'faq_assistance_request',
        'entity_id' => $requestId,
    ]);

    return $requestId;
}
