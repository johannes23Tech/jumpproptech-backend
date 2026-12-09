<?php
require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/mailer.php';
require_once __DIR__ . '/../../config/audit.php';

$data = json_decode(file_get_contents("php://input"), true);

if (!is_array($data)
    || !isset($data['email']) || !is_string($data['email']) || trim($data['email']) === '') {
    security_json_response(400, ['message' => 'Email is required.']);
}

$email = strtolower(trim((string) $data['email']));
$ip = security_client_ip();

$rateCol = getCollection('rate_limits');
$now = new DateTime();

$retryAfter = sms_rate_limit_retry($email, $ip);

if ($retryAfter > 0) {
    security_json_response(429, [
        'message' => 'Too many verification emails. Please try again later.',
        'retry_after' => $retryAfter,
    ]);
}

$usersCol = getCollection('users');
$user = $usersCol->findOne(['email' => $email]);

if (!$user || (int) ($user['email_verified'] ?? 0) === 1) {
    security_json_response(200, [
        'message' => 'If an unverified account exists for this email, a verification email has been sent.',
    ]);
}

$verifyToken = bin2hex(random_bytes(32));
$expiresAt = (clone $now)->modify('+24 hours');

$usersCol->updateOne(
    ['_id' => $user['_id']],
    [
        '$set' => [
            'email_verify_token' => $verifyToken,
            'email_verify_expires_at' => $expiresAt,
            'updated_at' => $now,
        ],
    ]
);

$frontendUrl = getenv('FRONTEND_URL') ?: 'https://jumpproptech-frontend.vercel.app';
$verifyUrl = $frontendUrl . '/verify-email?token=' . urlencode($verifyToken);

$userFullNameEscaped = htmlspecialchars($user['full_name'] ?? 'User');
$verifyUrlEscaped = htmlspecialchars($verifyUrl);

$subject = 'Verify your email address - Jump PropTech';
$body = <<<HTML
<!DOCTYPE html>
<html>
<body style="font-family: Arial, sans-serif; line-height: 1.6; color: #333;">
    <div style="max-width: 600px; margin: 40px auto; padding: 20px; background: #ffffff; border-radius: 8px; border: 1px solid #e5e5e5;">
        <h2 style="color: #c5a059;">Verify Your Email Address</h2>
        <p>Hello <strong>$userFullNameEscaped</strong>,</p>
        <p>Thank you for registering with Jump PropTech. Please verify your email address by clicking the button below:</p>
        <p style="text-align: center; margin: 30px 0;">
            <a href="$verifyUrlEscaped" style="background-color: #c5a059; color: #ffffff; padding: 12px 24px; text-decoration: none; border-radius: 4px; font-weight: bold;">Verify Email</a>
        </p>
        <p>Or copy and paste this link into your browser:</p>
        <p style="word-break: break-all; color: #666; font-size: 14px;">$verifyUrlEscaped</p>
        <p>This link will expire in 24 hours.</p>
        <p>If you didn't create an account with Jump PropTech, please ignore this email.</p>
        <hr style="border: none; border-top: 1px solid #e5e5e5; margin: 20px 0;">
        <p style="color: #888; font-size: 12px;">Jump PropTech &copy; 2026</p>
    </div>
</body>
</html>
HTML;

$emailSent = sendEmail($email, $subject, $body);

$sms_rate_limit_hit($email, $ip);

audit_log((int) ($user['legacy_id'] ?? 0), 'auth.email_verification_resent', [
    'entity_type' => 'user',
    'entity_id' => (int) ($user['legacy_id'] ?? 0),
    'outcome' => 'success'
]);

security_json_response(200, [
    'message' => 'Verification email sent. Please check your inbox.',
]);