<?php
require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/permissions.php';
require_once __DIR__ . '/../../config/audit.php';
require_once __DIR__ . '/../../config/sms.php';
require_once __DIR__ . '/../../config/mailer.php';
require_once __DIR__ . '/../../config/jwt.php';
require_once __DIR__ . '/../../config/sessions.php';

$data = json_decode(file_get_contents("php://input"), true);

if (!is_array($data)
    || !isset($data['full_name']) || !is_string($data['full_name']) || trim($data['full_name']) === ''
    || !isset($data['email']) || !is_string($data['email']) || trim($data['email']) === ''
    || !isset($data['password']) || !is_string($data['password'])) {
    security_json_response(400, ["message" => "Full name, email, password, and phone number are required."]);
}

$fullName = security_clean_text(trim((string) $data['full_name']));
$email = strtolower(trim((string) $data['email']));
$password = (string) $data['password'];

if (getCollection('users')->findOne(['email' => $email])) {
    security_json_response(409, ["message" => "An account with this email already exists."]);
}
$phoneValue = $data['phone_number'] ?? $data['phone'] ?? '';
if (!is_string($phoneValue) || trim($phoneValue) === '') {
    security_json_response(400, ["message" => "Full name, email, password, and phone number are required."]);
}
$phone = sms_normalize_phone((string) $phoneValue);

if ($phone === null) {
    security_json_response(400, ["message" => "Invalid phone number. Use E.164 format (e.g. +27821234567)."]);
}

if (!security_is_email($email)) {
    security_json_response(400, ["message" => "Please enter a valid email address."]);
}

$passwordError = security_validate_password($password);
if ($passwordError) {
    security_json_response(400, ["message" => $passwordError]);
}

$ip = security_client_ip();
$rateCol = getCollection('rate_limits');
$now = new DateTime();

$ipLock = $rateCol->findOne([
    'bucket' => 'register_ip',
    'identifier' => hash('sha256', 'register|ip|' . $ip),
    'locked_until' => ['$gt' => $now],
]);
if ($ipLock) {
    security_json_response(429, ["message" => "Too many registration attempts. Please try again later."]);
}

$usersCol = getCollection('users');

if ($usersCol->findOne(['email' => $email])) {
    security_json_response(409, ["message" => "An account with this email already exists."]);
}

if ($usersCol->findOne(['phone_number' => $phone])) {
    security_json_response(409, ["message" => "An account with this phone number already exists."]);
}

$passwordHash = security_hash_password($password);

$emailVerifyToken = bin2hex(random_bytes(32));
$emailVerifyExpires = (clone $now)->modify('+24 hours');

$phoneVerifyToken = bin2hex(random_bytes(32));
$phoneOtpCode = sms_generate_otp();
$phoneOtpHash = sms_hash_otp($phoneOtpCode);
$phoneVerifyExpires = (clone $now)->modify('+10 minutes');

$userDoc = [
    'full_name' => $fullName,
    'email' => $email,
    'password_hash' => $passwordHash,
    'phone_number' => $phone,
    'role' => 'tenant',
    'staff_role' => null,
    'account_type' => 'tenant',
    'is_active' => 1,
    'token_version' => 0,
    'mfa_enabled' => 0,
    'sms_mfa_enabled' => 0,
    'permissions' => [],
    'email_verified' => false,
    'phone_verified' => false,
    'email_verify_token' => $emailVerifyToken,
    'email_verify_expires_at' => $emailVerifyExpires,
    'phone_verify_token' => $phoneVerifyToken,
    'phone_verify_token_hash' => $phoneOtpHash,
    'phone_verify_expires_at' => $phoneVerifyExpires,
    'sms_otp_hash' => null,
    'sms_otp_expires_at' => null,
    'sms_otp_attempts' => 0,
    'created_at' => new DateTime(),
    'updated_at' => new DateTime(),
];

$insert = db_insert('users', $userDoc);
$userId = (int) $insert['id'];

$rateCol->updateOne(
    ['bucket' => 'register_ip', 'identifier' => hash('sha256', 'register|ip|' . $ip)],
    ['$inc' => ['attempts' => 1], '$set' => ['window_start' => $now, 'locked_until' => null]],
    ['upsert' => true]
);

$frontendUrl = getenv('FRONTEND_URL') ?: 'https://jumpproptech-frontend.vercel.app';
$verifyEmailUrl = $frontendUrl . '/verify-email?token=' . urlencode($emailVerifyToken);

$emailSubject = 'Verify your email address - Jump PropTech';
$userFullNameEscaped = htmlspecialchars($fullName);
$verifyEmailUrlEscaped = htmlspecialchars($verifyEmailUrl);

$emailBody = <<<HTML
<!DOCTYPE html>
<html>
<body style="font-family: Arial, sans-serif; line-height: 1.6; color: #333;">
    <div style="max-width: 600px; margin: 40px auto; padding: 20px; background: #ffffff; border-radius: 8px; border: 1px solid #e5e5e5;">
        <h2 style="color: #c5a059;">Verify Your Email Address</h2>
        <p>Hello <strong>$userFullNameEscaped</strong>,</p>
        <p>Thank you for registering with Jump PropTech. Please verify your email address by clicking the button below:</p>
        <p style="text-align: center; margin: 30px 0;">
            <a href="$verifyEmailUrlEscaped" style="background-color: #c5a059; color: #ffffff; padding: 12px 24px; text-decoration: none; border-radius: 4px; font-weight: bold;">Verify Email</a>
        </p>
        <p>Or copy and paste this link into your browser:</p>
        <p style="word-break: break-all; color: #666; font-size: 14px;">$verifyEmailUrlEscaped</p>
        <p>This link will expire in 24 hours.</p>
        <p>If you didn't create an account with Jump PropTech, please ignore this email.</p>
        <hr style="border: none; border-top: 1px solid #e5e5e5; margin: 20px 0;">
        <p style="color: #888; font-size: 12px;">Jump PropTech &copy; 2026</p>
    </div>
</body>
</html>
HTML;

$emailSent = sendEmail($email, $emailSubject, $emailBody);

$smsResult = sms_send_otp($phone, $phoneOtpCode, 'registration');

if (!$emailSent) {
    error_log("Registration email failed for {$email}");
}

if (!$smsResult['success']) {
    error_log("Registration SMS failed for {$phone}: {$smsResult['message']}");
}

$sms_rate_limit_hit = sms_rate_limit_hit($phone, $ip);

audit_log((int) $userId, 'auth.user_registered', [
    'entity_type' => 'user',
    'entity_id' => (int) $userId,
    'outcome' => 'success',
    'meta' => ['email_verified' => false, 'phone_verified' => false],
]);

audit_log($userId, 'auth.login.success', [
    'actor_email' => $email,
    'meta' => ['role' => 'tenant', 'registration' => true],
]);
$mint = jwt_mint_access_token([
    'id' => $userId,
    'role' => 'tenant',
    'token_version' => 0,
]);
session_record($mint);

security_json_response(201, [
    'message' => 'Account created. Please verify your email and phone number before logging in.',
    'requires_email_verification' => true,
    'requires_phone_verification' => true,
    'email_sent' => $emailSent,
    'sms_sent' => $smsResult['success'],
    'token' => $mint['token'],
    'user' => permission_user_payload([
        'id' => $userId,
        'full_name' => $fullName,
        'email' => $email,
        'role' => 'tenant',
        'staff_role' => null,
        'account_type' => 'tenant',
        'permissions' => [],
    ]),
]);