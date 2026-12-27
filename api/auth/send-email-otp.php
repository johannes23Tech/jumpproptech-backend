<?php
// api/auth/send-email-otp.php
//
// Issues a 6-digit email verification code for an unverified account.
// The code is stored ONLY as a bcrypt hash — never plaintext — and expires
// after 10 minutes. Rate limited per IP and per email.
//
// Frontend flow:
//   POST { email }  ->  code sent by email  ->  user enters code on OTP screen
//
// Related: verify-email-otp.php

declare(strict_types=1);

require_once __DIR__ . '/../../config/db.php';
require_once __DIR__ . '/../../config/security.php';
require_once __DIR__ . '/../../config/mailer.php';
require_once __DIR__ . '/../../config/audit.php';

const EMAIL_OTP_EXPIRY_MINUTES = 10;
const EMAIL_OTP_MAX_PER_HOUR = 3;
const EMAIL_OTP_LOCK_SECONDS = 3600;

$data = json_decode(file_get_contents("php://input"), true);

if (!is_array($data)
    || !isset($data['email']) || !is_string($data['email']) || trim($data['email']) === '') {
    security_json_response(400, ['message' => 'Email address is required.']);
}

$email = strtolower(trim((string) $data['email']));

if (!security_is_email($email)) {
    security_json_response(400, ['message' => 'Please enter a valid email address.']);
}

$ip = security_client_ip();
$rateCol = getCollection('rate_limits');
$now = new DateTime();

// Enforce rate limits before doing any account lookup.
$retryAfter = max(
    security_rate_limit_retry('email_otp_ip', $ip),
    security_rate_limit_retry('email_otp_email', $email)
);

if ($retryAfter > 0) {
    audit_log(null, 'auth.email_otp.request_denied', [
        'actor_email' => $email,
        'outcome' => 'denied',
        'meta' => ['reason' => 'rate_limited'],
    ]);
    security_json_response(
        429,
        [
            'message' => 'Too many verification codes. Please try again later.',
            'retry_after' => $retryAfter,
        ],
        ['Retry-After' => (string) $retryAfter]
    );
}

$usersCol = getCollection('users');
$user = $usersCol->findOne(['email' => $email]);

// Never reveal whether an account exists. Return a generic success message.
if (!$user) {
    security_rate_limit_hit('email_otp_ip', $ip, EMAIL_OTP_MAX_PER_HOUR, 3600, EMAIL_OTP_LOCK_SECONDS);
    security_rate_limit_hit('email_otp_email', $email, EMAIL_OTP_MAX_PER_HOUR, 3600, EMAIL_OTP_LOCK_SECONDS);

    audit_log(null, 'auth.email_otp.request_denied', [
        'actor_email' => $email,
        'outcome' => 'denied',
        'meta' => ['reason' => 'no_account'],
    ]);

    security_json_response(200, [
        'message' => 'If an unverified account exists for this email, a verification code has been sent.',
    ]);
}

if ((int) ($user['email_verified'] ?? 0) === 1) {
    security_json_response(200, [
        'message' => 'This email address is already verified. Please log in.',
    ]);
}

// Generate a 6-digit numeric code and store only its bcrypt hash.
$code = str_pad((string) random_int(0, 999999), 6, '0', STR_PAD_LEFT);
$codeHash = password_hash($code, PASSWORD_BCRYPT, ['cost' => 10]);
$expiresAt = (clone $now)->modify('+' . EMAIL_OTP_EXPIRY_MINUTES . ' minutes');

$otpsCol = getCollection('email_otps');

// Invalidate any previous unverified codes for this email.
$otpsCol->deleteMany(['email' => $email, 'used' => false]);
$insertResult = $otpsCol->insertOne([
    'email' => $email,
    'code_hash' => $codeHash,
    'expires_at' => $expiresAt,
    'used' => false,
    'attempts' => 0,
    'created_at' => $now,
]);
$otpId = $insertResult->getInsertedId();

// Record rate-limit attempts (per IP and per email).
security_rate_limit_hit('email_otp_ip', $ip, EMAIL_OTP_MAX_PER_HOUR, 3600, EMAIL_OTP_LOCK_SECONDS);
security_rate_limit_hit('email_otp_email', $email, EMAIL_OTP_MAX_PER_HOUR, 3600, EMAIL_OTP_LOCK_SECONDS);

$frontendUrl = rtrim(getenv('FRONTEND_URL') ?: 'https://jumpproptech-frontend.vercel.app', '/');

$subject = 'Your Jump PropTech verification code';
$name = htmlspecialchars($user['full_name'] ?? 'there', ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$codeEscaped = htmlspecialchars($code, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$expiryMinutes = (string) EMAIL_OTP_EXPIRY_MINUTES;

$body = <<<HTML
<!DOCTYPE html>
<html>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif; line-height: 1.6; color: #1a1a1a; background: #F8F6F1; margin: 0; padding: 0;">
    <div style="max-width: 600px; margin: 40px auto; padding: 32px 24px; background: #ffffff; border: 1px solid #e8e4d8; border-radius: 16px;">
        <div style="text-align: center; margin-bottom: 24px;">
            <div style="font-size: 26px; font-weight: 800; letter-spacing: -0.5px; color: #171717;">JUMP<span style="color: #C5A46D;">PROPTECH</span></div>
            <div style="font-size: 12px; letter-spacing: 2px; text-transform: uppercase; color: #8a7f5e; margin-top: 4px;">Property Management, Elevated.</div>
        </div>
        <h2 style="color: #171717; margin: 0 0 12px; font-size: 20px;">Verify your email</h2>
        <p style="margin: 0 0 24px; color: #4a4a4a;">Hello <strong>{$name}</strong>,</p>
        <p style="margin: 0 0 24px; color: #4a4a4a;">Use the verification code below to confirm your email address and activate your Jump PropTech account:</p>
        <div style="text-align: center; margin: 32px 0;">
            <span style="display: inline-block; font-size: 34px; font-weight: 800; letter-spacing: 10px; color: #171717; background: #F8F6F1; border: 1px dashed #e8e4d8; border-radius: 10px; padding: 14px 28px; font-variant-numeric: tabular-nums;">{$codeEscaped}</span>
        </div>
        <p style="margin: 0 0 12px; color: #4a4a4a;">This code expires in {$expiryMinutes} minutes. If you didn't request it, you can safely ignore this email.</p>
        <hr style="border: none; border-top: 1px solid #e8e4d8; margin: 24px 0;">
        <p style="color: #8a7f5e; font-size: 12px; text-align: center;">Jump PropTech &copy; 2026</p>
    </div>
</body>
</html>
HTML;

$emailSent = sendEmail($email, $subject, $body);

// If delivery failed, discard the code so we never leave an unusable hash
// lying around, and tell the client so they can retry.
if (!$emailSent) {
    $otpsCol->deleteOne(['_id' => $otpId]);
}

audit_log((int) ($user['legacy_id'] ?? 0), 'auth.email_otp.requested', [
    'entity_type' => 'user',
    'entity_id' => (int) ($user['legacy_id'] ?? 0),
    'outcome' => $emailSent ? 'success' : 'failure',
    'meta' => ['email_sent' => $emailSent],
]);

if (!$emailSent) {
    security_json_response(502, [
        'message' => 'Could not send the verification code right now. Please try again shortly.',
        'email_sent' => false,
    ]);
}

security_json_response(200, [
    'message' => 'Verification code sent. Please check your email.',
    'email_sent' => true,
]);
