<?php
// config/sms.php — SMS provider abstraction for OTP delivery
//
// Supports: Twilio (REST API), with dry-run mode for testing.
// Env vars:
//   SMS_PROVIDER=twilio|dryrun   (default: dryrun)
//   TWILIO_ACCOUNT_SID
//   TWILIO_AUTH_TOKEN
//   TWILIO_FROM_NUMBER           (e.g. +15551234567)
//   SMS_ALLOWED_COUNTRY_CODES    (comma-separated, e.g. "27,1,44" — default: 27 only)
//   SMS_DRYRUN_LOG_FILE          (default: sys_get_temp_dir().'/sms-dryrun.log')

declare(strict_types=1);

require_once __DIR__ . '/config.php';
require_once __DIR__ . '/security.php'; // provides SMS_* rate-limit constants
require_once __DIR__ . '/circuit_breaker.php';

// SMS_MAX_PER_HOUR_PER_PHONE, SMS_MAX_PER_HOUR_PER_IP, SMS_OTP_EXPIRY_SECONDS
// and SMS_OTP_MAX_ATTEMPTS are defined in config/security.php.

function sms_provider(): string
{
    return strtolower((string) (getenv('SMS_PROVIDER') ?: 'dryrun'));
}

function sms_allowed_country_codes(): array
{
    $raw = getenv('SMS_ALLOWED_COUNTRY_CODES') ?: '27';
    $codes = array_filter(array_map('trim', explode(',', $raw)));
    return array_values($codes);
}

function sms_normalize_phone(string $phone): ?string
{
    // Strip spaces, dashes, parentheses, dots
    $clean = preg_replace('/[\s\-\(\)\.]+/', '', $phone);

    if (strpos($clean, '0') === 0) {
        $clean = '+27' . substr($clean, 1);
    }
    // Must start with +
    if (strpos($clean, '+') !== 0) {
        $clean = '+' . $clean;
    }

    // E.164 validation: + followed by 1-15 digits, country code 1-9
    if (!preg_match('/^\+[1-9]\d{1,14}$/', $clean)) {
        return null;
    }

    // Check allowed country codes
    $allowed = sms_allowed_country_codes();
    $matched = false;
    foreach ($allowed as $code) {
        if (strpos($clean, '+' . $code) === 0) {
            $matched = true;
            break;
        }
    }
    if (!$allowed || !$matched) {
        return null;
    }

    return $clean;
}

function sms_dryrun_log(string $phone, string $message, string $type = 'otp'): void
{
    $logFile = getenv('SMS_DRYRUN_LOG_FILE') ?: (sys_get_temp_dir() . '/sms-dryrun.log');
    $entry = sprintf(
        "[%s] %s %s %s\n",
        date('c'),
        strtoupper($type),
        $phone,
        $message
    );
    @file_put_contents($logFile, $entry, FILE_APPEND | LOCK_EX);
}

/**
 * Send an SMS OTP message.
 *
 * @return array{success: bool, message: string, provider_message_id?: string}
 */
function sms_send_otp(string $phone, string $otpCode, string $type = 'otp'): array
{
    $provider = sms_provider();

    if ($provider === 'dryrun') {
        $msg = "Your Jump PropTech verification code is: {$otpCode}";
        sms_dryrun_log($phone, $msg, $type);
        return [
            'success' => true,
            'message' => 'SMS sent (dry-run mode — check sms-dryrun.log)',
            'provider_message_id' => 'dryrun-' . bin2hex(random_bytes(8)),
        ];
    }

    if ($provider === 'twilio') {
        $accountSid = getenv('TWILIO_ACCOUNT_SID');
        $authToken = getenv('TWILIO_AUTH_TOKEN');
        $fromNumber = getenv('TWILIO_FROM_NUMBER');

        if (!$accountSid || !$authToken || !$fromNumber) {
            return [
                'success' => false,
                'message' => 'SMS provider not configured.',
            ];
        }

        $breaker = get_circuit_breaker('sms', [
            'failure_threshold' => 3,
            'recovery_timeout' => 60,
            'timeout' => 10,
        ]);
        if (!$breaker->allow()) {
            return [
                'success' => false,
                'message' => 'SMS service temporarily unavailable. Please try again later.',
            ];
        }

        $url = "https://api.twilio.com/2010-04-01/Accounts/{$accountSid}/Messages.json";
        $body = [
            'From' => $fromNumber,
            'To' => $phone,
            'Body' => "Your Jump PropTech verification code is: {$otpCode}",
        ];

        try {
            $ch = curl_init($url);
            curl_setopt_array($ch, [
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_POST => true,
                CURLOPT_POSTFIELDS => http_build_query($body),
                CURLOPT_USERPWD => "{$accountSid}:{$authToken}",
                CURLOPT_HTTPHEADER => ['Content-Type: application/x-www-form-urlencoded'],
                CURLOPT_CONNECTTIMEOUT => 5,
                CURLOPT_TIMEOUT => 10,
            ]);
            $response = curl_exec($ch);
            $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
            $curlError = curl_error($ch);
            curl_close($ch);

            if ($curlError || $httpCode >= 400) {
                $breaker->record_failure();
                error_log("Twilio SMS failed (HTTP {$httpCode}): {$curlError}");
                return [
                    'success' => false,
                    'message' => 'Failed to send SMS. Please try again later.',
                ];
            }

            $decoded = json_decode($response, true);
            $breaker->record_success();
            return [
                'success' => true,
                'message' => 'SMS sent successfully.',
                'provider_message_id' => $decoded['sid'] ?? null,
            ];
        } catch (Throwable $e) {
            $breaker->record_failure();
            error_log("Twilio SMS exception: " . get_class($e));
            return [
                'success' => false,
                'message' => 'Failed to send SMS. Please try again later.',
            ];
        }
    }

    return [
        'success' => false,
        'message' => 'Unknown SMS provider.',
    ];
}

/**
 * Check SMS rate limits for a phone number + IP.
 * Returns number of seconds until retry allowed, or 0 if allowed.
 */
function sms_rate_limit_retry(string $phone, string $ip): int
{
    try {
        $col = getCollection('rate_limits');
        $now = new DateTime();

        // Per-phone limit
        $phoneDoc = $col->findOne([
            'bucket' => 'sms_phone',
            'identifier' => hash('sha256', 'sms|phone|' . $phone),
            'locked_until' => ['$gt' => $now],
        ]);
        if ($phoneDoc) {
            $lockedUntil = $phoneDoc['locked_until'] ?? null;
            if ($lockedUntil instanceof DateTime) {
                $retry = (int) ($lockedUntil->getTimestamp() - $now->getTimestamp());
                if ($retry > 0) {
                    return $retry;
                }
            }
        }

        // Per-IP limit
        $ipDoc = $col->findOne([
            'bucket' => 'sms_ip',
            'identifier' => hash('sha256', 'sms|ip|' . $ip),
            'locked_until' => ['$gt' => $now],
        ]);
        if ($ipDoc) {
            $lockedUntil = $ipDoc['locked_until'] ?? null;
            if ($lockedUntil instanceof DateTime) {
                $retry = (int) ($lockedUntil->getTimestamp() - $now->getTimestamp());
                if ($retry > 0) {
                    return $retry;
                }
            }
        }

        return 0;
    } catch (Throwable $e) {
        error_log('SMS rate limit read failed: ' . $e->getMessage());
        return 0; // Fail open
    }
}

/**
 * Record an SMS attempt and lock if threshold exceeded.
 */
function sms_rate_limit_hit(string $phone, string $ip): int
{
    try {
        $col = getCollection('rate_limits');
        $now = new DateTime();
        $windowStart = (clone $now)->modify('-3600 seconds');
        $lockUntil = (clone $now)->modify('+3600 seconds');

        // Per-phone
        $phoneKey = hash('sha256', 'sms|phone|' . $phone);
        $phoneDoc = $col->findOne(['bucket' => 'sms_phone', 'identifier' => $phoneKey]);
        $phoneAttempts = $phoneDoc ? (int) ($phoneDoc['attempts'] ?? 0) : 0;
        $phoneAttempts++;

        $col->updateOne(
            ['bucket' => 'sms_phone', 'identifier' => $phoneKey],
            [
                '$inc' => ['attempts' => 1],
                '$set' => ['window_start' => $windowStart, 'locked_until' => null],
            ],
            ['upsert' => true]
        );

        if ($phoneAttempts >= SMS_MAX_PER_HOUR_PER_PHONE) {
            $col->updateOne(
                ['bucket' => 'sms_phone', 'identifier' => $phoneKey],
                ['$set' => ['locked_until' => $lockUntil]]
            );
        }

        // Per-IP
        $ipKey = hash('sha256', 'sms|ip|' . $ip);
        $ipDoc = $col->findOne(['bucket' => 'sms_ip', 'identifier' => $ipKey]);
        $ipAttempts = $ipDoc ? (int) ($ipDoc['attempts'] ?? 0) : 0;
        $ipAttempts++;

        $col->updateOne(
            ['bucket' => 'sms_ip', 'identifier' => $ipKey],
            [
                '$inc' => ['attempts' => 1],
                '$set' => ['window_start' => $windowStart, 'locked_until' => null],
            ],
            ['upsert' => true]
        );

        if ($ipAttempts >= SMS_MAX_PER_HOUR_PER_IP) {
            $col->updateOne(
                ['bucket' => 'sms_ip', 'identifier' => $ipKey],
                ['$set' => ['locked_until' => $lockUntil]]
            );
        }

        return max(
            $phoneAttempts >= SMS_MAX_PER_HOUR_PER_PHONE ? 3600 : 0,
            $ipAttempts >= SMS_MAX_PER_HOUR_PER_IP ? 3600 : 0
        );
    } catch (Throwable $e) {
        error_log('SMS rate limit hit failed: ' . $e->getMessage());
        return 0; // Fail open
    }
}

/**
 * Generate a 6-digit numeric OTP.
 */
function sms_generate_otp(): string
{
    return str_pad((string) random_int(0, 999999), 6, '0', STR_PAD_LEFT);
}

/**
 * Hash an OTP for storage (bcrypt).
 */
function sms_hash_otp(string $otp): string
{
    return password_hash($otp, PASSWORD_BCRYPT, ['cost' => 10]);
}

/**
 * Verify an OTP against stored hash.
 */
function sms_verify_otp(string $otp, string $hash): bool
{
    return password_verify($otp, $hash);
}
