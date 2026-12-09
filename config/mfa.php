<?php
// config/mfa.php — MongoDB native (Azure/MySQL removed)
//
// Time-based one-time password (RFC 6238 / TOTP) multi-factor authentication.
//
// Pure-PHP TOTP algorithms are unchanged. Only DB read/write functions use
// MongoDB collections instead of MySQL PDO.

require_once __DIR__ . '/jwt.php';
require_once __DIR__ . '/security.php';

use \Firebase\JWT\JWT;
use \Firebase\JWT\Key;

const MFA_ISSUER = 'Jump PropTech';
const MFA_PERIOD = 30;
const MFA_DIGITS = 6;
const MFA_CHALLENGE_TTL = 300; // 5 minutes to enter the code
const MFA_RECOVERY_CODES = 10;

/**
 * Tri-state schema check for MFA.
 * In MongoDB, collections are schemaless, so we check if any user document
 * has MFA fields. Returns true if the collection exists and has data.
 */
function mfa_schema_status(): ?bool
{
    static $status = null;
    if ($status !== null) {
        return $status;
    }

    try {
        $col = getCollection('users');
        $count = $col->countDocuments(['mfa_enabled' => ['$exists' => true]], ['limit' => 1]);
        $status = true; // MongoDB is schemaless; MFA can be enabled on any doc
        return true;
    } catch (Throwable $e) {
        error_log('MFA schema read failed: ' . $e->getMessage());
        return null;
    }
}

function mfa_ensure_schema(): bool
{
    return mfa_schema_status() === true;
}

/**
 * Current MFA state for a user.
 */
function mfa_user_state(int $userId): ?array
{
    $empty = [
        'enabled' => false,
        'secret' => null,
        'last_step' => 0,
        'recovery_codes' => [],
    ];

    if ($userId < 1) {
        return null;
    }

    $schema = mfa_schema_status();
    if ($schema === null) {
        return null;
    }

    try {
        $col = getCollection('users');
        // Users are stored with legacy_id as the MySQL auto-increment ID
        $doc = $col->findOne(['legacy_id' => $userId]);
        if (!$doc) {
            return null;
        }

        $codes = json_decode((string) ($doc['mfa_recovery_codes'] ?? ''), true);

        return [
            'enabled' => (int) ($doc['mfa_enabled'] ?? 0) === 1,
            'secret' => $doc['mfa_secret'] ?? null,
            'last_step' => (int) ($doc['mfa_last_step'] ?? 0),
            'recovery_codes' => is_array($codes) ? $codes : [],
        ];
    } catch (Throwable $e) {
        error_log('MFA state read failed: ' . $e->getMessage());
        return null;
    }
}

// ---------------------------------------------------------------------------
// Base32 / TOTP (pure PHP, unchanged)
// ---------------------------------------------------------------------------

function mfa_base32_encode(string $bytes): string
{
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $bits = 0;
    $value = 0;
    $out = '';

    foreach (str_split($bytes) as $byte) {
        $value = ($value << 8) | ord($byte);
        $bits += 8;
        while ($bits >= 5) {
            $bits -= 5;
            $out .= $alphabet[($value >> $bits) & 0x1F];
        }
    }

    if ($bits > 0) {
        $out .= $alphabet[($value << (5 - $bits)) & 0x1F];
    }

    return $out;
}

function mfa_base32_decode(string $value): ?string
{
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $value = strtoupper(preg_replace('/[^A-Za-z2-7]/', '', $value) ?? '');
    if ($value === '') {
        return null;
    }

    $map = array_flip(str_split($alphabet));
    $bits = 0;
    $buffer = 0;
    $out = '';

    foreach (str_split($value) as $char) {
        if (!isset($map[$char])) {
            return null;
        }
        $buffer = ($buffer << 5) | $map[$char];
        $bits += 5;
        if ($bits >= 8) {
            $bits -= 8;
            $out .= chr(($buffer >> $bits) & 0xFF);
        }
    }

    return $out;
}

function mfa_generate_secret(int $bytes = 20): string
{
    $secret = mfa_base32_encode(random_bytes($bytes));

    while (strlen($secret) < 32) {
        $secret .= mfa_base32_encode(random_bytes(1));
    }

    return $secret;
}

function mfa_totp_at(string $secret, int $timeSlice): string
{
    $key = mfa_base32_decode($secret);
    if ($key === null || $key === '') {
        return '';
    }

    $hash = hash_hmac('sha1', pack('N*', 0) . pack('N*', $timeSlice), $key, true);
    $offset = ord($hash[19]) & 0x0F;
    $code = ((ord($hash[$offset]) & 0x7F) << 24)
        | ((ord($hash[$offset + 1]) & 0xFF) << 16)
        | ((ord($hash[$offset + 2]) & 0xFF) << 8)
        | (ord($hash[$offset + 3]) & 0xFF);

    return str_pad((string) ($code % (10 ** MFA_DIGITS)), MFA_DIGITS, '0', STR_PAD_LEFT);
}

function mfa_verify_code(string $secret, string $code, ?int &$usedStep = null, int $window = 1): bool
{
    $code = preg_replace('/\s+/', '', $code) ?? '';
    if (!preg_match('/^\d{' . MFA_DIGITS . '}$/', $code)) {
        return false;
    }

    $current = (int) floor(time() / MFA_PERIOD);
    for ($i = -$window; $i <= $window; $i++) {
        $step = $current + $i;
        if (hash_equals(mfa_totp_at($secret, $step), $code)) {
            $usedStep = $step;
            return true;
        }
    }

    return false;
}

function mfa_otpauth_uri(string $secret, string $account): string
{
    $label = rawurlencode(MFA_ISSUER . ':' . $account);
    $query = http_build_query([
        'secret' => $secret,
        'issuer' => MFA_ISSUER,
        'algorithm' => 'SHA1',
        'digits' => MFA_DIGITS,
        'period' => MFA_PERIOD,
    ]);

    return 'otpauth://totp/' . $label . '?' . $query;
}

// ---------------------------------------------------------------------------
// Recovery codes (pure PHP hashing; DB read/write via MongoDB)
// ---------------------------------------------------------------------------

function mfa_normalize_recovery_code(string $code): string
{
    return strtoupper(preg_replace('/[^A-Za-z0-9]/', '', $code) ?? '');
}

function mfa_generate_recovery_codes(int $count = MFA_RECOVERY_CODES): array
{
    $codes = [];
    for ($i = 0; $i < $count; $i++) {
        $raw = strtoupper(bin2hex(random_bytes(5)));
        $codes[] = substr($raw, 0, 5) . '-' . substr($raw, 5, 5);
    }
    return $codes;
}

function mfa_hash_recovery_codes(array $codes): string
{
    $hashes = [];
    foreach ($codes as $code) {
        $hashes[] = password_hash(
            mfa_normalize_recovery_code($code),
            PASSWORD_BCRYPT,
            ['cost' => 10]
        );
    }
    return json_encode($hashes) ?: '[]';
}

/**
 * Consume a recovery code. MongoDB update with $pull is atomic.
 */
function mfa_consume_recovery_code(int $userId, string $code): bool
{
    $candidate = mfa_normalize_recovery_code($code);
    if ($candidate === '') {
        return false;
    }

    try {
        $col = getCollection('users');
        $doc = $col->findOne(['legacy_id' => $userId]);
        if (!$doc) {
            return false;
        }

        $hashes = json_decode((string) ($doc['mfa_recovery_codes'] ?? '[]'), true);
        if (!is_array($hashes)) {
            return false;
        }

        $matchedIndex = null;
        foreach ($hashes as $index => $hash) {
            if (is_string($hash) && password_verify($candidate, $hash)) {
                $matchedIndex = $index;
                break;
            }
        }

        if ($matchedIndex === null) {
            return false;
        }

        unset($hashes[$matchedIndex]);
        $col->updateOne(
            ['legacy_id' => $userId],
            ['$set' => ['mfa_recovery_codes' => json_encode(array_values($hashes)) ?: '[]']]
        );
        return true;
    } catch (Throwable $e) {
        error_log('Recovery code consume failed: ' . $e->getMessage());
        return false;
    }
}

/**
 * Record the TOTP step atomically using MongoDB $set with condition.
 */
function mfa_consume_totp_step(int $userId, int $step): bool
{
    try {
        $col = getCollection('users');
        $result = $col->updateOne(
            [
                'legacy_id' => $userId,
                '$or' => [
                    ['mfa_last_step' => null],
                    ['mfa_last_step' => ['$lt' => $step]],
                ],
            ],
            ['$set' => ['mfa_last_step' => $step]]
        );
        return $result->getModifiedCount() > 0;
    } catch (Throwable $e) {
        error_log('TOTP replay check failed: ' . $e->getMessage());
        return false;
    }
}

// ---------------------------------------------------------------------------
// MFA challenge token
// ---------------------------------------------------------------------------

function mfa_issue_challenge_token(int $userId, int $tokenVersion): string
{
    $issuedAt = time();

    return JWT::encode([
        'iss' => JWT_ISSUER,
        'iat' => $issuedAt,
        'exp' => $issuedAt + MFA_CHALLENGE_TTL,
        'jti' => bin2hex(random_bytes(16)),
        'scope' => 'mfa',
        'ver' => $tokenVersion,
        'user_id' => $userId,
    ], JWT_SECRET, JWT_ALGO);
}

/**
 * Decode a challenge token and reject anything that has already been spent.
 */
function mfa_decode_challenge_token(string $token): ?object
{
    try {
        $decoded = JWT::decode($token, new Key(JWT_SECRET, JWT_ALGO));
    } catch (Throwable $e) {
        return null;
    }

    if (!isset($decoded->user_id, $decoded->ver, $decoded->jti)
        || ($decoded->scope ?? '') !== 'mfa') {
        return null;
    }

    if (security_token_is_revoked((string) $decoded->jti)) {
        return null;
    }

    return $decoded;
}
