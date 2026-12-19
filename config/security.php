<?php
// config/security.php — MongoDB native
declare(strict_types=1);

require_once __DIR__ . '/config.php';

use MongoDB\BSON\ObjectId;

const SECURITY_BCRYPT_COST = 12;
const SECURITY_PASSWORD_MIN = 8;
const SECURITY_PASSWORD_MAX = 12;
const SECURITY_PASSWORD_MAX_BYTES = 72;

// --- Standardized JSON response ---

function security_json_response(int $status, array $payload, array $headers = []): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: no-store');

    foreach ($headers as $name => $value) {
        header($name . ': ' . $value);
    }
    echo json_encode(normalize_bson($payload));
    exit();
}

// --- Client IP detection ---

function security_client_ip(): string
{
    $remote = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
    if ($remote === '' || !filter_var($remote, FILTER_VALIDATE_IP)) {
        $remote = '0.0.0.0';
    }

    $trusted = [
        '127.0.0.1', '::1',
        '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
        'fc00::/7',
    ];

    if (!security_ip_in_list($remote, $trusted)) {
        return $remote;
    }

    $forwarded = (string) ($_SERVER['HTTP_X_FORWARDED_FOR'] ?? '');
    if ($forwarded === '') {
        return $remote;
    }

    $chain = array_filter(array_map('trim', explode(',', $forwarded)));
    for ($i = count($chain) - 1; $i >= 0; $i--) {
        if (!filter_var($chain[$i], FILTER_VALIDATE_IP)) {
            continue;
        }
        if (!security_ip_in_list($chain[$i], $trusted)) {
            return $chain[$i];
        }
    }

    return $remote;
}

function security_ip_matches(string $ip, string $entry): bool
{
    if (strpos($entry, '/') === false) {
        return $ip === $entry;
    }
    [$subnet, $bits] = explode('/', $entry, 2);
    $bits = (int) $bits;
    $ipBin = @inet_pton($ip);
    $netBin = @inet_pton($subnet);
    if ($ipBin === false || $netBin === false || strlen($ipBin) !== strlen($netBin)) {
        return false;
    }
    if ($bits < 0 || $bits > strlen($ipBin) * 8) {
        return false;
    }
    $wholeBytes = intdiv($bits, 8);
    if ($wholeBytes > 0 && substr($ipBin, 0, $wholeBytes) !== substr($netBin, 0, $wholeBytes)) {
        return false;
    }
    $remainder = $bits % 8;
    if ($remainder === 0) {
        return true;
    }
    $mask = (0xFF << (8 - $remainder)) & 0xFF;
    return (ord($ipBin[$wholeBytes]) & $mask) === (ord($netBin[$wholeBytes]) & $mask);
}

function security_ip_in_list(string $ip, array $list): bool
{
    foreach ($list as $entry) {
        if (security_ip_matches($ip, $entry)) {
            return true;
        }
    }
    return false;
}

// --- Input sanitization & validation ---

function security_clean_text($value, int $maxLength = 255): string
{
    if (!is_scalar($value)) {
        return '';
    }
    $value = (string) $value;
    $value = str_replace(["\0"], '', $value);
    $value = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $value);
    $value = strip_tags($value);
    $value = str_replace(['<', '>'], '', $value);
    $value = trim($value);
    if (function_exists('mb_substr')) {
        return mb_substr($value, 0, $maxLength);
    }
    return substr($value, 0, $maxLength);
}

function security_is_email($value): bool
{
    return is_string($value) && filter_var(trim($value), FILTER_VALIDATE_EMAIL) !== false;
}

function security_clean_document($value, int $maxLength = 5000000): ?string
{
    if ($value === null || $value === '') {
        return null;
    }
    if (!is_string($value) || strlen($value) > $maxLength) {
        return null;
    }
    $allowed = '#^(data:image/(png|jpe?g|webp|gif);base64,[A-Za-z0-9+/=\r\n]+|https://[^\s<>"\']+)$#i';
    if (!preg_match($allowed, $value)) {
        return null;
    }
    return $value;
}

function security_hash_password(string $password): string
{
    return password_hash($password, PASSWORD_BCRYPT, ['cost' => SECURITY_BCRYPT_COST]);
}

function security_password_needs_rehash(string $hash): bool
{
    return password_needs_rehash($hash, PASSWORD_BCRYPT, ['cost' => SECURITY_BCRYPT_COST]);
}

function security_validate_password(string $password): ?string
{
    $length = preg_match_all('/./us', $password);
    if ($length === false) {
        return 'Password must be valid UTF-8.';
    }
    if ($length < SECURITY_PASSWORD_MIN) {
        return 'Password must be at least ' . SECURITY_PASSWORD_MIN . ' characters long.';
    }
    if ($length > SECURITY_PASSWORD_MAX) {
        return 'Password must be at most ' . SECURITY_PASSWORD_MAX . ' characters long.';
    }
    if (strlen($password) > SECURITY_PASSWORD_MAX_BYTES) {
        return 'Password must be at most ' . SECURITY_PASSWORD_MAX_BYTES . ' UTF-8 bytes long.';
    }
    if ($password !== trim($password)) {
        return 'Password cannot start or end with a space.';
    }
    if (!preg_match('/[A-Z]/', $password)
        || !preg_match('/[a-z]/', $password)
        || !preg_match('/[0-9]/', $password)
        || !preg_match('/[^A-Za-z0-9\s]/u', $password)) {
        return 'Password must include uppercase and lowercase letters, a number, and a symbol.';
    }
    $common = [
        'password1!', 'password12!', 'welcome1!', 'qwerty1!',
        'admin123!', 'p@ssw0rd', 'abcd1234!', 'test1234!',
        'letmein1!', 'summer2024!', 'january1!', 'spring2024!',
    ];
    if (in_array(strtolower($password), $common, true)) {
        return 'Password is too common. Choose a stronger password.';
    }
    if (preg_match('/^(.)\1+[0-9]$/', $password) || preg_match('/^(.)\1+$/', $password)) {
        return 'Password is too predictable. Choose a stronger password.';
    }
    return null;
}

function security_sanitize_filename(string $value, int $maxLength = 80): string
{
    $value = preg_replace('/[^A-Za-z0-9 _.-]/', '_', $value);
    $value = preg_replace('/\s+/', '_', (string) $value);
    $value = trim((string) $value, '._-');
    if ($value === '') {
        $value = 'download';
    }
    return substr($value, 0, $maxLength);
}

// --- Rate Limiting (MongoDB) ---

function security_rate_key(string $identifier): string
{
    return hash('sha256', $identifier);
}

function security_rate_limits_table(): bool
{
    return true; // MongoDB collections created on first insert
}

function security_rate_limit_retry(string $bucket, string $identifier): int
{
    try {
        $col = getCollection('rate_limits');
        $now = new DateTime();
        $doc = $col->findOne([
            'bucket' => $bucket,
            'identifier' => hash('sha256', $identifier),
            'locked_until' => ['$gt' => $now],
        ]);
        if ($doc) {
            $lockedUntil = $doc['locked_until'] ?? null;
            $lockedAt = null;
            if ($lockedUntil instanceof MongoDB\BSON\UTCDateTime) {
                $lockedAt = (int) floor($lockedUntil->toDateTime()->getTimestamp());
            } elseif ($lockedUntil instanceof DateTimeInterface) {
                $lockedAt = $lockedUntil->getTimestamp();
            }
            if ($lockedAt !== null) {
                $retry = $lockedAt - $now->getTimestamp();
                return $retry > 0 ? $retry : 0;
            }
        }
        return 0;
    } catch (Throwable $e) {
        error_log('Rate limit read failed: ' . $e->getMessage());
        return 0;
    }
}

function security_rate_limit_hit(string $bucket, string $identifier, int $maxAttempts, int $windowSeconds, int $lockSeconds): int
{
    try {
        $col = getCollection('rate_limits');
        $key = security_rate_key($identifier);
        $now = new DateTime();
        $windowStart = (clone $now)->modify('-' . max(1, $windowSeconds) . ' seconds');
        $lockUntil = (clone $now)->modify('+' . max(0, $lockSeconds) . ' seconds');
        $windowStartBson = new MongoDB\BSON\UTCDateTime($windowStart);
        $nowBson = new MongoDB\BSON\UTCDateTime($now);
        $lockUntilBson = new MongoDB\BSON\UTCDateTime($lockUntil);
        $windowExpired = [
            '$lte' => [
                ['$ifNull' => ['$window_start', new MongoDB\BSON\UTCDateTime(new DateTime('@0'))]],
                $windowStartBson,
            ],
        ];
        $attempts = [
            '$cond' => [
                $windowExpired,
                1,
                ['$add' => [['$ifNull' => ['$attempts', 0]], 1]],
            ],
        ];
        $maxAttempts = max(1, $maxAttempts);

        $doc = $col->findOneAndUpdate(
            ['bucket' => $bucket, 'identifier' => $key],
            [[
                '$set' => [
                    'attempts' => $attempts,
                    'window_start' => ['$cond' => [$windowExpired, $nowBson, '$window_start']],
                    'locked_until' => [
                        '$cond' => [
                            ['$gte' => [$attempts, $maxAttempts]],
                            $lockUntilBson,
                            null,
                        ],
                    ],
                ],
            ]],
            [
                'upsert' => true,
                'returnDocument' => \MongoDB\Operation\FindOneAndUpdate::RETURN_DOCUMENT_AFTER,
            ]
        );
        $attempts = (int) ($doc['attempts'] ?? 0);

        return $attempts >= $maxAttempts ? max(0, $lockSeconds) : 0;
    } catch (Throwable $e) {
        error_log('Rate limit update failed: ' . $e->getMessage());
        return 0;
    }
}

function security_rate_limit_clear(string $bucket, string $identifier): void
{
    try {
        $col = getCollection('rate_limits');
        $col->deleteOne(['bucket' => $bucket, 'identifier' => security_rate_key($identifier)]);
    } catch (Throwable $e) {
        error_log('Rate limit clear failed: ' . $e->getMessage());
    }
}

// --- Token Revocation (MongoDB) ---

function security_revoked_tokens_table(): bool
{
    return true;
}

function security_revoke_token(string $jti, int $expiresAt): bool
{
    try {
        $col = getCollection('revoked_tokens');
        $col->updateOne(
            ['jti' => $jti],
            ['$set' => ['expires_at' => new DateTime('@' . $expiresAt), 'revoked_at' => new DateTime()]],
            ['upsert' => true]
        );
        return true;
    } catch (Throwable $e) {
        error_log('Token revocation failed: ' . $e->getMessage());
        return false;
    }
}

function security_token_is_revoked(string $jti): bool
{
    try {
        if ($jti === '') {
            return true;
        }
        $col = getCollection('revoked_tokens');
        $now = new DateTime();
        $doc = $col->findOne([
            'jti' => $jti,
            'expires_at' => ['$gt' => $now],
        ]);
        return $doc !== null;
    } catch (Throwable $e) {
        error_log('Token denylist read failed: ' . $e->getMessage());
        return false;
    }
}

// --- XSS Protection ---

function security_escape_html(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

// --- CORS Helper ---

function security_check_cors(): bool
{
    $requestOrigin = $_SERVER['HTTP_ORIGIN'] ?? '';
    $allowedOrigins = explode(',', getenv('CORS_ALLOWED_ORIGINS') ?? '');
    $allowLocalhost = !isset($_ENV['APP_ENV']) || $_ENV['APP_ENV'] !== 'production';

    $originAllowed = $requestOrigin === '' || in_array(trim($requestOrigin), $allowedOrigins, true);

    // Allow localhost in non-production
    if (!$originAllowed && $allowLocalhost) {
        $localOrigins = [
            'http://localhost',
            'http://localhost:3000',
            'http://localhost:5173',
            'http://127.0.0.1',
            'http://127.0.0.1:3000',
            'http://127.0.0.1:5173',
        ];
        $originAllowed = in_array(trim($requestOrigin), $localOrigins, true);
    }

    if (!$originAllowed) {
        http_response_code(403);
        header("Vary: Origin");
        echo json_encode(["message" => "Origin not allowed."]);
        exit();
    }

    header("Vary: Origin");
    if ($requestOrigin !== '') {
        header("Access-Control-Allow-Origin: " . $requestOrigin);
    }

    header("Access-Control-Allow-Methods: GET, POST, OPTIONS, DELETE, PUT, PATCH");
    header("Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With, X-Request-ID");
    header("Access-Control-Max-Age: 600");
    header("Content-Type: application/json; charset=UTF-8");

    // Handle preflight
    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'OPTIONS') {
        http_response_code(200);
        exit();
    }

    return $originAllowed === true;
}

// --- SQL/NoSQL Injection Protection for MongoDB ---

function security_sanitize_mongodb_id($value): ?string
{
    if ($value === null || $value === '') {
        return null;
    }
    if (is_int($value)) {
        return (string) $value;
    }
    if (is_string($value)) {
        // Validate it's a valid integer legacy_id or ObjectId string
        if (ctype_digit($value)) {
            return (string) (int) $value;
        }
        if (\MongoDB\BSON\ObjectId::isValid($value)) {
            return $value;
        }
    }
    return null;
}

// --- OTP Abuse Prevention ---

const SMS_MAX_PER_HOUR_PER_PHONE = 3;
const SMS_MAX_PER_HOUR_PER_IP = 5;
const SMS_OTP_EXPIRY_SECONDS = 300; // 5 minutes
const SMS_OTP_MAX_ATTEMPTS = 5;

function security_otp_rate_limit_retry(string $phone, string $ip): int
{
    try {
        $col = getCollection('rate_limits');
        $now = new DateTime();

        // Per-phone OTP attempts (last hour)
        $phoneKey = hash('sha256', 'otp|phone|' . $phone);
        $phoneDoc = $col->findOne([
            'bucket' => 'otp_phone',
            'identifier' => $phoneKey,
            'locked_until' => ['$gt' => $now],
        ]);
        $phoneAttempts = $phoneDoc ? (int) ($phoneDoc['attempts'] ?? 0) : 0;

        // Per-IP OTP attempts (last hour)
        $ipKey = hash('sha256', 'otp|ip|' . $ip);
        $ipDoc = $col->findOne([
            'bucket' => 'otp_ip',
            'identifier' => $ipKey,
            'locked_until' => ['$gt' => $now],
        ]);
        $ipAttempts = $ipDoc ? (int) ($ipDoc['attempts'] ?? 0) : 0;

        $retry = 0;
        foreach ([$phoneDoc, $ipDoc] as $doc) {
            $lockedUntil = $doc ? ($doc['locked_until'] ?? null) : null;
            if ($lockedUntil instanceof MongoDB\BSON\UTCDateTime) {
                $retryUntil = $lockedUntil->toDateTime()->getTimestamp();
            } elseif ($lockedUntil instanceof DateTimeInterface) {
                $retryUntil = $lockedUntil->getTimestamp();
            } else {
                $retryUntil = 0;
            }
            $retry = max($retry, max(0, $retryUntil - $now->getTimestamp()));
        }
        return $retry;
    } catch (Throwable $e) {
        error_log('OTP rate limit read failed: ' . $e->getMessage());
        return 0;
    }
}

function security_otp_rate_limit_hit(string $phone, string $ip): int
{
    try {
        $col = getCollection('rate_limits');
        $now = new DateTime();
        $windowStart = (clone $now)->modify('-3600 seconds');
        $lockUntil = (clone $now)->modify('+3600 seconds');

        // Per-phone
        $phoneKey = hash('sha256', 'otp|phone|' . $phone);
        $phoneDoc = $col->findOne(['bucket' => 'otp_phone', 'identifier' => $phoneKey]);
        $phoneAttempts = $phoneDoc ? (int) ($phoneDoc['attempts'] ?? 0) : 0;
        $phoneAttempts++;

        $col->updateOne(
            ['bucket' => 'otp_phone', 'identifier' => $phoneKey],
            [
                '$inc' => ['attempts' => 1],
                '$set' => ['window_start' => $windowStart, 'locked_until' => null],
            ],
            ['upsert' => true]
        );

        if ($phoneAttempts >= SMS_MAX_PER_HOUR_PER_PHONE) {
            $col->updateOne(
                ['bucket' => 'otp_phone', 'identifier' => $phoneKey],
                ['$set' => ['locked_until' => $lockUntil]]
            );
        }

        // Per-IP
        $ipKey = hash('sha256', 'otp|ip|' . $ip);
        $ipDoc = $col->findOne(['bucket' => 'otp_ip', 'identifier' => $ipKey]);
        $ipAttempts = $ipDoc ? (int) ($ipDoc['attempts'] ?? 0) : 0;
        $ipAttempts++;

        $col->updateOne(
            ['bucket' => 'otp_ip', 'identifier' => $ipKey],
            [
                '$inc' => ['attempts' => 1],
                '$set' => ['window_start' => $windowStart, 'locked_until' => null],
            ],
            ['upsert' => true]
        );

        if ($ipAttempts >= SMS_MAX_PER_HOUR_PER_IP) {
            $col->updateOne(
                ['bucket' => 'otp_ip', 'identifier' => $ipKey],
                ['$set' => ['locked_until' => $lockUntil]]
            );
        }

        return max(
            $phoneAttempts >= SMS_MAX_PER_HOUR_PER_PHONE ? 3600 : 0,
            $ipAttempts >= SMS_MAX_PER_HOUR_PER_IP ? 3600 : 0
        );
    } catch (Throwable $e) {
        error_log('OTP rate limit hit failed: ' . $e->getMessage());
        return 0; // Fail open
    }
}

// --- Secure file upload validation ---

function security_validate_uploaded_file(?string $fileName, ?string $mimeType, ?int $maxSize = 10 * 1024 * 1024, ?int $fileSize = null): array
{
    $result = [
        'valid' => false,
        'error' => '',
        'stored_name' => null,
    ];

    if ($fileName === null || $fileName === '') {
        $result['error'] = 'No file provided.';
        return $result;
    }

    // Validate MIME type
    $allowedTypes = [
        'application/pdf',
        'image/jpeg',
        'image/png',
        'image/gif',
        'application/msword',
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    ];

    $allowedExtensions = [
        'pdf',
        'jpg',
        'jpeg',
        'png',
        'gif',
        'doc',
        'docx',
    ];

    $ext = strtolower(pathinfo($fileName, PATHINFO_EXTENSION));
    if (!in_array($ext, $allowedExtensions, true)) {
        $result['error'] = 'Invalid file type. Allowed: ' . implode(', ', $allowedExtensions);
        return $result;
    }

    if (!in_array($mimeType ?? '', $allowedTypes, true)) {
        $result['error'] = 'Invalid MIME type.';
        return $result;
    }

    // Validate size
    if ($maxSize !== null && $fileSize !== null && ($fileSize > $maxSize)) {
        $result['error'] = 'File too large. Maximum ' . ceil($maxSize / 1024 / 1024) . 'MB.';
        return $result;
    }

    // Generate secure stored name
    $storedName = bin2hex(random_bytes(16)) . '.' . $ext;
    $result['valid'] = true;
    $result['stored_name'] = $storedName;

    return $result;
}

// --- HTTPS Enforcement ---

function security_enforce_https(): bool
{
    $isHttps = (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off')
        || (($_SERVER['SERVER_PORT'] ?? null) === '443')
        || (strtolower($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');

    if ($isHttps) {
        header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
    }
    return $isHttps;
}