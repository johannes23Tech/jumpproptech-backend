<?php
// config/sessions.php — MongoDB native (Azure/MySQL removed)
//
// Session issuance tracking for the Super Admin Control Center.
// Best-effort: failures must never break authentication.

require_once __DIR__ . '/security.php';

function session_jti_hash(string $jti): string
{
    return hash('sha256', $jti);
}

/**
 * Record an issued access token/session.
 *
 * @param array $mint {jti, iat, exp, user_id}
 */
function session_record(array $mint): void
{
    try {
        $col = getCollection('user_sessions');

        $jti = (string) ($mint['jti'] ?? '');
        if ($jti === '') {
            return;
        }

        $ip = security_client_ip();
        $ua = $_SERVER['HTTP_USER_AGENT'] ?? null;
        $ua = $ua === null ? null : substr((string) $ua, 0, 255);

        $col->updateOne(
            ['jti_hash' => session_jti_hash($jti)],
            ['$set' => [
                'user_id' => (int) ($mint['user_id'] ?? 0),
                'jti_hash' => session_jti_hash($jti),
                'ip' => $ip,
                'user_agent' => $ua,
                'issued_at' => new DateTime((int) ($mint['iat'] ?? time()) * 1000),
                'expires_at' => new DateTime((int) ($mint['exp'] ?? time()) * 1000),
                'last_seen_at' => new DateTime(),
            ]],
            ['upsert' => true]
        );
    } catch (Throwable $e) {
        error_log('Session record failed: ' . $e->getMessage());
    }
}

/**
 * Mark a session revoked (by jti).
 */
function session_mark_revoked(string $jti, string $reason = 'revoked'): void
{
    try {
        if ($jti === '') {
            return;
        }
        $col = getCollection('user_sessions');
        $col->updateOne(
            ['jti_hash' => session_jti_hash($jti), 'revoked_at' => null],
            ['$set' => ['revoked_at' => new DateTime(), 'revoke_reason' => substr($reason, 0, 100)]]
        );
    } catch (Throwable $e) {
        error_log('Session revoke mark failed: ' . $e->getMessage());
    }
}

/**
 * Mark all sessions for a user as revoked.
 */
function session_revoke_all_for_user(int $userId, string $reason = 'all_sessions_revoked'): void
{
    try {
        if ($userId < 1) {
            return;
        }
        $col = getCollection('user_sessions');
        $col->updateMany(
            ['user_id' => $userId, 'revoked_at' => null],
            ['$set' => ['revoked_at' => new DateTime(), 'revoke_reason' => substr($reason, 0, 100)]]
        );
    } catch (Throwable $e) {
        error_log('Session revoke-all mark failed: ' . $e->getMessage());
    }
}
