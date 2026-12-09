<?php
// config/audit.php — MongoDB native (Azure/MySQL removed)
//
// Append-only security audit trail. Writes are best-effort: an audit failure
// must never break a login or a payment.

function audit_log(?int $actorId, string $action, array $options = []): void
{
    try {
        $col = getCollection('audit_logs');

        $outcome = $options['outcome'] ?? 'success';
        if (!in_array($outcome, ['success', 'failure', 'denied'], true)) {
            $outcome = 'success';
        }

        $actorEmail = $options['actor_email'] ?? null;
        $actorEmail = $actorEmail === null ? null : substr((string) $actorEmail, 0, 150);

        $entityType = $options['entity_type'] ?? null;
        $entityType = $entityType === null ? null : substr((string) $entityType, 0, 40);

        $entityId = $options['entity_id'] ?? null;
        $entityId = $entityId === null ? null : (int) $entityId;

        $meta = $options['meta'] ?? null;
        if (is_array($meta) || is_object($meta)) {
            $meta = json_encode($meta, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        } elseif ($meta !== null) {
            $meta = (string) $meta;
        }
        if (is_string($meta) && strlen($meta) > 4000) {
            $meta = substr($meta, 0, 4000);
        }

        $ip = $options['ip'] ?? ($_SERVER['REMOTE_ADDR'] ?? null);
        $ip = $ip === null ? null : substr((string) $ip, 0, 45);

        $userAgent = $options['user_agent'] ?? ($_SERVER['HTTP_USER_AGENT'] ?? null);
        $userAgent = $userAgent === null ? null : substr((string) $userAgent, 0, 255);

        $col->insertOne([
            'actor_user_id' => $actorId,
            'actor_email' => $actorEmail,
            'action' => substr($action, 0, 60),
            'entity_type' => $entityType,
            'entity_id' => $entityId,
            'outcome' => $outcome,
            'ip' => $ip,
            'user_agent' => $userAgent,
            'meta' => $meta,
            'created_at' => new DateTime(),
        ]);
    } catch (Throwable $e) {
        error_log('Audit log write failed: ' . $e->getMessage());
    }
}
