<?php
// migrations/2026-12-09_add_verification_fields.php
//
// Adds email_verified, phone_verified, sms_mfa_enabled, and related fields
// to all existing users in the MongoDB users collection.
// Idempotent: safe to re-run.

declare(strict_types=1);

require_once __DIR__ . '/../config/config.php';
require_once __DIR__ . '/../config/db.php';

try {
    $db = getDatabase();
    $users = $db->selectCollection('users');

    // Add verification fields to all users that don't have them
    $result = $users->updateMany(
        [
            '$or' => [
                ['email_verified' => ['$exists' => false]],
                ['phone_verified' => ['$exists' => false]],
                ['sms_mfa_enabled' => ['$exists' => false]],
                ['phone_number' => ['$exists' => false]],
            ]
        ],
        [
            '$set' => [
                'email_verified' => false,
                'phone_verified' => false,
                'sms_mfa_enabled' => false,
                'phone_number' => null,
                'email_verify_token' => null,
                'email_verify_expires_at' => null,
                'phone_verify_token' => null,
                'phone_verify_expires_at' => null,
                'sms_otp_hash' => null,
                'sms_otp_expires_at' => null,
                'sms_otp_attempts' => 0,
                'updated_at' => new DateTime(),
            ]
        ]
    );

    echo "Migration complete. Modified {$result->getModifiedCount()} user(s).\n";
    echo "Total users: " . $users->countDocuments([]) . "\n";

} catch (Throwable $e) {
    error_log('Migration failed: ' . $e->getMessage());
    echo "Migration failed: " . $e->getMessage() . "\n";
    exit(1);
}
