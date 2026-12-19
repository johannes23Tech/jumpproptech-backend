<?php
// scripts/create_indexes.php — Deployment step: create/verify MongoDB indexes.
//
// Usage: php scripts/create_indexes.php
// Safe to run repeatedly (idempotent). Exit code is non-zero if any index fails.

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("This script must be run from the command line.\n");
}

require_once __DIR__ . '/../config/db.php';

$results = db_create_indexes();

$failures = 0;
$changes = 0;
foreach ($results as $label => $result) {
    if ($result['ok']) {
        if (!empty($result['replaced'])) {
            $changes++;
            echo "[FIXED] {$label} -> {$result['index']} (replaced conflicting index)\n";
        } elseif (!empty($result['existed'])) {
            echo "[OK]    {$label} (already exists)\n";
        } else {
            $changes++;
            echo "[NEW]   {$label} -> {$result['index']}\n";
        }
    } else {
        $failures++;
        echo "[FAIL]  {$label}: {$result['error']}\n";
    }
}

echo "\n" . count($results) . " indexes processed, {$changes} created/replaced, {$failures} failed.\n";
exit($failures > 0 ? 1 : 0);
