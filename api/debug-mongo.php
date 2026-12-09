<?php
// Debug endpoint to check MongoDB connection
require_once '../config/db.php';
require_once '../config/security.php';

header('Content-Type: application/json');

try {
    $db = getDatabase();
    $collections = $db->listCollections();
    $collectionNames = [];
    foreach ($collections as $c) {
        $collectionNames[] = $c->getName();
    }
    
    echo json_encode([
        'status' => 'ok',
        'database' => $db->getName(),
        'collections' => $collectionNames,
        'mongodb_extension' => extension_loaded('mongodb') ? 'loaded' : 'not loaded',
        'mongodb_extension_version' => phpversion('mongodb') ?? 'unknown',
        'mongodb_php_version' => class_exists('MongoDB\Client') ? 'installed' : 'not installed',
    ]);
} catch (Throwable $e) {
    http_response_code(500);
    echo json_encode([
        'error' => $e->getMessage(),
        'file' => $e->getFile(),
        'line' => $e->getLine(),
        'mongodb_extension' => extension_loaded('mongodb') ? 'loaded' : 'not loaded',
    ]);
}
