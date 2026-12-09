<?php
// config/onboarding.php
//
// Shared helpers for unit-scoped QR onboarding. A QR link is only ever a
// first-time application entry point; it is not a password and it cannot be
// used to log in. Raw tokens are never stored: only the SHA-256 hash is kept.

require_once __DIR__ . '/security.php';
require_once __DIR__ . '/db.php';

const ONBOARDING_TOKEN_DEFAULT_DAYS = 14;
const ONBOARDING_TOKEN_MAX_DAYS = 90;

/**
 * Create a new unguessable onboarding token. The raw value is returned once,
 * encoded in the QR/application link, and is never persisted.
 */
function onboarding_generate_token(): string
{
    return bin2hex(random_bytes(32));
}

function onboarding_token_hash(string $token): string
{
    return hash('sha256', $token);
}

/**
 * Public URL that a unit QR code points at. Uses FRONTEND_URL so the QR is
 * tied to the deployed PWA rather than the API host.
 */
function onboarding_application_url(string $token): string
{
    $base = trim((string) getenv('FRONTEND_URL'));
    if ($base === '') {
        $base = 'https://jumpproptech.vercel.app';
    }

    return rtrim($base, '/') . '/apply/' . rawurlencode($token);
}

/**
 * Public URL for a unit-scoped QR code that points at the individual unit
 * page (with photos, amenities, viewing booking). Uses FRONTEND_URL.
 */
function onboarding_unit_url(string $token): string
{
    $base = trim((string) getenv('FRONTEND_URL'));
    if ($base === '') {
        $base = 'https://jumpproptech.vercel.app';
    }

    return rtrim($base, '/') . '/apply-unit/' . rawurlencode($token);
}

/**
 * Load a currently usable token joined to its unit and property.
 *
 * @return array<string,mixed>|null
 */
function onboarding_find_active_token($conn, string $token): ?array
{
    if ($token === '' || !preg_match('/^[a-f0-9]{64}$/i', $token)) {
        return null;
    }

    $tokensCol = getCollection('onboarding_tokens');
    $doc = $tokensCol->findOne([
        'token_hash' => onboarding_token_hash($token),
        'revoked_at' => null,
        'used_at' => null,
        'expires_at' => ['$gt' => new DateTime()],
    ]);

    if (!$doc) {
        return null;
    }
    $doc = docToArray($doc);

    $unit = getCollection('units')->findOne(['legacy_id' => (int) ($doc['unit_id'] ?? 0)]);
    if (!$unit || !empty($unit['archived_at'])) {
        return null;
    }

    $property = getCollection('properties')->findOne(['legacy_id' => (int) ($unit['property_id'] ?? 0)]);
    $building = !empty($unit['building_id'])
        ? getCollection('buildings')->findOne(['legacy_id' => (int) $unit['building_id']])
        : null;

    return [
        'token_id' => (int) ($doc['legacy_id'] ?? 0),
        'unit_id' => (int) ($unit['legacy_id'] ?? 0),
        'expires_at' => normalize_bson($doc['expires_at'] ?? null),
        'unit_number' => $unit['unit_number'] ?? null,
        'monthly_rent' => $unit['monthly_rent'] ?? null,
        'unit_archived_at' => $unit['archived_at'] ?? null,
        'property_name' => $property['name'] ?? null,
        'property_address' => $property['address'] ?? null,
        'building_name' => $building['name'] ?? null,
    ];
}

/**
 * Validate and normalise the optional application documents payload.
 *
 * @param mixed $documents
 * @return array<int,array{type:string,url:string}>
 */
function onboarding_clean_documents($documents): array
{
    if (!is_array($documents)) {
        return [];
    }

    $allowedTypes = ['id_document', 'proof_of_address', 'other'];
    $clean = [];

    foreach (array_slice($documents, 0, 5) as $document) {
        if (!is_object($document) && !is_array($document)) {
            continue;
        }
        $document = (array) $document;

        $type = isset($document['type']) && is_string($document['type'])
            ? strtolower(trim($document['type']))
            : 'other';
        if (!in_array($type, $allowedTypes, true)) {
            $type = 'other';
        }

        $url = isset($document['url']) && is_string($document['url'])
            ? trim($document['url'])
            : '';
        if (strlen($url) > 500 || strpos($url, 'https://res.cloudinary.com/') !== 0) {
            continue;
        }

        $clean[] = ['type' => $type, 'url' => $url];
    }

    return $clean;
}
