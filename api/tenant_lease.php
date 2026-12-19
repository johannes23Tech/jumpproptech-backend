<?php
// api/tenant_lease.php
//
// Tenant-only acknowledgement of the tenant's own current lease document.

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/security.php';
require_once __DIR__ . '/../config/audit.php';
require_once __DIR__ . '/../config/leases.php';
require_once __DIR__ . '/../middleware/check_role.php';

$user = authenticate();
if ($user->role !== 'tenant') {
    security_json_response(403, ['message' => 'Unauthorized. Tenant access required.']);
}
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    security_json_response(405, ['message' => 'Method not allowed.']);
}

$data = json_decode(file_get_contents('php://input'));
if (!is_object($data) || ($data->action ?? null) !== 'sign') {
    security_json_response(400, ['message' => 'Invalid request.']);
}

$leaseId = filter_var($data->lease_id ?? 0, FILTER_VALIDATE_INT);
if ($leaseId === false || $leaseId < 1) {
    security_json_response(400, ['message' => 'A valid lease id is required.']);
}
if (($data->accept_terms ?? false) !== true) {
    security_json_response(400, ['message' => 'Confirm that you have read and agree to the lease before signing.']);
}

$tenantsCol = getCollection('tenants');
$tenantDoc = $tenantsCol->findOne(['user_id' => (int) $user->user_id]);
if (!$tenantDoc) {
    $tenantDoc = $tenantsCol->findOne(['user_id' => (string) $user->user_id]);
}
if (!$tenantDoc) {
    security_json_response(404, ['message' => 'Tenant profile not found.']);
}
$tenant = docToArray($tenantDoc);
$tenantId = (int) ($tenant['legacy_id'] ?? 0);

$leasesCol = getCollection('leases');
$leaseDoc = $leasesCol->findOne(['legacy_id' => (int) $leaseId, 'tenant_id' => $tenantId]);
if (!$leaseDoc) {
    security_json_response(404, ['message' => 'Lease not found.']);
}
$lease = docToArray($leaseDoc);
if (!in_array($lease['status'] ?? '', ['draft', 'pending_signature'], true)) {
    security_json_response(409, ['message' => 'This lease version is no longer available for signing.']);
}
if (!is_string($lease['document_url'] ?? null) || trim($lease['document_url']) === '') {
    security_json_response(409, ['message' => 'The lease document has not been provided yet.']);
}

$expectedHash = lease_acceptance_hash($lease);
$providedHash = isset($data->acceptance_hash) && is_string($data->acceptance_hash)
    ? trim($data->acceptance_hash)
    : '';
if ($providedHash === '' || !hash_equals($expectedHash, $providedHash)) {
    security_json_response(409, ['message' => 'This lease changed after it was loaded. Review the current version and try again.']);
}

$signerName = security_clean_text($data->signer_name ?? '', 100);
$tenantName = trim((string) ($tenant['name'] ?? ''));
if ($signerName === '' || $tenantName === ''
    || !hash_equals(mb_strtolower($tenantName, 'UTF-8'), mb_strtolower($signerName, 'UTF-8'))) {
    security_json_response(400, ['message' => 'Enter the name on your tenant profile to sign.']);
}

$signaturesCol = getCollection('lease_signatures');
if ($signaturesCol->findOne(['lease_id' => (int) $leaseId, 'party' => 'tenant'])) {
    security_json_response(409, ['message' => 'You have already signed this lease version.']);
}

try {
    $signature = db_insert('lease_signatures', [
        'lease_id' => (int) $leaseId,
        'party' => 'tenant',
        'signer_name' => $signerName,
        'method' => 'electronic',
        'evidence_url' => null,
        'signed_at' => date('Y-m-d H:i:s'),
        'recorded_by' => (int) $user->user_id,
        'lease_version' => (int) ($lease['version'] ?? 1),
        'document_url' => $lease['document_url'],
        'acceptance_hash' => $expectedHash,
        'created_at' => new DateTime(),
    ]);
} catch (Throwable $e) {
    if ($signaturesCol->findOne(['lease_id' => (int) $leaseId, 'party' => 'tenant'])) {
        security_json_response(409, ['message' => 'You have already signed this lease version.']);
    }
    error_log('Tenant lease signature failed: ' . $e->getMessage());
    security_json_response(500, ['message' => 'Your lease could not be signed.']);
}

$leasesCol->updateOne(
    ['legacy_id' => (int) $leaseId, 'tenant_id' => $tenantId],
    ['$set' => ['status' => 'pending_signature', 'updated_at' => new DateTime()]]
);

audit_log((int) $user->user_id, 'lease.signed', [
    'entity_type' => 'lease',
    'entity_id' => (int) $leaseId,
    'meta' => [
        'party' => 'tenant',
        'method' => 'electronic',
        'version' => (int) ($lease['version'] ?? 1),
    ],
]);

security_json_response(201, [
    'message' => 'Lease acknowledgement recorded. Management must countersign and activate the lease.',
    'signature_id' => (int) $signature['id'],
]);
