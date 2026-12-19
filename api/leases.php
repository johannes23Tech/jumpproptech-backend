<?php
// api/leases.php
//
// Versioned lease records for a tenancy.
//
// GET  list leases (permission: leases.view)
// POST { action: create|update|sign|activate|delete } (permission: leases.manage)
//
// Management supplies the lease document. The platform stores, versions and
// tracks signatures; it does not generate legal clauses.

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../config/security.php';
require_once __DIR__ . '/../config/audit.php';
require_once __DIR__ . '/../config/permissions.php';
require_once __DIR__ . '/../config/leases.php';
require_once __DIR__ . '/../config/rent.php';
require_once __DIR__ . '/../middleware/check_role.php';

$user = authenticate();
$actor = (array) $user;
$method = $_SERVER['REQUEST_METHOD'];

if (!permission_is_staff($actor)) {
    security_json_response(403, ['message' => 'Unauthorized. Staff access required.']);
}

function lease_clean_document_url($value): ?string
{
    if (!is_string($value)) {
        return null;
    }
    $url = trim($value);
    if ($url === '') {
        return null;
    }
    if (strlen($url) > 500 || strpos($url, 'https://res.cloudinary.com/') !== 0) {
        security_json_response(400, ['message' => 'The lease document must be an uploaded Cloudinary file.']);
    }

    return $url;
}

function lease_valid_date($value): bool
{
    return is_string($value) && preg_match('/^\d{4}-\d{2}-\d{2}$/', $value) === 1;
}

if ($method === 'GET') {
    permission_require($actor, 'leases.view');

    $tenantId = filter_var($_GET['tenant_id'] ?? 0, FILTER_VALIDATE_INT);
    $status = isset($_GET['status']) && is_string($_GET['status']) ? strtolower(trim($_GET['status'])) : '';

    // Pagination
    $page = filter_var($_GET['page'] ?? 1, FILTER_VALIDATE_INT) ?: 1;
    $limit = filter_var($_GET['limit'] ?? 20, FILTER_VALIDATE_INT) ?: 20;
    $limit = min($limit, 100); // max page size
    $skip = ($page - 1) * $limit;

    $leasesCol = getCollection('leases');
    $tenantsCol = getCollection('tenants');
    $unitsCol = getCollection('units');
    $propertiesCol = getCollection('properties');
    $buildingsCol = getCollection('buildings');
    $signaturesCol = getCollection('lease_signatures');

    $filter = [];
    if ($tenantId !== false && $tenantId !== null && $tenantId > 0) {
        $filter['tenant_id'] = $tenantId;
    }
    if ($status !== '' && in_array($status, ['draft', 'pending_signature', 'active', 'superseded', 'expired', 'terminated'], true)) {
        $filter['status'] = $status;
    }

    $leases = [];
    foreach ($leasesCol->find($filter, ['sort' => ['legacy_id' => -1], 'skip' => $skip, 'limit' => $limit]) as $doc) {
        $lease = docToArray($doc);
        $tenant = $tenantsCol->findOne(['legacy_id' => (int) ($lease['tenant_id'] ?? 0)]);
        $unit = $unitsCol->findOne(['legacy_id' => (int) ($lease['unit_id'] ?? 0)]);

        $lease['tenant_name'] = $tenant['name'] ?? null;
        $lease['tenant_email'] = $tenant['email'] ?? null;
        $lease['unit_number'] = $unit['unit_number'] ?? null;

        $property = $unit ? $propertiesCol->findOne(['legacy_id' => (int) ($unit['property_id'] ?? 0)]) : null;
        $lease['property_name'] = $property ? $property['name'] : null;

        $building = $unit && !empty($unit['building_id'])
            ? $buildingsCol->findOne(['legacy_id' => (int) $unit['building_id']])
            : null;
        $lease['building_name'] = $building['name'] ?? null;

        $lease['signature_count'] = (int) $signaturesCol->countDocuments(['lease_id' => (int) ($lease['legacy_id'] ?? 0)]);
        $lease['signatures'] = lease_signatures((int) ($lease['legacy_id'] ?? 0));

        $leases[] = $lease;
    }

    // Count total for pagination metadata
    $total = $leasesCol->countDocuments($filter);
    json_out([
        'page' => $page,
        'limit' => $limit,
        'total' => $total,
        'leases' => $leases,
    ]);
    exit();
}

if ($method === 'POST') {
    permission_require($actor, 'leases.manage');

    $data = json_decode(file_get_contents('php://input'));
    if (!is_object($data)) {
        security_json_response(400, ['message' => 'Invalid request body.']);
    }

    $action = isset($data->action) && is_string($data->action) ? strtolower(trim($data->action)) : 'create';

    // -----------------------------------------------------------------------
    // Create a new draft version.
    // -----------------------------------------------------------------------
    if ($action === 'create') {
        $tenantId = filter_var($data->tenant_id ?? 0, FILTER_VALIDATE_INT);
        if ($tenantId === false || $tenantId < 1) {
            security_json_response(400, ['message' => 'A valid tenant is required.']);
        }

        $tenantsCol = getCollection('tenants');
        $tenant = $tenantsCol->findOne(['legacy_id' => $tenantId]);
        if (!$tenant || empty($tenant['unit_id'])) {
            security_json_response(404, ['message' => 'Tenant not found or not linked to a unit.']);
        }

        $startDate = trim((string) ($data->start_date ?? ''));
        $endDate = trim((string) ($data->end_date ?? ''));
        $monthlyRent = filter_var($data->monthly_rent ?? null, FILTER_VALIDATE_FLOAT);
        $depositRequired = filter_var($data->deposit_required ?? 0, FILTER_VALIDATE_FLOAT);

        if (!lease_valid_date($startDate) || !lease_valid_date($endDate) || $endDate < $startDate) {
            security_json_response(400, ['message' => 'A valid lease start and end date are required.']);
        }
        if ($monthlyRent === false || $monthlyRent <= 0) {
            security_json_response(400, ['message' => 'A valid monthly rent is required.']);
        }
        if ($depositRequired === false || $depositRequired < 0) {
            security_json_response(400, ['message' => 'A valid deposit amount is required.']);
        }

        $documentUrl = lease_clean_document_url($data->document_url ?? null);
        $title = security_clean_text($data->title ?? '', 150);
        $templateReference = security_clean_text($data->template_reference ?? '', 150);
        $notes = security_clean_text($data->notes ?? '', 2000);

        try {
            $leaseId = lease_create_draft_mongo(
                (int) $tenantId,
                (int) $tenant['unit_id'],
                $startDate,
                $endDate,
                (float) $monthlyRent,
                (float) $depositRequired,
                (int) $user->user_id,
                $title ?: null,
                $templateReference ?: null,
                $notes ?: null
            );

            if ($documentUrl !== null) {
                getCollection('leases')->updateOne(
                    ['legacy_id' => $leaseId],
                    ['$set' => ['document_url' => $documentUrl, 'updated_at' => new DateTime()]]
                );
            }
        } catch (Throwable $e) {
            error_log('Lease creation failed: ' . $e->getMessage());
            security_json_response(500, ['message' => 'The lease could not be created.']);
        }

        audit_log((int) $user->user_id, 'lease.created', [
            'entity_type' => 'lease',
            'entity_id' => $leaseId,
            'meta' => ['tenant_id' => (int) $tenantId],
        ]);

        security_json_response(201, ['message' => 'Lease version created.', 'id' => $leaseId]);
    }

    $leaseId = filter_var($data->id ?? 0, FILTER_VALIDATE_INT);
    if ($leaseId === false || $leaseId < 1) {
        security_json_response(400, ['message' => 'A valid lease id is required.']);
    }

    $leasesCol = getCollection('leases');
    $tenantsCol = getCollection('tenants');
    $signaturesCol = getCollection('lease_signatures');

    $lease = $leasesCol->findOne(['legacy_id' => $leaseId]);
    if (!$lease) {
        security_json_response(404, ['message' => 'Lease not found.']);
    }
    $tenantDoc = $tenantsCol->findOne(['legacy_id' => (int) $lease['tenant_id']]);
    $lease['tenant_unit'] = $tenantDoc['unit_id'] ?? null;
    $lease['tenant_name'] = $tenantDoc['name'] ?? null;
    $lease['rent_due_day'] = $tenantDoc['rent_due_day'] ?? 1;

    // -----------------------------------------------------------------------
    // Update a lease that has not been finalised.
    // -----------------------------------------------------------------------
    if ($action === 'update') {
        if (!in_array($lease['status'], ['draft', 'pending_signature'], true)) {
            security_json_response(409, ['message' => 'Only a draft or unsigned lease can be edited. Create a new version instead.']);
        }
        if ($signaturesCol->countDocuments(['lease_id' => $leaseId]) > 0) {
            security_json_response(409, ['message' => 'A signed lease cannot be changed. Create a new version instead.']);
        }

        $set = [];

        if (isset($data->start_date)) {
            if (!lease_valid_date($data->start_date)) {
                security_json_response(400, ['message' => 'Invalid lease start date.']);
            }
            $set['start_date'] = $data->start_date;
        }
        if (isset($data->end_date)) {
            if (!lease_valid_date($data->end_date)) {
                security_json_response(400, ['message' => 'Invalid lease end date.']);
            }
            $set['end_date'] = $data->end_date;
        }
        if (isset($data->monthly_rent)) {
            $rent = filter_var($data->monthly_rent, FILTER_VALIDATE_FLOAT);
            if ($rent === false || $rent <= 0) {
                security_json_response(400, ['message' => 'Invalid monthly rent.']);
            }
            $set['monthly_rent'] = $rent;
        }
        if (isset($data->deposit_required)) {
            $deposit = filter_var($data->deposit_required, FILTER_VALIDATE_FLOAT);
            if ($deposit === false || $deposit < 0) {
                security_json_response(400, ['message' => 'Invalid deposit amount.']);
            }
            $set['deposit_required'] = $deposit;
        }
        if (isset($data->document_url)) {
            $set['document_url'] = lease_clean_document_url($data->document_url);
        }
        if (isset($data->title)) {
            $set['title'] = security_clean_text($data->title, 150) ?: null;
        }
        if (isset($data->template_reference)) {
            $set['template_reference'] = security_clean_text($data->template_reference, 150) ?: null;
        }
        if (isset($data->notes)) {
            $set['notes'] = security_clean_text($data->notes, 2000) ?: null;
        }

        if ($set === []) {
            security_json_response(400, ['message' => 'Nothing to update.']);
        }

        $set['updated_at'] = new DateTime();
        $leasesCol->updateOne(['legacy_id' => $leaseId], ['$set' => $set]);

        audit_log((int) $user->user_id, 'lease.updated', [
            'entity_type' => 'lease',
            'entity_id' => $leaseId,
        ]);

        security_json_response(200, ['message' => 'Lease updated.']);
    }

    // -----------------------------------------------------------------------
    // Record a signature for one party.
    // -----------------------------------------------------------------------
    if ($action === 'sign') {
        if (in_array($lease['status'], ['superseded', 'expired', 'terminated'], true)) {
            security_json_response(409, ['message' => 'This lease version can no longer be signed.']);
        }

        $party = isset($data->party) && is_string($data->party) ? strtolower(trim($data->party)) : '';
        if (!in_array($party, ['tenant', 'landlord'], true)) {
            security_json_response(400, ['message' => 'Signature party must be tenant or landlord.']);
        }

        $signerName = security_clean_text($data->signer_name ?? '', 100);
        if ($signerName === '') {
            security_json_response(400, ['message' => 'The signer name is required.']);
        }

        $methodName = isset($data->method) && is_string($data->method) ? strtolower(trim($data->method)) : 'in_person';
        if (!in_array($methodName, ['in_person', 'electronic', 'scanned'], true)) {
            security_json_response(400, ['message' => 'Invalid signature method.']);
        }

        $evidenceUrl = lease_clean_document_url($data->evidence_url ?? null);
        $signedAt = trim((string) ($data->signed_at ?? ''));
        if ($signedAt === '') {
            $signedAt = date('Y-m-d H:i:s');
        } elseif (strtotime($signedAt) === false) {
            security_json_response(400, ['message' => 'Invalid signature date.']);
        }

        // A party's signature is immutable; corrections require a new version.
        if ($signaturesCol->findOne(['lease_id' => $leaseId, 'party' => $party])) {
            security_json_response(409, ['message' => 'This party has already signed this lease version.']);
        }

        // One signature per party per lease: upsert on (lease_id, party).
        $signaturesCol->updateOne(
            ['lease_id' => $leaseId, 'party' => $party],
            ['$set' => [
                'signer_name' => $signerName,
                'method' => $methodName,
                'evidence_url' => $evidenceUrl,
                'signed_at' => date('Y-m-d H:i:s', strtotime($signedAt)),
                'recorded_by' => (int) $user->user_id,
                'updated_at' => new DateTime(),
            ], '$setOnInsert' => [
                'lease_id' => $leaseId,
                'party' => $party,
                'created_at' => new DateTime(),
            ]],
            ['upsert' => true]
        );

        if ($lease['status'] === 'draft') {
            $leasesCol->updateOne(
                ['legacy_id' => $leaseId],
                ['$set' => ['status' => 'pending_signature', 'updated_at' => new DateTime()]]
            );
        }

        audit_log((int) $user->user_id, 'lease.signed', [
            'entity_type' => 'lease',
            'entity_id' => $leaseId,
            'meta' => ['party' => $party, 'method' => $methodName],
        ]);

        security_json_response(200, ['message' => 'Signature recorded.']);
    }

    // -----------------------------------------------------------------------
    // Activate: supersede the previous active version and apply the terms.
    // -----------------------------------------------------------------------
    if ($action === 'activate') {
        if (!in_array($lease['status'], ['draft', 'pending_signature'], true)) {
            security_json_response(409, ['message' => 'Only a draft or pending-signature lease can be activated.']);
        }

        $signatureCount = (int) $signaturesCol->countDocuments(['lease_id' => $leaseId]);
        if (empty($lease['document_url']) && $signatureCount === 0) {
            security_json_response(409, [
                'message' => 'Upload the signed lease document or record a signature before activating it.',
            ]);
        }

        try {
            $now = new DateTime();

            $leasesCol->updateMany(
                ['tenant_id' => (int) $lease['tenant_id'], 'legacy_id' => ['$ne' => $leaseId], 'status' => 'active'],
                ['$set' => ['status' => 'superseded', 'updated_at' => $now]]
            );

            $leasesCol->updateOne(
                ['legacy_id' => $leaseId],
                ['$set' => ['status' => 'active', 'activated_at' => $now, 'updated_at' => $now]]
            );

            $tenantsCol->updateOne(
                ['legacy_id' => (int) $lease['tenant_id']],
                ['$set' => [
                    'status' => 'active',
                    'lease_start' => $lease['start_date'],
                    'lease_end' => $lease['end_date'],
                    'monthly_rent' => $lease['monthly_rent'],
                    'deposit' => $lease['deposit_required'],
                    'updated_at' => $now,
                ]]
            );

            getCollection('units')->updateOne(
                ['legacy_id' => (int) $lease['unit_id'], 'archived_at' => null],
                ['$set' => ['status' => 'Occupied', 'updated_at' => $now]]
            );

            // Rent obligations are generated from the activated lease terms,
            // using the tenant's individual contractual due day.
            rent_generate_obligations(
                null,
                (int) $lease['tenant_id'],
                (int) $lease['unit_id'],
                $leaseId,
                (string) normalize_bson($lease['start_date'] ?? ''),
                (string) normalize_bson($lease['end_date'] ?? ''),
                (float) $lease['monthly_rent'],
                !empty($lease['rent_due_day']) ? (int) $lease['rent_due_day'] : 1
            );
        } catch (Throwable $e) {
            error_log('Lease activation failed: ' . $e->getMessage());
            security_json_response(500, ['message' => 'The lease could not be activated.']);
        }

        audit_log((int) $user->user_id, 'lease.activated', [
            'entity_type' => 'lease',
            'entity_id' => $leaseId,
            'meta' => ['tenant_id' => (int) $lease['tenant_id'], 'version' => (int) $lease['version']],
        ]);

        security_json_response(200, ['message' => 'Lease activated.']);
    }

    // -----------------------------------------------------------------------
    // Delete an unsigned draft.
    // -----------------------------------------------------------------------
    if ($action === 'delete') {
        if ($lease['status'] !== 'draft') {
            security_json_response(409, ['message' => 'Only an unactivated draft can be deleted.']);
        }
        $signatureCount = (int) $signaturesCol->countDocuments(['lease_id' => $leaseId]);
        if ($signatureCount > 0) {
            security_json_response(409, ['message' => 'A signed lease cannot be deleted.']);
        }

        $leasesCol->deleteOne(['legacy_id' => $leaseId]);

        audit_log((int) $user->user_id, 'lease.deleted', [
            'entity_type' => 'lease',
            'entity_id' => $leaseId,
            'meta' => ['tenant_id' => (int) $lease['tenant_id']],
        ]);

        security_json_response(200, ['message' => 'Draft lease deleted.']);
    }

    security_json_response(400, ['message' => 'Unsupported action.']);
}

security_json_response(405, ['message' => 'Method not allowed.']);
