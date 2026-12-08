<?php
// api/public/viewings.php
//
// Public, unauthenticated endpoint for viewing appointments.
//
// GET  ?unit_id=X  -> list available viewing slots for a unit
// POST { unit_id, tenant_name, tenant_email, tenant_phone, slot_id } -> book a viewing
//
// Security: rate-limited per client IP. No tenant data is exposed.

require_once '../../config/db.php';
require_once '../../config/security.php';
require_once '../../config/audit.php';

$ip = security_client_ip();

$method = $_SERVER['REQUEST_METHOD'];

if ($method === 'GET') {
    // GET: list available viewing slots for a unit
    $retry = security_rate_limit_retry($conn, 'viewing_slots_lookup', $ip);
    if ($retry > 0) {
        security_json_response(429, ['message' => 'Please wait before trying again.'], ['Retry-After' => (string) $retry]);
    }
    security_rate_limit_hit($conn, 'viewing_slots_lookup', $ip, 60, 3600, 900);

    $unitsCollection = getCollection('units');
    $viewingSlotsCollection = getCollection('viewing_slots');

    $unitId = filter_var($_GET['unit_id'] ?? null, FILTER_VALIDATE_INT);
    if ($unitId === false || $unitId < 1) {
        security_json_response(400, ['message' => 'A valid unit id is required.']);
    }

    // Verify the unit exists and is vacant
    $unitDoc = $unitsCollection->findOne(['_id' => new \MongoDB\BSON\ObjectId((string) $unitId), 'status' => 'Vacant', 'archived_at' => null]);
    if (!$unitDoc) {
        security_json_response(404, ['message' => 'Unit not found.']);
    }

    $slotsCursor = $viewingSlotsCollection->find([
        'unit_id' => new \MongoDB\BSON\ObjectId((string) $unitId),
        'slot_date' => ['$gte' => new DateTime('today')],
        'is_available' => true
    ], ['sort' => ['slot_date' => 1, 'start_time' => 1]]);

    $slots = [];
    foreach ($slotsCursor as $slotDoc) {
        $slots[] = [
            'id' => (string) $slotDoc['_id'],
            'date' => $slotDoc['slot_date'],
            'start_time' => $slotDoc['start_time'],
            'end_time' => $slotDoc['end_time'],
            'available' => (int) $slotDoc['is_available'] === 1
        ];
    }

    echo json_encode($slots);
    exit();
}

// POST: book a viewing
if ($method === 'POST') {
    $retry = security_rate_limit_retry($conn, 'viewing_booking', $ip);
    if ($retry > 0) {
        security_json_response(429, ['message' => 'Too many booking attempts. Please try again later.'], ['Retry-After' => (string) $retry]);
    }
    security_rate_limit_hit($conn, 'viewing_booking', $ip, 10, 3600, 1800);

    $data = json_decode(file_get_contents('php://input'));
    if (!is_object($data)) {
        security_json_response(400, ['message' => 'Invalid request body.']);
    }

    $unitsCollection = getCollection('units');
    $viewingSlotsCollection = getCollection('viewing_slots');
    $viewingBookingsCollection = getCollection('viewing_bookings');

    $unitId = filter_var($data->unit_id ?? 0, FILTER_VALIDATE_INT);
    $slotId = filter_var($data->slot_id ?? 0, FILTER_VALIDATE_INT);
    $tenantName = security_clean_text($data->tenant_name ?? '', 100);
    $tenantEmail = strtolower(trim((string) ($data->tenant_email ?? '')));
    $tenantPhone = security_clean_text($data->tenant_phone ?? '', 20);

    if ($unitId === false || $unitId < 1) {
        security_json_response(400, ['message' => 'A valid unit is required.']);
    }
    if ($slotId === false || $slotId < 1) {
        security_json_response(400, ['message' => 'A valid viewing slot is required.']);
    }
    if ($tenantName === '' || !security_is_email($tenantEmail) || $tenantPhone === '') {
        security_json_response(400, ['message' => 'Full name, a valid email address and a phone number are required.']);
    }

    try {
        $unitDoc = $unitsCollection->findOne(['_id' => new \MongoDB\BSON\ObjectId((string) $unitId), 'status' => 'Vacant', 'archived_at' => null]);
        if (!$unitDoc) {
            security_json_response(404, ['message' => 'Unit not found.']);
        }

        $slotDoc = $viewingSlotsCollection->findOne(['_id' => new \MongoDB\BSON\ObjectId((string) $slotId), 'unit_id' => new \MongoDB\BSON\ObjectId((string) $unitId), 'is_available' => true]);
        if (!$slotDoc) {
            security_json_response(404, ['message' => 'Viewing slot not found.']);
        }

        $slotDateTime = strtotime($slotDoc['slot_date'] . ' ' . $slotDoc['start_time']);
        if ($slotDateTime === false || $slotDateTime <= time()) {
            security_json_response(409, ['message' => 'This viewing slot is in the past.']);
        }

        $conflict = $viewingBookingsCollection->findOne(['slot_id' => new \MongoDB\BSON\ObjectId((string) $slotId), 'status' => ['$in' => ['pending', 'confirmed']]]);
        if ($conflict) {
            security_json_response(409, ['message' => 'This viewing slot has already been booked.']);
        }

        $result = $viewingBookingsCollection->insertOne([
            'unit_id' => new \MongoDB\BSON\ObjectId((string) $unitId),
            'slot_id' => new \MongoDB\BSON\ObjectId((string) $slotId),
            'tenant_name' => $tenantName,
            'tenant_email' => $tenantEmail,
            'tenant_phone' => $tenantPhone,
            'status' => 'pending',
            'created_at' => new DateTime(),
            'updated_at' => new DateTime()
        ]);

        $bookingId = $result->getInsertedId();

        audit_log($conn, null, 'viewing.booked', [
            'actor_email' => $tenantEmail,
            'entity_type' => 'viewing_booking',
            'entity_id' => (string) $bookingId,
            'meta' => ['unit_id' => (string) $unitId, 'slot_id' => (string) $slotId],
        ]);

        security_json_response(201, [
            'message' => 'Viewing booked successfully.',
            'id' => (string) $bookingId,
            'unit_id' => (string) $unitId,
            'unit_number' => $unitDoc['unit_number'],
            'slot_id' => (string) $slotId,
            'slot_date' => $slotDoc['slot_date'],
            'slot_time' => $slotDoc['start_time'] . ' – ' . $slotDoc['end_time'],
            'status' => 'pending'
        ]);
    } catch (Throwable $e) {
        error_log('Viewing booking failed: ' . $e->getMessage());
        security_json_response(500, ['message' => 'The viewing could not be booked. Please try again.']);
    }
}

security_json_response(405, ['message' => 'Method not allowed.']);