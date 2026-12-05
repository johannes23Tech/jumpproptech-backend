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

// ---------------------------------------------------------------------------
// GET: list available viewing slots for a unit
// ---------------------------------------------------------------------------
if ($method === 'GET') {
    $retry = security_rate_limit_retry($conn, 'viewing_slots_lookup', $ip);
    if ($retry > 0) {
        security_json_response(429, ['message' => 'Please wait before trying again.'], ['Retry-After' => (string) $retry]);
    }
    security_rate_limit_hit($conn, 'viewing_slots_lookup', $ip, 60, 3600, 900);

    $unitId = filter_var($_GET['unit_id'] ?? null, FILTER_VALIDATE_INT);
    if ($unitId === false || $unitId < 1) {
        security_json_response(400, ['message' => 'A valid unit id is required.']);
    }

    // Verify the unit exists and is vacant.
    $unitStmt = $conn->prepare(
        "SELECT u.id, u.unit_number, u.status
         FROM units u
         JOIN properties p ON u.property_id = p.id
         WHERE u.id = :unit_id
           AND u.archived_at IS NULL
           AND p.archived_at IS NULL
         LIMIT 1"
    );
    $unitStmt->execute([':unit_id' => $unitId]);
    $unit = $unitStmt->fetch(PDO::FETCH_ASSOC);

    if (!$unit) {
        security_json_response(404, ['message' => 'Unit not found.']);
    }
    if ((string) $unit['status'] !== 'Vacant') {
        security_json_response(409, ['message' => 'This unit is not available for viewing.']);
    }

    $slotsStmt = $conn->prepare(
        "SELECT id, slot_date, start_time, end_time, is_available
         FROM viewing_slots
         WHERE unit_id = :unit_id
           AND slot_date >= CURDATE()
         ORDER BY slot_date ASC, start_time ASC"
    );
    $slotsStmt->execute([':unit_id' => $unitId]);
    $slots = $slotsStmt->fetchAll(PDO::FETCH_ASSOC);

    echo json_encode(array_map(function (array $slot) {
        return [
            'id' => (int) $slot['id'],
            'date' => $slot['slot_date'],
            'start_time' => $slot['start_time'],
            'end_time' => $slot['end_time'],
            'available' => (int) $slot['is_available'] === 1,
        ];
    }, $slots));
    exit();
}

// ---------------------------------------------------------------------------
// POST: book a viewing
// ---------------------------------------------------------------------------
if ($method === 'POST') {
    $retry = security_rate_limit_retry($conn, 'viewing_booking', $ip);
    if ($retry > 0) {
        security_json_response(429, ['message' => 'Too many booking attempts. Please try again later.'], ['Retry-After' => (string) $retry]);
    }
    if (security_rate_limit_hit($conn, 'viewing_booking', $ip, 10, 3600, 1800) > 0) {
        security_json_response(429, ['message' => 'Too many booking attempts. Please try again later.']);
    }

    $data = json_decode(file_get_contents('php://input'));
    if (!is_object($data)) {
        security_json_response(400, ['message' => 'Invalid request body.']);
    }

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
        $conn->beginTransaction();

        // Verify the unit is still vacant.
        $unitStmt = $conn->prepare(
            "SELECT u.id, u.unit_number, u.status
             FROM units u
             JOIN properties p ON u.property_id = p.id
             WHERE u.id = :unit_id
               AND u.archived_at IS NULL
               AND p.archived_at IS NULL
             LIMIT 1"
        );
        $unitStmt->execute([':unit_id' => $unitId]);
        $unit = $unitStmt->fetch(PDO::FETCH_ASSOC);

        if (!$unit) {
            $conn->rollBack();
            security_json_response(404, ['message' => 'Unit not found.']);
        }
        if ((string) $unit['status'] !== 'Vacant') {
            $conn->rollBack();
            security_json_response(409, ['message' => 'This unit is no longer available for viewing.']);
        }

        // Verify the slot exists, is for this unit, in the future, and available.
        $slotStmt = $conn->prepare(
            "SELECT id, unit_id, slot_date, start_time, end_time, is_available
             FROM viewing_slots
             WHERE id = :slot_id AND unit_id = :unit_id
             LIMIT 1"
        );
        $slotStmt->execute([':slot_id' => $slotId, ':unit_id' => $unitId]);
        $slot = $slotStmt->fetch(PDO::FETCH_ASSOC);

        if (!$slot) {
            $conn->rollBack();
            security_json_response(404, ['message' => 'Viewing slot not found.']);
        }
        if ((int) $slot['is_available'] !== 1) {
            $conn->rollBack();
            security_json_response(409, ['message' => 'This viewing slot is no longer available.']);
        }
        $slotDateTime = strtotime($slot['slot_date'] . ' ' . $slot['start_time']);
        if ($slotDateTime === false || $slotDateTime <= time()) {
            $conn->rollBack();
            security_json_response(409, ['message' => 'This viewing slot is in the past.']);
        }

        // Check for a conflicting confirmed booking on the same slot.
        $conflictStmt = $conn->prepare(
            "SELECT id FROM viewing_bookings
             WHERE slot_id = :slot_id AND status IN ('pending', 'confirmed')
             LIMIT 1"
        );
        $conflictStmt->execute([':slot_id' => $slotId]);
        if ($conflictStmt->fetchColumn() !== false) {
            $conn->rollBack();
            security_json_response(409, ['message' => 'This viewing slot has already been booked.']);
        }

        // Mark the slot as unavailable and create the booking.
        $conn->prepare(
            "UPDATE viewing_slots SET is_available = 0 WHERE id = :id"
        )->execute([':id' => $slotId]);

        $insert = $conn->prepare(
            "INSERT INTO viewing_bookings
                (unit_id, slot_id, tenant_name, tenant_email, tenant_phone, status)
             VALUES
                (:unit_id, :slot_id, :tenant_name, :tenant_email, :tenant_phone, 'pending')"
        );
        $insert->execute([
            ':unit_id' => $unitId,
            ':slot_id' => $slotId,
            ':tenant_name' => $tenantName,
            ':tenant_email' => $tenantEmail,
            ':tenant_phone' => $tenantPhone,
        ]);
        $bookingId = (int) $conn->lastInsertId();

        $conn->commit();
    } catch (Throwable $e) {
        if ($conn->inTransaction()) {
            $conn->rollBack();
        }
        error_log('Viewing booking failed: ' . $e->getMessage());
        security_json_response(500, ['message' => 'The viewing could not be booked. Please try again.']);
    }

    audit_log($conn, null, 'viewing.booked', [
        'actor_email' => $tenantEmail,
        'entity_type' => 'viewing_booking',
        'entity_id' => $bookingId,
        'meta' => ['unit_id' => $unitId, 'slot_id' => $slotId],
    ]);

    security_json_response(201, [
        'message' => 'Viewing booked successfully.',
        'id' => $bookingId,
        'unit_id' => $unitId,
        'unit_number' => $unit['unit_number'],
        'slot_id' => $slotId,
        'slot_date' => $slot['slot_date'],
        'slot_time' => $slot['start_time'] . ' – ' . $slot['end_time'],
        'status' => 'pending',
    ]);
}

security_json_response(405, ['message' => 'Method not allowed.']);
