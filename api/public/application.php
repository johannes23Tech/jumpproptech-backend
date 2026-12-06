<?php
// api/public/application.php
//
// Public, unauthenticated endpoint for submitting a full digital rental
// application after viewing a unit.
//
// POST { token, ... } -> submit a complete rental application
//
// Security: rate-limited per client IP. Validates the unit-scoped token
// and creates a tenant_application with status 'submitted'.

require_once '../../config/db.php';
require_once '../../config/security.php';
require_once '../../config/audit.php';
require_once '../../config/onboarding.php';

$ip = security_client_ip();

$method = $_SERVER['REQUEST_METHOD'];

if ($method !== 'POST') {
    security_json_response(405, ['message' => 'Method not allowed.']);
}

// Rate limit public applications.
$retry = security_rate_limit_retry($conn, 'public_application', $ip);
if ($retry > 0) {
    security_json_response(429, ['message' => 'Too many applications from this connection. Please try again later.'], ['Retry-After' => (string) $retry]);
}
if (security_rate_limit_hit($conn, 'public_application', $ip, 10, 3600, 1800) > 0) {
    security_json_response(429, ['message' => 'Too many applications from this connection. Please try again later.']);
}

$data = json_decode(file_get_contents('php://input'));
if (!is_object($data)) {
    security_json_response(400, ['message' => 'Invalid request body.']);
}

$token = isset($data->token) && is_string($data->token) ? trim($data->token) : '';
$unit = onboarding_find_active_token($conn, $token);

if ($unit === null) {
    security_json_response(404, [
        'message' => 'This application link is invalid, expired or already used. Please contact the office for a new QR code.',
    ]);
}

// Validate required personal information.
$fullName = security_clean_text($data->full_name ?? '', 100);
$idNumber = security_clean_text($data->id_number ?? '', 50);
$dateOfBirth = isset($data->date_of_birth) && is_string($data->date_of_birth) ? trim($data->date_of_birth) : '';
$contactPhone = security_clean_text($data->contact_phone ?? '', 20);
$whatsappPhone = security_clean_text($data->whatsapp_phone ?? '', 20);
$email = strtolower(trim((string) ($data->email ?? '')));
$currentAddress = security_clean_text($data->current_address ?? '', 255);
$emergencyName = security_clean_text($data->emergency_contact_name ?? '', 100);
$emergencyPhone = security_clean_text($data->emergency_contact_phone ?? '', 20);

if ($fullName === '' || !security_is_email($email) || $contactPhone === '') {
    security_json_response(400, ['message' => 'Full name, a valid email address and a contact phone number are required.']);
}

// Validate rental information.
$moveInDate = isset($data->move_in_date) && is_string($data->move_in_date) ? trim($data->move_in_date) : '';
$commencementDate = isset($data->lease_commencement_date) && is_string($data->lease_commencement_date) ? trim($data->lease_commencement_date) : '';
$leaseDuration = security_clean_text($data->lease_duration ?? '', 50);
$occupants = filter_var($data->occupants ?? 1, FILTER_VALIDATE_INT);
$monthlyRent = filter_var($data->monthly_rent ?? $unit['monthly_rent'], FILTER_VALIDATE_FLOAT);
$deposit = filter_var($data->security_deposit ?? 0, FILTER_VALIDATE_FLOAT);
$dueDay = filter_var($data->rent_due_day ?? 1, FILTER_VALIDATE_INT);
$paymentMethod = isset($data->payment_method) && is_string($data->payment_method)
    ? strtolower(trim($data->payment_method))
    : 'card_machine';

if ($occupants === false || $occupants < 1 || $occupants > 20) {
    security_json_response(400, ['message' => 'Number of occupants must be between 1 and 20.']);
}
if ($monthlyRent === false || $monthlyRent <= 0) {
    security_json_response(400, ['message' => 'A valid monthly rent is required.']);
}
if ($deposit === false || $deposit < 0) {
    security_json_response(400, ['message' => 'A valid security deposit is required.']);
}
if ($dueDay === false || $dueDay < 1 || $dueDay > 31) {
    security_json_response(400, ['message' => 'Rent due day must be between 1 and 31.']);
}
if (!in_array($paymentMethod, ['card_machine', 'ozow', 'eft', 'cash'], true)) {
    security_json_response(400, ['message' => 'Invalid payment method.']);
}

// Additional information.
$employmentInfo = security_clean_text($data->employment_info ?? '', 1000);
$additionalInfo = security_clean_text($data->additional_info ?? '', 1000);

// Documents (optional).
$documents = [];
if (isset($data->documents) && is_array($data->documents)) {
    $allowedTypes = ['id_document', 'proof_of_address', 'proof_of_income', 'other'];
    foreach (array_slice($data->documents, 0, 10) as $document) {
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
        $documents[] = ['type' => $type, 'url' => $url];
    }
}

// Terms acceptance.
$termsAccepted = isset($data->terms_accepted) && (bool) $data->terms_accepted === true;
if (!$termsAccepted) {
    security_json_response(400, ['message' => 'You must accept the rental terms and conditions.']);
}

// Check for existing open application for this unit and email.
$openCheck = $conn->prepare(
    "SELECT id FROM tenant_applications
     WHERE unit_id = :unit_id AND email = :email AND status IN ('submitted', 'reviewing')
     LIMIT 1"
);
$openCheck->execute([':unit_id' => $unit['unit_id'], ':email' => $email]);
if ($openCheck->fetchColumn() !== false) {
    security_json_response(409, ['message' => 'You already have an application in progress for this unit.']);
}

try {
    $conn->beginTransaction();

    $insert = $conn->prepare(
        "INSERT INTO tenant_applications
            (unit_id, token_id, full_name, id_number, date_of_birth, contact_phone,
             whatsapp_phone, email, current_address, emergency_contact_name,
             emergency_contact_phone, move_in_date, lease_commencement_date,
             lease_duration, occupants, monthly_rent, security_deposit,
             rent_due_day, payment_method, employment_info, additional_info,
             documents, status)
         VALUES
            (:unit_id, :token_id, :full_name, :id_number, :date_of_birth, :contact_phone,
             :whatsapp_phone, :email, :current_address, :emergency_name,
             :emergency_phone, :move_in_date, :lease_commencement_date,
             :lease_duration, :occupants, :monthly_rent, :security_deposit,
             :rent_due_day, :payment_method, :employment_info, :additional_info,
             :documents, 'submitted')"
    );
    $insert->execute([
        ':unit_id' => $unit['unit_id'],
        ':token_id' => $unit['token_id'],
        ':full_name' => $fullName,
        ':id_number' => $idNumber !== '' ? $idNumber : null,
        ':date_of_birth' => $dateOfBirth !== '' ? $dateOfBirth : null,
        ':contact_phone' => $contactPhone,
        ':whatsapp_phone' => $whatsappPhone !== '' ? $whatsappPhone : null,
        ':email' => $email,
        ':current_address' => $currentAddress !== '' ? $currentAddress : null,
        ':emergency_name' => $emergencyName !== '' ? $emergencyName : null,
        ':emergency_phone' => $emergencyPhone !== '' ? $emergencyPhone : null,
        ':move_in_date' => $moveInDate !== '' ? $moveInDate : null,
        ':lease_commencement_date' => $commencementDate !== '' ? $commencementDate : null,
        ':lease_duration' => $leaseDuration !== '' ? $leaseDuration : null,
        ':occupants' => $occupants,
        ':monthly_rent' => $monthlyRent,
        ':security_deposit' => $deposit,
        ':rent_due_day' => $dueDay,
        ':payment_method' => $paymentMethod,
        ':employment_info' => $employmentInfo !== '' ? $employmentInfo : null,
        ':additional_info' => $additionalInfo !== '' ? $additionalInfo : null,
        ':documents' => $documents !== [] ? json_encode($documents) : null,
    ]);
    $applicationId = (int) $conn->lastInsertId();

    // Consume the token — it's first-time only.
    $conn->prepare('UPDATE onboarding_tokens SET used_at = NOW() WHERE id = :id')
        ->execute([':id' => $unit['token_id']]);

    $conn->commit();
} catch (Throwable $e) {
    if ($conn->inTransaction()) {
        $conn->rollBack();
    }
    error_log('Rental application submission failed: ' . $e->getMessage());
    security_json_response(500, ['message' => 'Your application could not be submitted. Please try again.']);
}

audit_log($conn, null, 'application.submitted', [
    'actor_email' => $email,
    'entity_type' => 'tenant_application',
    'entity_id' => $applicationId,
    'meta' => ['unit_id' => (int) $unit['unit_id'], 'documents' => count($documents)],
]);

security_json_response(201, [
    'message' => 'Your application has been successfully submitted.',
    'reference' => 'APP-' . str_pad((string) $applicationId, 6, '0', STR_PAD_LEFT),
    'application_id' => $applicationId,
]);
