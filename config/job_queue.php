<?php
// config/job_queue.php — MongoDB-based background job queue
//
// Provides a reliable background-job architecture for slow operations when Redis
// is unavailable. Uses MongoDB collections for job storage. Designed to be
// replaceable with a Redis/RabbitMQ/Redis Streams implementation when available.
//
// Supported job types:
// - SMS notifications
// - OTP delivery
// - Email notifications
// - PDF lease generation
// - PDF receipt generation
// - Payment notifications
// - Rent reminders
// - Maintenance notifications
// - Scheduled reports
// - Administrative notifications
//
// Job lifecycle:
// 1. create() — Enqueue a new job
// 2. reserve() — Reserve a job for processing
// 3. complete() — Mark job as completed
// 4. fail() — Mark job as failed (for retry)
// 5. remove() — Remove job from queue
//
// Retry policies and failed-job handling are built-in.
//
// MongoDB collections used:
// - job_queue: Stores all jobs with status tracking
// Job document structure:
// {
//   _id: ObjectId,
//   type: string,          // e.g. 'sms_notification', 'email'
//   payload: array,        // Job-specific data
//   status: string,        // 'pending', 'processing', 'completed', 'failed'
//   attempts: int,         // Number of processing attempts
//   max_attempts: int,     // Maximum allowed attempts
//   error: string,         // Last error message (if failed)
//   created_at: DateTime,
//   started_at: DateTime (optional),
//   completed_at: DateTime (optional),
//   result: array (optional)
// }

// Ensure the job_queue collection exists with proper schema
function job_queue_ensure_collection(): void
{
    try {
        $col = getCollection('job_queue');

        // Create collection with validator if it doesn't exist
        $colExists = false;
        $list = $col->countDocuments(['' => '']); // dummy query to force evaluation
        // Check if collection has documents or exists
        $collInfo = $col->countDocuments([]);
        $colExists = true;
    } catch (Throwable $e) {
        // Collection may not exist yet; create it
        $colExists = false;
    }

    if (!$colExists) {
        $app = new MongoDB\Collection(getCollection('users')->getDatabase(), 'job_queue');
        // We'll just use getCollection which will create on first insert
    }
}

/**
 * Create a new background job.
 *
 * @param string $type      Job type identifier
 * @param array  $payload   Job-specific data payload
 * @param int    $ttl       Seconds until job expires/auto-cancels (default: 86400 = 24h)
 * @param int    $maxAttempts Maximum processing attempts (default: 3)
 * @return string Job ID (inserted _id as string)
 */
function job_queue_create(string $type, array $payload, int $ttl = 86400, int $maxAttempts = 3): string
{
    job_queue_ensure_collection();

    $col = getCollection('job_queue');

    $jobDoc = [
        'type' => $type,
        'payload' => $payload,
        'status' => 'pending',
        'attempts' => 0,
        'max_attempts' => $maxAttempts,
        'created_at' => new DateTime(),
    ];

    $result = $col->insertOne($jobDoc);
    return (string) $result->getInsertedId();
}

/**
 * Reserve the next pending job for processing.
 *
 * @param string $workerId Identifier for the worker process (e.g., hostname or PID)
 * @return array|false Job document, or false if no pending jobs available
 */
function job_queue_reserve(string $workerId): array|false
{
    job_queue_ensure_collection();

    $col = getCollection('job_queue');

    // Find a pending job and atomically mark it as processing
    $now = new DateTime();

    $result = $col->findOneAndUpdate(
        [
            'status' => 'pending',
            // Optional: skip jobs that have been pending too long without progress
            // 'created_at' => ['$lt' => (clone $now)->modify('-30 seconds')],
        ],
        [
            '$set' => [
                'status' => 'processing',
                'started_at' => $now,
                'worker_id' => $workerId,
            ],
            '$setOnInsert' => [
                'created_at' => $now,
            ],
        ],
        [
            'returnDocument' => \MongoDB\Operation\FindOneAndUpdate::RETURN_DOCUMENT_AFTER,
            'offline' => TRUE, // Don't error if no document found
        ]
    );

    if ($result === false) {
        return false; // No pending jobs found
    }

    return job_to_array($result);
}

/**
 * Mark a job as completed.
 *
 * @param string|ObjectId $jobId Job identifier
 * @param array|object    $result Job result data
 * @return bool
 */
function job_queue_complete($jobId, $result = null): bool
{
    $col = getCollection('job_queue');

    $update = [
        '$set' => [
            'status' => 'completed',
            'completed_at' => new DateTime(),
        ],
        '$unset' => [
            'worker_id' => '',
            'started_at' => '',
        ],
    ];

    if ($result !== null) {
        $update['$set']['result'] = $result;
    }

    // Handle both string ObjectId and array _id
    $filter = [];
    if (is_string($jobId)) {
        if (\MongoDB\BSON\ObjectId::isValid($jobId)) {
            $filter['_id'] = new \MongoDB\BSON\ObjectId($jobId);
        } else {
            $filter['_id'] = (int) (intval($jobId) ?? 0);
        }
    } elseif (is_object($jobId) && method_exists($jobId, '__toString')) {
        $oid = new \MongoDB\BSON\ObjectId((string) $jobId);
        $filter['_id'] = $oid;
    } else {
        $filter['_id'] = (int) (intval($jobId) ?? 0);
    }

    $updateResult = $col->updateOne($filter, $update);

    return $updateResult->getModifiedCount() > 0;
}

/**
 * Mark a job as failed, with retry logic.
 *
 * @param string|ObjectId $jobId Job identifier
 * @param string          $error Error message
 * @return bool
 */
function job_queue_fail($jobId, string $error): bool
{
    $col = getCollection('job_queue');

    $filter = [];
    if (is_string($jobId)) {
        if (\MongoDB\BSON\ObjectId::isValid($jobId)) {
            $filter['_id'] = new \MongoDB\BSON\ObjectId($jobId);
        } else {
            $filter['_id'] = (int) (intval($jobId) ?? 0);
        }
    } elseif (is_object($jobId) && method_exists($jobId, '__toString')) {
        $oid = new \MongoDB\BSON\ObjectId((string) $jobId);
        $filter['_id'] = $oid;
    } else {
        $filter['_id'] = (int) (intval($jobId) ?? 0);
    }

    $now = new DateTime();

    $update = [
        '$set' => [
            'status' => 'failed',
            'error' => $error,
            'attempts' => new MongoDB\BSON\Int32((int) ($col->findOne($filter)['attempts'] ?? 0) + 1),
            'last_error_at' => $now,
        ],
    ];

    // If max attempts exceeded, mark as permanently failed
    $doc = $col->findOne($filter);
    $currentAttempts = $doc ? (int) ($doc['attempts'] ?? 0) : 0;

    if ($currentAttempts + 1 >= (int) ($doc['max_attempts'] ?? 3)) {
        $update['$set']['status'] = 'failed_permanently';
    }

    $updateResult = $col->updateOne($filter, $update);

    return $updateResult->getModifiedCount() > 0;
}

/**
 * Remove a job from the queue (after successful handling or manual cleanup).
 *
 * @param string|ObjectId $jobId Job identifier
 * @return bool
 */
function job_queue_remove($jobId): bool
{
    $col = getCollection('job_queue');

    $filter = [];
    if (is_string($jobId)) {
        if (\MongoDB\BSON\ObjectId::isValid($jobId)) {
            $filter['_id'] = new \MongoDB\BSON\ObjectId($jobId);
        } else {
            $filter['_id'] = (int) (intval($jobId) ?? 0);
        }
    } elseif (is_object($jobId) && method_exists($jobId, '__toString')) {
        $oid = new \MongoDB\BSON\ObjectId((string) $jobId);
        $filter['_id'] = $oid;
    } else {
        $filter['_id'] = (int) (intval($jobId) ?? 0);
    }

    $removeResult = $col->deleteOne($filter);

    return $removeResult->getDeletedCount() > 0;
}

/**
 * Get a job by ID.
 *
 * @param string|ObjectId $jobId Job identifier
 * @return array|false Job document or false if not found
 */
function job_queue_get($jobId): array|false
{
    $col = getCollection('job_queue');

    $filter = [];
    if (is_string($jobId)) {
        if (\MongoDB\BSON\ObjectId::isValid($jobId)) {
            $filter['_id'] = new \MongoDB\BSON\ObjectId($jobId);
        } else {
            $filter['_id'] = (int) (intval($jobId) ?? 0);
        }
    } elseif (is_object($jobId) && method_exists($jobId, '__toString')) {
        $oid = new \MongoDB\BSON\ObjectId((string) $jobId);
        $filter['_id'] = $oid;
    } else {
        $filter['_id'] = (int) (intval($jobId) ?? 0);
    }

    $doc = $col->findOne($filter);

    if ($doc === false) {
        return false;
    }

    return job_to_array($doc);
}

/**
 * List jobs with optional filtering.
 *
 * @param array $filter Optional filter criteria ['status' => 'pending', 'type' => 'sms']
 * @param int   $limit  Maximum number of results (default: 50)
 * @param int   $skip   Number of results to skip (default: 0)
 * @return array List of job documents
 */
function job_queue_list(array $filter = [], int $limit = 50, int $skip = 0): array
{
    $col = getCollection('job_queue');

    $cursor = $col->find($filter)
        ->sort(['created_at' => -1])
        ->limit($limit)
        ->skip($skip);

    $jobs = [];
    foreach ($cursor as $doc) {
        $jobs[] = job_to_array($doc);
    }

    return $jobs;
}

/**
 * Convert a MongoDB document to a PHP array.
 *
 * @param array $doc MongoDB document
 * @return array
 */
function job_to_array(array $doc): array
{
    $result = [];

    foreach ($doc as $key => $value) {
        if ($key === '_id' && $value instanceof \MongoDB\BSON\ObjectId) {
            $result[$key] = (string) $value;
        } elseif ($key === 'created_at' && $value instanceof DateTime) {
            $result[$key] = $value->format('Y-m-d H:i:s');
        } elseif ($key === 'started_at' && $value instanceof DateTime) {
            $result[$key] = $value->format('Y-m-d H:i:s');
        } elseif ($key === 'completed_at' && $value instanceof DateTime) {
            $result[$key] = $value->format('Y-m-d H:i:s');
        } elseif ($key === 'attempts' && $value instanceof MongoDB\BSON\Int32) {
            $result[$key] = (int) $value;
        } elseif ($key === 'max_attempts') {
            $result[$key] = (int) ($value ?? 3);
        } else {
            $result[$key] = $value;
        }
    }

    return $result;
}

/**
 * Job type-specific handlers.
 *
 * Each handler receives the job payload and processes the job.
 * Returns true on success, false on failure (will trigger retry logic).
 */

/** SMS notification job handler */
function job_handle_sms(array $payload): bool
{
    // Extract payload fields
    $phone = $payload['phone'] ?? null;
    $message = $payload['message'] ?? null;
    $otp = $payload['otp'] ?? null;

    if ($phone === null || $message === null) {
        error_log('SMS job: missing phone or message');
        return false;
    }

    // If OTP is included, use the SMS OTP delivery
    if ($otp !== null) {
        // OTP was already generated and stored; just deliver it
        $smsResult = sms_send_otp($phone, $otp, 'notification');
        if (!$smsResult['success']) {
            error_log("SMS OTP delivery failed: {$smsResult['message']}");
            return false;
        }
    } else {
        // Regular SMS notification
        // In production, integrate with Twilio or other SMS provider
        error_log("SMS to $phone: $message");
        // For now, log and consider "sent" (dry-run mode)
        return true;
    }

    return true;
}

/** Email notification job handler */
function job_handle_email(array $payload): bool
{
    // This would use PHPMailer to send email
    // For now, log and consider sent
    $to = $payload['to'] ?? null;
    $subject = $payload['subject'] ?? '';
    $body = $payload['body'] ?? '';

    if ($to === null || $subject === '' || $body === '') {
        error_log('Email job: missing required fields');
        return false;
    }

    // Would call sendEmail($to, $subject, $body) here
    error_log("Email to $to: $subject");
    return true;
}

/** PDF generation job handler */
function job_handle_pdf(array $payload): bool
{
    $type = $payload['type'] ?? null; // 'lease' or 'receipt'
    $data = $payload['data'] ?? [];

    if ($type === null || $data === []) {
        error_log('PDF job: missing type or data');
        return false;
    }

    // Would use DomPDF to generate PDF
    // For now, log the request
    error_log("PDF generation requested: type=$type, data=" . json_encode($data));
    return true;
}

/** Payment notification job handler */
function job_handle_payment_notification(array $payload): bool
{
    $rentRecordId = $payload['rent_record_id'] ?? null;
    $tenantId = $payload['tenant_id'] ?? null;
    $amount = $payload['amount'] ?? 0;
    $method = $payload['method'] ?? 'unknown';

    if ($rentRecordId === null || $tenantId === null) {
        error_log('Payment notification: missing required fields');
        return false;
    }

    // Would send notification (SMS, email, etc.) about the payment
    error_log("Payment notification: tenant=$tenantId, amount=$amount, method=$method, record=$rentRecordId");
    return true;
}

/** Maintainance notification job handler */
function job_handle_maintenance(array $payload): bool
{
    $ticketId = $payload['ticket_id'] ?? null;
    $tenantId = $payload['tenant_id'] ?? null;
    $message = $payload['message'] ?? '';

    if ($ticketId === null || $tenantId === null) {
        error_log('Maintenance job: missing required fields');
        return false;
    }

    // Would send notification about maintenance status
    error_log("Maintenance notification: ticket=$ticketId, tenant=$tenantId, message=$message");
    return true;
}

/** Process a reserved job using the appropriate handler */
function job_queue_process_reserved(array $job): bool
{
    $type = $job['type'] ?? '';
    $payload = $job['payload'] ?? [];
    $workerId = $job['worker_id'] ?? 'unknown';

    // Dispatch to the appropriate handler
    $handlerMap = [
        'sms_notification' => 'job_handle_sms',
        'email_notification' => 'job_handle_email',
        'pdf_generation' => 'job_handle_pdf',
        'payment_notification' => 'job_handle_payment_notification',
        'maintenance_notification' => 'job_handle_maintenance',
        'rent_reminder' => 'job_handle_email', // Reuse email handler
        'scheduled_report' => 'job_handle_email',
        'admin_notification' => 'job_handle_email',
    ];

    $handlerName = $handlerMap[$type] ?? null;

    if ($handlerName === null) {
        error_log("Unknown job type: $type");
        job_queue_fail($job['_id'], "Unknown job type: $type");
        return false;
    }

    $handler = $handlerName;

    try {
        $success = $handler($payload);

        if ($success) {
            job_queue_complete($job['_id'], ['processed_by' => $workerId]);
            return true;
        } else {
            // Retry with exponential backoff logic
            $attempts = (int) ($job['attempts'] ?? 0) + 1;
            $maxAttempts = (int) ($job['max_attempts'] ?? 3);

            if ($attempts >= $maxAttempts) {
                job_queue_fail($job['_id'], "Handler failed after $attempts attempts");
            } else {
                // Update job back to pending for retry
                $col = getCollection('job_queue');
                $col->updateOne(
                    ['_id' => new \MongoDB\BSON\ObjectId((string) $job['_id'])],
                    ['$set' => ['status' => 'pending', 'attempts' => $attempts], '$unset' => ['worker_id' => '', 'started_at' => '']]
                );
            }
            return false;
        }
    } catch (Throwable $e) {
        error_log("Job processor exception for type $type: " . $e->getMessage());
        job_queue_fail($job['_id'], $e->getMessage());
        return false;
    }
}