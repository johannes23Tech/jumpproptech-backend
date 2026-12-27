<?php
// config/mailer.php - Modern mailer configuration

use PHPMailer\PHPMailer\PHPMailer;
use PHPMailer\PHPMailer\Exception;

require_once __DIR__ . '/../vendor/autoload.php';
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/circuit_breaker.php';

/**
 * Send an email through the ServerSMTP (turboSMTP) HTTP API.
 *
 * Credentials are read from the backend environment only:
 *   SERVERSMTP_CONSUMER_KEY
 *   SERVERSMTP_CONSUMER_SECRET
 * Never expose these to the frontend.
 *
 * @return bool true when the message was accepted (HTTP 200)
 */
function sendEmailViaServerSmtpApi($to, $subject, $body, $altBody = '')
{
    $consumerKey = trim((string) (getenv('SERVERSMTP_CONSUMER_KEY') ?: ''));
    $consumerSecret = trim((string) (getenv('SERVERSMTP_CONSUMER_SECRET') ?: ''));

    if ($consumerKey === '' || $consumerSecret === '') {
        return false;
    }

    if (!function_exists('curl_init')) {
        error_log('ServerSMTP mailer error: PHP cURL extension is not available.');
        return false;
    }

    $apiUrl = trim((string) (getenv('SERVERSMTP_API_URL') ?: 'https://api.turbo-smtp.com/api/v2/mail/send'));

    $fromEmail = trim((string) (getenv('MAIL_FROM') ?: getenv('MAIL_USERNAME') ?: ''));
    $fromName  = trim((string) (getenv('MAIL_FROM_NAME') ?: 'Jump PropTech'));
    if ($fromEmail === '') {
        error_log('ServerSMTP mailer error: MAIL_FROM is not configured.');
        return false;
    }
    $from = $fromName !== '' ? $fromName . ' <' . $fromEmail . '>' : $fromEmail;

    $plain = trim((string) $altBody);
    if ($plain === '') {
        $plain = trim(html_entity_decode(strip_tags((string) $body), ENT_QUOTES | ENT_HTML5, 'UTF-8'));
    }

    $payload = json_encode([
        'from'         => $from,
        'to'           => $to,
        'subject'      => $subject,
        'content'      => $plain,
        'html_content' => $body,
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

    if ($payload === false) {
        error_log('ServerSMTP mailer error: failed to encode message payload.');
        return false;
    }

    $ch = curl_init($apiUrl);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => $payload,
        CURLOPT_HTTPHEADER     => [
            'consumerKey: ' . $consumerKey,
            'consumerSecret: ' . $consumerSecret,
            'Content-Type: application/json',
            'Accept: application/json',
        ],
        // Bounded timeouts: never let a stalled provider hang a request.
        CURLOPT_CONNECTTIMEOUT => 5,
        CURLOPT_TIMEOUT        => 15,
    ]);

    $response  = curl_exec($ch);
    $httpCode  = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $curlError = curl_error($ch);
    curl_close($ch);

    if ($response === false || $httpCode !== 200) {
        $detail = $response === false ? $curlError : substr((string) $response, 0, 300);
        error_log('ServerSMTP send failed (HTTP ' . $httpCode . '): ' . $detail);
        return false;
    }

    return true;
}

function sendEmail($to, $subject, $body, $altBody = '')
{
    $breaker = get_circuit_breaker('email', [
        'failure_threshold' => 5,
        'recovery_timeout' => 30,
        'timeout' => 10,
    ]);

    if (!$breaker->allow()) {
        error_log('Email circuit open — message not sent (email service temporarily unavailable).');
        return false;
    }

    // Preferred provider: ServerSMTP (turboSMTP) HTTP API.
    $consumerKey = trim((string) (getenv('SERVERSMTP_CONSUMER_KEY') ?: ''));
    $consumerSecret = trim((string) (getenv('SERVERSMTP_CONSUMER_SECRET') ?: ''));

    if ($consumerKey !== '' && $consumerSecret !== '') {
        if (sendEmailViaServerSmtpApi($to, $subject, $body, $altBody)) {
            $breaker->record_success();
            return true;
        }
        $breaker->record_failure();
        return false;
    }

    // Fallback: PHPMailer over SMTP (legacy configuration).
    $mail = new PHPMailer(true);

    try {
        // Server settings
        $mail->isSMTP();
        $mail->Host       = getenv('MAIL_HOST') ?: 'smtp.gmail.com';
        $mail->SMTPAuth   = true;

        $mail->Username   = getenv('MAIL_USERNAME');
        $mail->Password   = getenv('MAIL_PASSWORD');

        // Bounded SMTP timeout: never let a stalled provider hang a request.
        $mail->Timeout    = 10;

        // MAIL_ENCRYPTION: "ssl" (implicit TLS), "tls" (STARTTLS, default),
        // or "none" for a local capture server. Production must use ssl/tls.
        $encryption = strtolower((string) getenv('MAIL_ENCRYPTION'));
        if ($encryption === 'ssl') {
            $mail->SMTPSecure = PHPMailer::ENCRYPTION_SMTPS;
        } elseif ($encryption === 'none') {
            $mail->SMTPSecure = '';
            $mail->SMTPAutoTLS = false;
        } else {
            $mail->SMTPSecure = PHPMailer::ENCRYPTION_STARTTLS;
        }

        $mail->Port       = intval(getenv('MAIL_PORT')) ?: 587;

        // Recipients
        $mail->setFrom(getenv('MAIL_FROM') ?: getenv('MAIL_USERNAME'), getenv('MAIL_FROM_NAME') ?: 'Jump PropTech');
        $mail->addAddress($to);

        // Content
        $mail->isHTML(true);
        $mail->CharSet = 'UTF-8';
        $mail->Subject = $subject;
        $mail->Body    = $body;
        if ($altBody) {
            $mail->AltBody = $altBody;
        }

        $mail->send();
        $breaker->record_success();
        return true;
    } catch (Exception $e) {
        $breaker->record_failure();
        error_log("Message could not be sent. Mailer Error: {$mail->ErrorInfo}");
        return false;
    }
}
