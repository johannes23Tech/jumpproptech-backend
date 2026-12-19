<?php
// config/mailer.php - Modern mailer configuration

use PHPMailer\PHPMailer\PHPMailer;
use PHPMailer\PHPMailer\Exception;

require_once __DIR__ . '/../vendor/autoload.php';
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/circuit_breaker.php';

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
