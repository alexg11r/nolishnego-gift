<?php
declare(strict_types=1);

define('NOLISHNEGO_APP_INIT', true);

require_once __DIR__ . '/lib/cert_core.php';

$cfgPath = __DIR__ . '/config.php';
if (!is_file($cfgPath)) {
    http_response_code(500);
    exit('Config missing');
}
$cfg = require $cfgPath;

$orderId = preg_replace('/[^a-zA-Z0-9_-]/', '', (string)($_GET['o'] ?? '')) ?? '';
$token = preg_replace('/[^a-f0-9]/', '', strtolower((string)($_GET['t'] ?? ''))) ?? '';
$type = strtolower((string)($_GET['type'] ?? 'png'));
$inline = (string)($_GET['inline'] ?? '') === '1';

if ($orderId === '' || strlen($token) < 16 || !in_array($type, ['png', 'pdf'], true)) {
    http_response_code(400);
    exit('Bad request');
}

$order = nlLoadOrder($orderId);
if ($order === null || !hash_equals((string)($order['access_token'] ?? ''), $token)) {
    http_response_code(403);
    exit('Access denied');
}

if (($order['status'] ?? '') !== 'paid') {
    http_response_code(402);
    exit('Payment required');
}

$files = nlEnsureCertificateFiles($order, $cfg);
if ($files === null || empty($files[$type]) || !is_file($files[$type])) {
    http_response_code(500);
    exit('Certificate file unavailable');
}

$filePath = $files[$type];
$code = preg_replace('/[^a-zA-Z0-9_-]/', '', (string)$order['code']) ?: 'NL';
$fileName = $type === 'pdf' ? "Sertifikat_{$code}_A5.pdf" : "Sertifikat_{$code}.png";
$mime = $type === 'pdf' ? 'application/pdf' : 'image/png';
$disposition = $inline ? 'inline' : 'attachment';

header('Content-Type: ' . $mime);
header('Content-Length: ' . (string)filesize($filePath));
header('Content-Disposition: ' . $disposition . '; filename="' . $fileName . '"');
header('Cache-Control: private, max-age=3600');
header('X-Content-Type-Options: nosniff');

readfile($filePath);
exit;
