<?php
declare(strict_types=1);

define('NOLISHNEGO_APP_INIT', true);

require_once __DIR__ . '/lib/cert_core.php';

header('Content-Type: text/plain; charset=utf-8');

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    http_response_code(405);
    exit('Method Not Allowed');
}

$cfgPath = __DIR__ . '/config.php';
if (!is_file($cfgPath)) {
    http_response_code(500);
    exit('Config missing');
}
$cfg = require $cfgPath;

$raw = file_get_contents('php://input');
$data = json_decode((string)$raw, true);
if (!is_array($data)) {
    nlLog('tbank_webhook.log', 'Invalid JSON payload');
    http_response_code(400);
    exit('Invalid JSON');
}

$expectedTerminal = (string)($cfg['tbank']['terminal_key'] ?? '');
$password = (string)($cfg['tbank']['password'] ?? '');
$gotTerminal = (string)($data['TerminalKey'] ?? '');
$gotToken = (string)($data['Token'] ?? '');

if ($expectedTerminal === '' || $password === '' || !hash_equals($expectedTerminal, $gotTerminal)) {
    nlLog('tbank_webhook.log', 'TerminalKey mismatch | got=' . $gotTerminal);
    http_response_code(403);
    exit('Invalid TerminalKey');
}

$calcToken = nlTbankSign($data, $password);
if ($gotToken === '' || !hash_equals($calcToken, $gotToken)) {
    nlLog('tbank_webhook.log', 'Bad Token | order=' . (string)($data['OrderId'] ?? ''));
    http_response_code(403);
    exit('Invalid Token');
}

$orderId = (string)($data['OrderId'] ?? '');
$status = (string)($data['Status'] ?? '');
$success = !empty($data['Success']);
$amount = (int)($data['Amount'] ?? 0);
$paymentId = (string)($data['PaymentId'] ?? '');

nlLog('tbank_webhook.log', "OK sig | order={$orderId} | payment={$paymentId} | status={$status} | success=" . ($success ? '1' : '0') . " | amount={$amount}");

if ($status === 'CONFIRMED' && $success && $orderId !== '') {
    $order = nlLoadOrder($orderId);
    if ($order === null) {
        nlLog('tbank_webhook.log', "Order not found | order={$orderId}");
    } else {
        $expectedAmount = (int)$order['price'] * 100;
        if ($amount !== $expectedAmount) {
            nlLog('tbank_webhook.log', "AMOUNT MISMATCH | order={$orderId} | expected={$expectedAmount} | got={$amount}");
        } else {
            nlFinalizePaidOrder($orderId, $cfg, $data);
        }
    }
} elseif (in_array($status, ['REJECTED', 'CANCELED', 'DEADLINE_EXPIRED', 'REVERSED', 'REFUNDED'], true) && $orderId !== '') {
    $order = nlLoadOrder($orderId);
    if ($order !== null && empty($order['paid_processed'])) {
        $order['status'] = strtolower($status);
        nlSaveOrder($order);
    }
}

http_response_code(200);
echo 'OK';
