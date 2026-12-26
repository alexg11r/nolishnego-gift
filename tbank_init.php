<?php
declare(strict_types=1);

define('NOLISHNEGO_APP_INIT', true);

require_once __DIR__ . '/lib/cert_core.php';

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    nlJsonOut(405, ['ok' => false, 'error' => 'Метод не поддерживается.']);
}

$cfgPath = __DIR__ . '/config.php';
if (!is_file($cfgPath)) {
    nlJsonOut(500, ['ok' => false, 'error' => 'Конфигурация витрины не найдена.']);
}
$cfg = require $cfgPath;

// Проверка AJAX-заголовка
if (strtolower((string)($_SERVER['HTTP_X_REQUESTED_WITH'] ?? '')) !== 'xmlhttprequest') {
    nlJsonOut(403, ['ok' => false, 'error' => 'Некорректный заголовок запроса.']);
}

// Same-Origin проверка
$serverHost = nlNormalizeHost((string)($_SERVER['HTTP_HOST'] ?? ''));
$allowedHosts = array_filter(array_map('nlNormalizeHost', (array)($cfg['security']['allowed_hosts'] ?? [])));
if ($serverHost !== '') {
    $allowedHosts[] = $serverHost;
}
$originHeader = trim((string)($_SERVER['HTTP_ORIGIN'] ?? ''));
$refererHeader = trim((string)($_SERVER['HTTP_REFERER'] ?? ''));
if ($originHeader !== '') {
    $originHost = nlNormalizeHost((string)(parse_url($originHeader, PHP_URL_HOST) ?? ''));
    if ($originHost === '' || !in_array($originHost, $allowedHosts, true)) {
        nlJsonOut(403, ['ok' => false, 'error' => 'Запрос с недопустимого источника.']);
    }
} elseif ($refererHeader !== '') {
    $refHost = nlNormalizeHost((string)(parse_url($refererHeader, PHP_URL_HOST) ?? ''));
    if ($refHost === '' || !in_array($refHost, $allowedHosts, true)) {
        nlJsonOut(403, ['ok' => false, 'error' => 'Недопустимый источник перехода.']);
    }
}

$raw = file_get_contents('php://input');
if ($raw === false || strlen($raw) > 16384) {
    nlJsonOut(400, ['ok' => false, 'error' => 'Некорректный размер запроса.']);
}
$in = json_decode($raw, true);
if (!is_array($in)) {
    nlJsonOut(400, ['ok' => false, 'error' => 'Ожидается JSON.']);
}

// Honeypot
if (trim((string)($in['website'] ?? '')) !== '') {
    nlJsonOut(400, ['ok' => false, 'error' => 'Проверка формы не пройдена.']);
}

// Анти-бот проверка минимального времени заполнения
$minFillSec = (int)($cfg['security']['min_fill_seconds'] ?? 2);
$openedAtMs = isset($in['opened_at']) && is_numeric($in['opened_at']) ? (int)$in['opened_at'] : 0;
if ($openedAtMs > 0) {
    $elapsedSec = (int)floor((microtime(true) * 1000 - $openedAtMs) / 1000);
    if ($elapsedSec >= 0 && $elapsedSec < $minFillSec) {
        nlJsonOut(429, ['ok' => false, 'error' => 'Слишком быстрая отправка формы. Подождите пару секунд и нажмите снова.']);
    }
}

// Rate limit по IP
$ip = nlClientIp();
$rlWindow = (int)($cfg['security']['rate_limit_window'] ?? 900);
$rlMax = (int)($cfg['security']['rate_limit_max'] ?? 8);
$rlCooldown = (int)($cfg['security']['rate_limit_cooldown'] ?? 10);
$rlFile = nlPrivateDir() . '/rl_' . hash('sha256', $ip) . '.json';
$now = time();
$timestamps = [];
if (is_file($rlFile)) {
    $prev = json_decode((string)@file_get_contents($rlFile), true);
    if (is_array($prev)) {
        foreach ($prev as $ts) {
            if (is_int($ts) && ($now - $ts) < $rlWindow) {
                $timestamps[] = $ts;
            }
        }
    }
}
if (!empty($timestamps)) {
    $lastTs = max($timestamps);
    if (($now - $lastTs) < $rlCooldown) {
        nlJsonOut(429, ['ok' => false, 'error' => 'Подождите несколько секунд перед повторной попыткой.']);
    }
}
if (count($timestamps) >= $rlMax) {
    nlJsonOut(429, ['ok' => false, 'error' => 'Слишком много попыток оплаты. Попробуйте позже или напишите в Telegram @nolishnego.']);
}
$timestamps[] = $now;
@file_put_contents($rlFile, json_encode($timestamps), LOCK_EX);

// Валидация номинала и оформления
$serviceId = nlCleanStr($in['service_id'] ?? '', 40);
$services = $cfg['services'] ?? [];
if (!isset($services[$serviceId])) {
    nlJsonOut(400, ['ok' => false, 'error' => 'Выберите номинал сертификата.']);
}
$service = $services[$serviceId];
$price = (int)$service['price'];

$audience = nlCleanStr($in['audience'] ?? 'women', 20);
$audiences = $cfg['audiences'] ?? ['women' => 'Для неё', 'men' => 'Для него'];
if (!isset($audiences[$audience])) {
    $audience = 'women';
}
$audienceLabel = (string)$audiences[$audience];

$edition = nlCleanStr($in['edition'] ?? '', 40);
$editions = $cfg['editions'] ?? [];
if (!isset($editions[$edition])) {
    $edition = $audience === 'men' ? 'men_concrete' : 'women_concrete';
}
$editionLabel = (string)($editions[$edition] ?? $audienceLabel);

$ribbon = nlCleanStr($in['ribbon'] ?? '', 30);
$ribbons = $cfg['ribbons'] ?? [];
if (!isset($ribbons[$ribbon])) {
    $ribbon = $audience === 'men' ? 'steel' : 'bronze';
}
$ribbonLabel = (string)($ribbons[$ribbon] ?? $ribbon);

$rec = nlCleanStr($in['rec'] ?? '', 48);
if ($rec === '') {
    nlJsonOut(400, ['ok' => false, 'error' => 'Укажите имя получателя для сертификата.']);
}
$snd = nlCleanStr($in['snd'] ?? '', 48);
$wish = nlCleanStr($in['wish'] ?? '', 160, true);
if ($wish === '') {
    $wish = 'Подарок, который порадует тебя. А возможно, и меня…';
}

$phoneRaw = nlCleanStr($in['phone'] ?? '', 32);
$phoneDigits = preg_replace('/\D+/', '', $phoneRaw) ?? '';
if (strlen($phoneDigits) === 11 && $phoneDigits[0] === '8') {
    $phoneDigits = '7' . substr($phoneDigits, 1);
} elseif (strlen($phoneDigits) === 10 && $phoneDigits[0] === '9') {
    $phoneDigits = '7' . $phoneDigits;
}
if (strlen($phoneDigits) < 10 || strlen($phoneDigits) > 15) {
    nlJsonOut(400, ['ok' => false, 'error' => 'Введите корректный номер телефона.']);
}
$phoneE164 = '+' . $phoneDigits;

$channel = nlCleanStr($in['channel'] ?? 'telegram', 20);
if (!in_array($channel, ['telegram', 'whatsapp', 'email'], true)) {
    $channel = 'telegram';
}

$tgHandle = ltrim(nlCleanStr($in['tg_handle'] ?? '', 40), '@');
$tgHandle = preg_replace('/[^a-zA-Z0-9_]/', '', $tgHandle) ?? '';

$email = nlCleanStr($in['email'] ?? '', 100);
if ($email !== '' && filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
    nlJsonOut(400, ['ok' => false, 'error' => 'Введите корректный email.']);
}
if ($channel === 'email' && $email === '') {
    nlJsonOut(400, ['ok' => false, 'error' => 'Укажите email для отправки сертификата.']);
}

$deliveryMode = nlCleanStr($in['delivery_mode'] ?? 'now', 20);
if (!in_array($deliveryMode, ['now', 'scheduled'], true)) {
    $deliveryMode = 'now';
}
$sendAt = $deliveryMode === 'scheduled' ? nlCleanStr($in['send_at'] ?? '', 32) : '';

// Проверка ключей Т-Банка
$terminalKey = trim((string)($cfg['tbank']['terminal_key'] ?? ''));
$password = trim((string)($cfg['tbank']['password'] ?? ''));
if ($terminalKey === '' || $password === '') {
    nlJsonOut(503, ['ok' => false, 'error' => 'Онлайн-оплата временно не настроена. Напишите нам в Telegram @nolishnego.']);
}

// Генерация уникальных кодов заказа и секретного токена выдачи
$certNum = random_int(1000, 9999);
$code = 'NL-26-' . $certNum;
$orderId = 'NL26-' . $certNum . '-' . strtoupper(bin2hex(random_bytes(3)));
$accessToken = bin2hex(random_bytes(16));

$order = [
    'order_id'       => $orderId,
    'code'           => $code,
    'access_token'   => $accessToken,
    'status'         => 'pending',
    'paid_processed' => false,
    'created_at'     => date('Y-m-d H:i:s'),
    'service_id'     => $serviceId,
    'service_title'  => (string)$service['title'],
    'card_title'     => (string)$service['card_title'],
    'price'          => $price,
    'price_display'  => nlRub($price),
    'audience'       => $audience,
    'audience_label' => $audienceLabel,
    'edition'        => $edition,
    'edition_label'  => $editionLabel,
    'ribbon'         => $ribbon,
    'ribbon_label'   => $ribbonLabel,
    'rec'            => $rec,
    'snd'            => $snd,
    'wish'           => $wish,
    'channel'        => $channel,
    'phone'          => $phoneE164,
    'phone_digits'   => $phoneDigits,
    'tg_handle'      => $tgHandle,
    'email'          => $email,
    'delivery_mode'  => $deliveryMode,
    'send_at'        => $sendAt,
    'ip'             => $ip,
    'payment_id'     => '',
    'payment_url'    => '',
    'admin_notified' => false,
    'email_sent'     => false,
];

nlSaveOrder($order);

$baseUrl = nlBaseUrl();
$successUrl = $baseUrl . '/success.php?o=' . rawurlencode($orderId) . '&t=' . rawurlencode($accessToken);
$failUrl = $baseUrl . '/?pay=fail#cert-studio';
$notifyUrl = $baseUrl . '/tbank_webhook.php';

$tbankData = [
    'Phone'     => $phoneE164,
    'cert_code' => $code,
];
if ($email !== '') {
    $tbankData['Email'] = $email;
}

$initPayload = [
    'Amount'          => $price * 100,
    'OrderId'         => $orderId,
    'Description'     => 'Подарочный сертификат «Ничего лишнего» № ' . $code,
    'NotificationURL' => $notifyUrl,
    'SuccessURL'      => $successUrl,
    'FailURL'         => $failUrl,
    'Language'        => 'ru',
    'DATA'            => $tbankData,
];

if (!empty($cfg['tbank']['receipt_enabled'])) {
    $receipt = [
        'Phone'    => $phoneE164,
        'Taxation' => (string)($cfg['tbank']['taxation'] ?? 'usn_income'),
        'Items'    => [
            [
                'Name'          => 'Подарочный сертификат «Ничего лишнего» № ' . $code,
                'Price'         => $price * 100,
                'Quantity'      => 1,
                'Amount'        => $price * 100,
                'Tax'           => (string)($cfg['tbank']['tax'] ?? 'none'),
                'PaymentMethod' => 'full_prepayment',
                'PaymentObject' => 'payment',
            ],
        ],
    ];
    if ($email !== '') {
        $receipt['Email'] = $email;
    }
    $initPayload['Receipt'] = $receipt;
}

$resp = nlTbankRequest($cfg, 'Init', $initPayload);

if (empty($resp['Success']) || empty($resp['PaymentURL'])) {
    $errCode = (string)($resp['ErrorCode'] ?? 'ERR');
    $errMsg = (string)($resp['Message'] ?? 'Unknown error');
    $errDetails = (string)($resp['Details'] ?? '');
    nlLog('tbank_errors.log', "Init failed | order={$orderId} | code={$errCode} | msg={$errMsg} | details={$errDetails}");

    $order['status'] = 'init_failed';
    $order['init_error'] = trim($errCode . ' ' . $errMsg);
    nlSaveOrder($order);

    nlJsonOut(502, [
        'ok'    => false,
        'error' => 'Не удалось открыть страницу оплаты Т-Банка. Попробуйте ещё раз или напишите нам в Telegram @nolishnego.',
    ]);
}

$order['payment_id'] = (string)($resp['PaymentId'] ?? '');
$order['payment_url'] = (string)$resp['PaymentURL'];
nlSaveOrder($order);

nlJsonOut(200, [
    'ok'          => true,
    'order_id'    => $orderId,
    'order_code'  => $code,
    'payment_url' => $order['payment_url'],
]);
