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

// Опциональная проверка secret_token вебхука Telegram (если задан в config.php)
$expectedSecret = trim((string)($cfg['telegram']['webhook_secret'] ?? ''));
if ($expectedSecret !== '') {
    $gotSecret = (string)($_SERVER['HTTP_X_TELEGRAM_BOT_API_SECRET_TOKEN'] ?? '');
    if (!hash_equals($expectedSecret, $gotSecret)) {
        http_response_code(403);
        exit('Forbidden');
    }
}

$raw = file_get_contents('php://input');
$update = json_decode((string)$raw, true);
if (!is_array($update)) {
    http_response_code(200);
    exit('OK');
}

$message = $update['message'] ?? null;
if (!is_array($message)) {
    http_response_code(200);
    exit('OK');
}

$chatId = (string)($message['chat']['id'] ?? '');
$text = trim((string)($message['text'] ?? ''));
if ($chatId === '') {
    http_response_code(200);
    exit('OK');
}

$managerTg = ltrim(trim((string)($cfg['telegram']['manager_tg'] ?? 'nolishnego')), '@');

if (preg_match('/^\/start(?:@\w+)?(?:\s+([a-fA-F0-9]{16,64}))?$/', $text, $m)) {
    $startToken = isset($m[1]) ? strtolower($m[1]) : '';
    if ($startToken !== '') {
        $order = nlFindOrderByToken($startToken);
        if ($order !== null && ($order['status'] ?? '') === 'paid') {
            $files = nlEnsureCertificateFiles($order, $cfg);

            $intro = "🎁 <b>Ваш подарочный сертификат № " . nlEsc((string)$order['code']) . "</b>\n"
                . "Салон «Ничего лишнего»\n\n"
                . "<b>Номинал:</b> " . nlEsc((string)$order['price_display']) . "\n"
                . "<b>Получатель:</b> " . nlEsc((string)$order['rec']) . "\n\n"
                . "Действует на лазерную эпиляцию, восковую депиляцию, шугаринг, а также на полную или частичную оплату абонемента.\n\n"
                . "📍 Москва, м. Водный стадион, ул. Смольная, д. 2, БЦ «Смола», офис 318\n"
                . "📞 " . nlEsc((string)$cfg['studio']['phone']) . " · @" . nlEsc($managerTg);

            nlTgRequest($cfg, 'sendMessage', [
                'chat_id'                  => $chatId,
                'text'                     => $intro,
                'parse_mode'               => 'HTML',
                'disable_web_page_preview' => 'true',
            ]);

            if ($files !== null) {
                if (is_file($files['png'])) {
                    nlTgRequest($cfg, 'sendPhoto', [
                        'chat_id' => $chatId,
                        'photo'   => new CURLFile($files['png'], 'image/png', 'Sertifikat_' . $order['code'] . '.png'),
                        'caption' => '🖼 Открытка для отправки в мессенджер (PNG) · № ' . $order['code'],
                    ], true);
                }
                if (is_file($files['pdf'])) {
                    nlTgRequest($cfg, 'sendDocument', [
                        'chat_id'  => $chatId,
                        'document' => new CURLFile($files['pdf'], 'application/pdf', 'Sertifikat_' . $order['code'] . '_A5.pdf'),
                        'caption'  => '📄 Версия для печати (PDF A5) · № ' . $order['code'],
                    ], true);
                }
            }
        } elseif ($order !== null) {
            nlTgRequest($cfg, 'sendMessage', [
                'chat_id' => $chatId,
                'text'    => "Оплата по сертификату № {$order['code']} ещё обрабатывается. Подождите 10 секунд и перейдите по кнопке снова или напишите нам в @{$managerTg}.",
            ]);
        } else {
            nlTgRequest($cfg, 'sendMessage', [
                'chat_id' => $chatId,
                'text'    => "Сертификат по этой ссылке не найден. Если вы уже оплатили заказ, напишите нам в @{$managerTg} — сразу поможем.",
            ]);
        }
    } else {
        $welcome = "Здравствуйте! Это бот подарочных сертификатов салона «Ничего лишнего».\n\n"
            . "Оформить именной сертификат онлайн: https://nolishnego-gift.ru\n"
            . "Вопросы и запись: {$cfg['studio']['phone']} · @{$managerTg}";
        nlTgRequest($cfg, 'sendMessage', [
            'chat_id'                  => $chatId,
            'text'                     => $welcome,
            'disable_web_page_preview' => 'true',
        ]);
    }
}

http_response_code(200);
echo 'OK';
