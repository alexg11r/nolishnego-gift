<?php
declare(strict_types=1);

define('NOLISHNEGO_APP_INIT', true);

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('X-Content-Type-Options: nosniff');

$cfg = require __DIR__ . '/config.php';

function jsonOut(int $status, array $payload): void
{
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function cleanStr($value, int $maxLen = 120, bool $allowNewlines = false): string
{
    if (!is_string($value)) {
        return '';
    }
    $s = str_replace("\0", '', $value);
    if ($allowNewlines) {
        $s = preg_replace('/[^\P{C}\n\r\t]+/u', '', $s) ?? '';
        $s = preg_replace('/[ \t]+/u', ' ', $s) ?? '';
        $s = preg_replace('/\R{2,}/u', "\n", $s) ?? '';
    } else {
        $s = preg_replace('/[\p{C}\r\n\t]+/u', ' ', $s) ?? '';
        $s = preg_replace('/\s{2,}/u', ' ', $s) ?? '';
    }
    $s = trim($s);
    if (function_exists('mb_substr')) {
        return mb_substr($s, 0, $maxLen, 'UTF-8');
    }
    return substr($s, 0, $maxLen);
}

function upperUtf8(string $s): string
{
    return function_exists('mb_strtoupper') ? mb_strtoupper($s, 'UTF-8') : strtoupper($s);
}

function escHtml(string $s): string
{
    return htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function rubFmt(int $amount): string
{
    return number_format($amount, 0, '.', ' ') . ' ₽';
}

function normalizeHost(string $host): string
{
    $host = strtolower(trim($host));
    $host = preg_replace('/:\d+$/', '', $host) ?? $host;
    return preg_replace('/^www\./', '', $host) ?? $host;
}

function getClientIp(): string
{
    $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    return preg_replace('/[^0-9a-fA-F:.,]/', '', (string)$ip) ?: '0.0.0.0';
}

// 1. Только POST
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    jsonOut(405, ['ok' => false, 'error' => 'Метод не поддерживается.']);
}

// 2. CSRF / Same-Origin проверка
$requestedWith = strtolower((string)($_SERVER['HTTP_X_REQUESTED_WITH'] ?? ''));
if ($requestedWith !== 'xmlhttprequest') {
    jsonOut(403, ['ok' => false, 'error' => 'Недопустимый источник запроса.']);
}

$serverHost = normalizeHost((string)($_SERVER['HTTP_HOST'] ?? ''));
$allowedHosts = array_map('normalizeHost', $cfg['security']['allowed_hosts'] ?? []);
if ($serverHost !== '') {
    $allowedHosts[] = $serverHost;
}
$originHeader = (string)($_SERVER['HTTP_ORIGIN'] ?? '');
$refererHeader = (string)($_SERVER['HTTP_REFERER'] ?? '');
$checkUrl = $originHeader !== '' ? $originHeader : $refererHeader;
if ($checkUrl !== '' && !empty($allowedHosts)) {
    $parsedHost = normalizeHost((string)(parse_url($checkUrl, PHP_URL_HOST) ?? ''));
    if ($parsedHost === '' || !in_array($parsedHost, $allowedHosts, true)) {
        jsonOut(403, ['ok' => false, 'error' => 'Запрос с постороннего домена отклонён.']);
    }
}

// 3. Читаем JSON (лимит 16 КБ)
$rawBody = file_get_contents('php://input', false, null, 0, 16385);
if ($rawBody === false || strlen($rawBody) > 16384) {
    jsonOut(413, ['ok' => false, 'error' => 'Слишком большой объём данных.']);
}
$input = json_decode($rawBody, true);
if (!is_array($input)) {
    jsonOut(400, ['ok' => false, 'error' => 'Некорректный формат запроса.']);
}

// 4. Honeypot
if (trim((string)($input['website'] ?? '')) !== '') {
    jsonOut(200, [
        'ok'            => true,
        'order_code'    => 'NL-26-0000',
        'service_title' => 'Заявка принята',
        'total'         => 0,
        'telegram_sent' => false,
    ]);
}

// 5. Проверка минимального времени заполнения
$minFillSec = (int)($cfg['security']['min_fill_seconds'] ?? 2);
$openedAtMs = (int)($input['opened_at'] ?? 0);
$nowMs = (int)round(microtime(true) * 1000);
if ($openedAtMs > 0 && ($nowMs - $openedAtMs) < ($minFillSec * 1000)) {
    jsonOut(429, ['ok' => false, 'error' => 'Слишком быстрая отправка. Повторите через пару секунд.']);
}

// 6. Приватное хранилище (вне public_html) + rate-limit
$parentDir = dirname(__DIR__);
$privateDir = (is_dir($parentDir) && is_writable($parentDir))
    ? ($parentDir . '/nolishnego_private')
    : (__DIR__ . '/data');
$rlDir = $privateDir . '/ratelimit';
if (!is_dir($rlDir)) {
    @mkdir($rlDir, 0750, true);
}
$ipHash = hash('sha256', getClientIp() . '|' . __DIR__);
$rlFile = $rlDir . '/' . $ipHash . '.json';
$now = time();
$window = (int)($cfg['security']['rate_limit_window'] ?? 900);
$maxReq = (int)($cfg['security']['rate_limit_max'] ?? 5);
$cooldown = (int)($cfg['security']['rate_limit_cooldown'] ?? 15);

$fp = @fopen($rlFile, 'c+');
if ($fp !== false) {
    if (flock($fp, LOCK_EX)) {
        $rawRl = stream_get_contents($fp);
        $timestamps = json_decode((string)$rawRl, true);
        if (!is_array($timestamps)) {
            $timestamps = [];
        }
        $timestamps = array_values(array_filter($timestamps, static function ($ts) use ($now, $window): bool {
            return is_int($ts) && ($now - $ts) < $window;
        }));
        if (!empty($timestamps)) {
            $lastTs = end($timestamps);
            if (($now - $lastTs) < $cooldown) {
                flock($fp, LOCK_UN);
                fclose($fp);
                jsonOut(429, ['ok' => false, 'error' => 'Подождите немного перед повторной отправкой заявки.']);
            }
            if (count($timestamps) >= $maxReq) {
                flock($fp, LOCK_UN);
                fclose($fp);
                jsonOut(429, ['ok' => false, 'error' => 'Слишком много заявок за короткое время. Напишите нам в Telegram или попробуйте позже.']);
            }
        }
        $timestamps[] = $now;
        ftruncate($fp, 0);
        rewind($fp);
        fwrite($fp, json_encode($timestamps));
        fflush($fp);
        flock($fp, LOCK_UN);
    }
    fclose($fp);
}

if (random_int(1, 10) === 1 && is_dir($rlDir)) {
    foreach (glob($rlDir . '/*.json') ?: [] as $oldFile) {
        if (@filemtime($oldFile) < ($now - 3600)) {
            @unlink($oldFile);
        }
    }
}

// 7. Серверный расчёт и валидация (строго 5 номиналов из config.php)
$serviceId = cleanStr((string)($input['service_id'] ?? ''), 24);
if (!isset($cfg['services'][$serviceId])) {
    jsonOut(422, ['ok' => false, 'error' => 'Выберите номинал сертификата.']);
}
$svc = $cfg['services'][$serviceId];
$serviceTitle = (string)$svc['title'];
$cardTitle    = (string)($svc['card_title'] ?? $svc['title']);
$servicePrice = (int)$svc['price'];
$priceDisplay = rubFmt($servicePrice);

$audience = cleanStr((string)($input['audience'] ?? 'women'), 16);
if (!isset($cfg['audiences'][$audience])) {
    $audience = 'women';
}

$edition = cleanStr((string)($input['edition'] ?? ($audience === 'men' ? 'graphite' : 'concrete')), 16);
if (!isset($cfg['editions'][$edition])) {
    $edition = $audience === 'men' ? 'graphite' : 'concrete';
}

$ribbon = cleanStr((string)($input['ribbon'] ?? ($audience === 'men' ? 'graphite' : 'bronze')), 16);
if (!isset($cfg['ribbons'][$ribbon])) {
    $ribbon = $audience === 'men' ? 'graphite' : 'bronze';
}

$rec = cleanStr((string)($input['rec'] ?? ''), 44);
if ($rec === '') {
    jsonOut(422, ['ok' => false, 'error' => 'Укажите имя получателя для сертификата.']);
}

$snd = cleanStr((string)($input['snd'] ?? ''), 44);
$wish = cleanStr((string)($input['wish'] ?? ''), 145);
if ($wish === '') {
    $wish = 'Идеальной гладкости, лёгкости и заботы о себе в новом году — без спешки и ничего лишнего.';
}

$channel = cleanStr((string)($input['channel'] ?? 'telegram'), 16);
if (!in_array($channel, ['telegram', 'whatsapp', 'email'], true)) {
    $channel = 'telegram';
}

$phoneRaw = cleanStr((string)($input['phone'] ?? ''), 28);
$phoneDigits = preg_replace('/\D+/', '', $phoneRaw) ?? '';
if (strlen($phoneDigits) < 10 || strlen($phoneDigits) > 15) {
    jsonOut(422, ['ok' => false, 'error' => 'Введите корректный номер телефона (10–11 цифр).']);
}
if (strlen($phoneDigits) === 11 && $phoneDigits[0] === '8') {
    $phoneDigits = '7' . substr($phoneDigits, 1);
} elseif (strlen($phoneDigits) === 10) {
    $phoneDigits = '7' . $phoneDigits;
}
$phoneFormatted = '+' . $phoneDigits;

$tgHandle = cleanStr((string)($input['tg_handle'] ?? ''), 40);
$tgHandle = ltrim($tgHandle, '@');
$tgHandle = preg_replace('/[^a-zA-Z0-9_]/', '', $tgHandle) ?? '';

$email = cleanStr((string)($input['email'] ?? ''), 90);
if ($channel === 'email') {
    if ($email === '' || filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
        jsonOut(422, ['ok' => false, 'error' => 'Введите корректный email для получения сертификата.']);
    }
} elseif ($email !== '' && filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
    $email = '';
}

$deliveryMode = cleanStr((string)($input['delivery_mode'] ?? 'now'), 16);
if (!in_array($deliveryMode, ['now', 'scheduled'], true)) {
    $deliveryMode = 'now';
}
$sendAt = cleanStr((string)($input['send_at'] ?? ''), 32);

// 8. Уникальный номер сертификата
$orderCode = 'NL-26-' . (string)random_int(1000, 9999);

$order = [
    'code'           => $orderCode,
    'created_at'     => date('Y-m-d H:i:s'),
    'service_id'     => $serviceId,
    'service_title'  => $serviceTitle,
    'card_title'     => $cardTitle,
    'price'          => $servicePrice,
    'price_display'  => $priceDisplay,
    'audience'       => $audience,
    'audience_label' => $cfg['audiences'][$audience],
    'edition'        => $edition,
    'edition_label'  => $cfg['editions'][$edition],
    'ribbon'         => $ribbon,
    'ribbon_label'   => $cfg['ribbons'][$ribbon],
    'rec'            => $rec,
    'snd'            => $snd,
    'wish'           => $wish,
    'channel'        => $channel,
    'phone'          => $phoneFormatted,
    'phone_digits'   => $phoneDigits,
    'tg_handle'      => $tgHandle,
    'email'          => $email,
    'delivery_mode'  => $deliveryMode,
    'send_at'        => $sendAt,
];

// =========================================================================
// Серверный генератор сертификата в стиле nolishnego.ru: PNG 1600x1000 + PDF A5
// =========================================================================

function hexToRgb(string $hex): array
{
    $hex = ltrim($hex, '#');
    return [
        hexdec(substr($hex, 0, 2)),
        hexdec(substr($hex, 2, 2)),
        hexdec(substr($hex, 4, 2)),
    ];
}

function fitFontSize(string $text, string $font, float $maxSize, float $minSize, int $maxWidth): float
{
    $size = $maxSize;
    while ($size > $minSize) {
        $box = @imagettfbbox($size, 0, $font, $text);
        if ($box === false) {
            break;
        }
        $width = abs($box[2] - $box[0]);
        if ($width <= $maxWidth) {
            return $size;
        }
        $size -= 2.0;
    }
    return $minSize;
}

function wrapTtfLines(string $text, string $font, float $size, int $maxWidth, int $maxLines = 3): array
{
    $words = preg_split('/\s+/u', trim($text)) ?: [];
    $lines = [];
    $current = '';

    $totalWords = count($words);
    for ($i = 0; $i < $totalWords; $i++) {
        $word = $words[$i];
        $candidate = $current === '' ? $word : ($current . ' ' . $word);
        $box = @imagettfbbox($size, 0, $font, $candidate);
        $w = $box ? abs($box[2] - $box[0]) : 0;
        if ($w <= $maxWidth || $current === '') {
            $current = $candidate;
        } else {
            if (count($lines) >= $maxLines - 1) {
                $lines[] = rtrim($current, '.,;:!? ') . '…';
                $current = '';
                break;
            }
            $lines[] = $current;
            $current = $word;
        }
    }
    if ($current !== '' && count($lines) < $maxLines) {
        $lines[] = $current;
    }
    return $lines;
}

function drawTtfRight($img, float $size, int $rightX, int $y, int $color, string $font, string $text): void
{
    $box = @imagettfbbox($size, 0, $font, $text);
    $w = $box ? abs($box[2] - $box[0]) : 0;
    @imagettftext($img, $size, 0, (int)round($rightX - $w), $y, $color, $font, $text);
}

function drawTtfCenter($img, float $size, int $centerX, int $y, int $color, string $font, string $text): void
{
    $box = @imagettfbbox($size, 0, $font, $text);
    $w = $box ? abs($box[2] - $box[0]) : 0;
    @imagettftext($img, $size, 0, (int)round($centerX - ($w / 2)), $y, $color, $font, $text);
}

function drawBebasWithRub($img, float $size, int $x, int $y, int $color, string $fontBebas, string $fontRub, string $text): void
{
    if (strpos($text, '₽') === false) {
        @imagettftext($img, $size, 0, $x, $y, $color, $fontBebas, $text);
        return;
    }
    $parts = explode('₽', $text);
    $curX = $x;
    $rubSize = $size * 0.72;
    foreach ($parts as $idx => $part) {
        if ($part !== '') {
            @imagettftext($img, $size, 0, $curX, $y, $color, $fontBebas, $part);
            $box = @imagettfbbox($size, 0, $fontBebas, $part);
            $curX += $box ? abs($box[2] - $box[0]) : 0;
        }
        if ($idx < count($parts) - 1) {
            @imagettftext($img, $rubSize, 0, $curX + 4, $y, $color, $fontRub, '₽');
            $rBox = @imagettfbbox($rubSize, 0, $fontRub, '₽');
            $curX += ($rBox ? abs($rBox[2] - $rBox[0]) : (int)$rubSize) + 8;
        }
    }
}

function buildA5PdfFromJpeg(string $jpegData, int $imgW, int $imgH): string
{
    // A5 landscape: 210mm x 148mm = 595.28 x 419.53 pt
    $pageW = 595.28;
    $pageH = 419.53;
    $marginX = 18.0;
    $drawW = $pageW - ($marginX * 2.0);
    $drawH = $drawW * ($imgH / $imgW);
    $drawY = ($pageH - $drawH) / 2.0;

    $content = sprintf(
        "0.902 0.898 0.890 rg 0 0 %.2f %.2f re f\nq %.2f 0 0 %.2f %.2f %.2f cm /Im0 Do Q\n",
        $pageW,
        $pageH,
        $drawW,
        $drawH,
        $marginX,
        $drawY
    );

    $objects = [];
    $objects[1] = "<< /Type /Catalog /Pages 2 0 R >>";
    $objects[2] = "<< /Type /Pages /Kids [3 0 R] /Count 1 >>";
    $objects[3] = sprintf(
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /XObject << /Im0 4 0 R >> >> /Contents 5 0 R >>",
        $pageW,
        $pageH
    );
    $objects[4] = sprintf(
        "<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length %d >>\nstream\n%s\nendstream",
        $imgW,
        $imgH,
        strlen($jpegData),
        $jpegData
    );
    $objects[5] = sprintf(
        "<< /Length %d >>\nstream\n%s\nendstream",
        strlen($content),
        $content
    );

    $pdf = "%PDF-1.4\n%\xE2\xE3\xCF\xD3\n";
    $offsets = [0 => 0];
    foreach ($objects as $num => $body) {
        $offsets[$num] = strlen($pdf);
        $pdf .= "{$num} 0 obj\n{$body}\nendobj\n";
    }
    $xrefOffset = strlen($pdf);
    $count = count($objects) + 1;
    $pdf .= "xref\n0 {$count}\n0000000000 65535 f \n";
    for ($i = 1; $i < $count; $i++) {
        $pdf .= sprintf("%010d 00000 n \n", $offsets[$i]);
    }
    $pdf .= "trailer\n<< /Size {$count} /Root 1 0 R >>\nstartxref\n{$xrefOffset}\n%%EOF";
    return $pdf;
}

function renderCertificateFiles(array $order, array $cfg): ?array
{
    if (!extension_loaded('gd') || !function_exists('imagettftext')) {
        return null;
    }

    $fontsDir    = __DIR__ . '/server_fonts';
    $fontDisplay = $fontsDir . '/BebasNeue-Cyrillic.ttf';
    $fontBody    = $fontsDir . '/Manrope-400.ttf';
    $fontMedium  = $fontsDir . '/Manrope-600.ttf';
    $fontBold    = $fontsDir . '/Manrope-700.ttf';

    if (!is_file($fontDisplay) || !is_file($fontBody) || !is_file($fontBold)) {
        return null;
    }
    if (!is_file($fontMedium)) {
        $fontMedium = $fontBody;
    }

    $w = 1600;
    $h = 1000;
    $img = imagecreatetruecolor($w, $h);
    if ($img === false) {
        return null;
    }
    imagealphablending($img, true);
    imagesavealpha($img, true);

    $palettes = [
        'concrete' => [
            'bg1' => '#E8E6E4', 'bg2' => '#D1CFCC',
            'fg' => '#1D1D1D', 'acc' => '#8C5E3C',
            'muted' => '#4A4A4A', 'stampBg' => '#1D1D1D', 'stampFg' => '#F5F3F2',
            'logo' => __DIR__ . '/assets/logo-nolishnego-dark.png',
        ],
        'bronze' => [
            'bg1' => '#956642', 'bg2' => '#5C3A21',
            'fg' => '#F5F3F2', 'acc' => '#EAD7C5',
            'muted' => '#E5D5C8', 'stampBg' => '#1D1D1D', 'stampFg' => '#F5F3F2',
            'logo' => __DIR__ . '/assets/logo-nolishnego-light.png',
        ],
        'graphite' => [
            'bg1' => '#282828', 'bg2' => '#141414',
            'fg' => '#F5F3F2', 'acc' => '#C99B74',
            'muted' => '#C6C6C6', 'stampBg' => '#8C5E3C', 'stampFg' => '#F5F3F2',
            'logo' => __DIR__ . '/assets/logo-nolishnego-light.png',
        ],
        'espresso' => [
            'bg1' => '#3B2518', 'bg2' => '#1B110B',
            'fg' => '#F5F3F2', 'acc' => '#DFC2A7',
            'muted' => '#D4C3B6', 'stampBg' => '#8C5E3C', 'stampFg' => '#F5F3F2',
            'logo' => __DIR__ . '/assets/logo-nolishnego-light.png',
        ],
    ];
    $pal = $palettes[$order['edition']] ?? $palettes['concrete'];

    [$r1, $g1, $b1] = hexToRgb($pal['bg1']);
    [$r2, $g2, $b2] = hexToRgb($pal['bg2']);
    for ($y = 0; $y < $h; $y++) {
        $t = $y / ($h - 1);
        $r = (int)round($r1 + ($r2 - $r1) * $t);
        $g = (int)round($g1 + ($g2 - $g1) * $t);
        $b = (int)round($b1 + ($b2 - $b1) * $t);
        $col = imagecolorallocate($img, $r, $g, $b);
        imageline($img, 0, $y, $w, $y, $col);
    }

    [$fr, $fg, $fb] = hexToRgb($pal['fg']);
    [$ar, $ag, $ab] = hexToRgb($pal['acc']);
    [$mr, $mg, $mb] = hexToRgb($pal['muted']);
    [$sbr, $sbg, $sbb] = hexToRgb($pal['stampBg']);
    [$sfr, $sfg, $sfb] = hexToRgb($pal['stampFg']);

    $cFg        = imagecolorallocate($img, $fr, $fg, $fb);
    $cAcc       = imagecolorallocate($img, $ar, $ag, $ab);
    $cMuted     = imagecolorallocate($img, $mr, $mg, $mb);
    $cStampBg   = imagecolorallocate($img, $sbr, $sbg, $sbb);
    $cStampFg   = imagecolorallocate($img, $sfr, $sfg, $sfb);
    $cLine1     = imagecolorallocatealpha($img, $ar, $ag, $ab, 42);
    $cLine2     = imagecolorallocatealpha($img, $fr, $fg, $fb, 92);
    $cWatermark = imagecolorallocatealpha($img, $fr, $fg, $fb, 118);

    @imagettftext($img, 320, 0, 1070, 680, $cWatermark, $fontDisplay, $cfg['studio']['mono']);

    imagesetthickness($img, 2);
    imagerectangle($img, 44, 44, $w - 44, $h - 44, $cLine1);
    imagesetthickness($img, 1);
    imagerectangle($img, 58, 58, $w - 58, $h - 58, $cLine2);

    imagesetthickness($img, 4);
    $corners = [
        [44, 96, 44, 44, 96, 44],
        [$w - 96, 44, $w - 44, 44, $w - 44, 96],
        [44, $h - 96, 44, $h - 44, 96, $h - 44],
        [$w - 96, $h - 44, $w - 44, $h - 44, $w - 44, $h - 96],
    ];
    foreach ($corners as [$x1, $y1, $x2, $y2, $x3, $y3]) {
        imageline($img, $x1, $y1, $x2, $y2, $cAcc);
        imageline($img, $x2, $y2, $x3, $y3, $cAcc);
    }
    imagesetthickness($img, 1);

    $logoLoaded = false;
    if (!empty($pal['logo']) && is_file($pal['logo'])) {
        $logoImg = @imagecreatefrompng($pal['logo']);
        if ($logoImg !== false) {
            $lw = imagesx($logoImg);
            $lh = imagesy($logoImg);
            $targetH = 82;
            $targetW = (int)round($lw * ($targetH / $lh));
            imagecopyresampled($img, $logoImg, 108, 96, 0, 0, $targetW, $targetH, $lw, $lh);
            imagedestroy($logoImg);
            $logoLoaded = true;
        }
    }
    if (!$logoLoaded) {
        @imagettftext($img, 54, 0, 108, 160, $cFg, $fontDisplay, $cfg['studio']['brand']);
    }

    drawTtfRight($img, 20, $w - 108, 134, $cAcc, $fontBold, 'ПОДАРОЧНЫЙ СЕРТИФИКАТ');
    drawTtfRight($img, 22, $w - 108, 168, $cFg, $fontMedium, '№ ' . $order['code']);

    imageline($img, 108, 212, $w - 108, 212, $cLine1);

    $titleUpper = upperUtf8($order['card_title']);
    $titleSize = fitFontSize(str_replace('₽', 'Р', $titleUpper), $fontDisplay, 86.0, 48.0, 1280);
    drawBebasWithRub($img, $titleSize, 108, 342, $cFg, $fontDisplay, $fontBold, $titleUpper);

    // Строка применимости — прямо на сертификате
    @imagettftext($img, 20, 0, 108, 386, $cMuted, $fontMedium, 'Лазерная эпиляция · Восковая депиляция · Шугаринг · Оплата абонемента');

    imagefilledrectangle($img, 108, 412, 204, 417, $cAcc);

    $recUpper = upperUtf8($order['rec']);
    $recSize = fitFontSize($recUpper, $fontDisplay, 64.0, 38.0, 1140);
    @imagettftext($img, $recSize, 0, 108, 510, $cAcc, $fontDisplay, $recUpper);

    $wishLines = wrapTtfLines($order['wish'], $fontBody, 25.0, 1060, 3);
    $wy = 582;
    foreach ($wishLines as $line) {
        @imagettftext($img, 25, 0, 108, $wy, $cMuted, $fontBody, $line);
        $wy += 40;
    }

    imageline($img, 108, 760, 1280, 760, $cLine2);
    $fromLabel = $order['snd'] !== '' ? $order['snd'] : ('Салон ' . $cfg['studio']['brand']);
    @imagettftext($img, 24, 0, 108, 822, $cFg, $fontMedium, $fromLabel);
    @imagettftext(
        $img,
        18,
        0,
        108,
        864,
        $cMuted,
        $fontBody,
        $cfg['studio']['city'] . ', ' . $cfg['studio']['metro'] . ' · ' . $cfg['studio']['addr']
    );
    @imagettftext(
        $img,
        18,
        0,
        108,
        898,
        $cMuted,
        $fontBody,
        $cfg['studio']['phone'] . '  ·  ' . $cfg['studio']['hours'] . '  ·  Действует на все услуги и абонементы'
    );

    $sx1 = 1356;
    $sy1 = 766;
    $sx2 = 1492;
    $sy2 = 902;
    imagefilledrectangle($img, $sx1, $sy1, $sx2, $sy2, $cStampBg);
    imagesetthickness($img, 2);
    imagerectangle($img, $sx1 + 8, $sy1 + 8, $sx2 - 8, $sy2 - 8, $cAcc);
    imagesetthickness($img, 1);
    drawTtfCenter($img, 54, (int)(($sx1 + $sx2) / 2), $sy1 + 86, $cStampFg, $fontDisplay, $cfg['studio']['mono']);

    $parentDir = dirname(__DIR__);
    $tmpDir = (is_dir($parentDir) && is_writable($parentDir))
        ? ($parentDir . '/nolishnego_private')
        : (__DIR__ . '/data');
    if (!is_dir($tmpDir)) {
        @mkdir($tmpDir, 0750, true);
    }
    $randSuffix = bin2hex(random_bytes(6));
    $pngPath = $tmpDir . '/tmp_' . $order['code'] . '_' . $randSuffix . '.png';
    $pdfPath = $tmpDir . '/tmp_' . $order['code'] . '_' . $randSuffix . '.pdf';

    imagepng($img, $pngPath, 6);

    ob_start();
    imagejpeg($img, null, 94);
    $jpegBytes = (string)ob_get_clean();
    imagedestroy($img);

    $pdfBytes = buildA5PdfFromJpeg($jpegBytes, $w, $h);
    file_put_contents($pdfPath, $pdfBytes);

    return [
        'png' => $pngPath,
        'pdf' => $pdfPath,
    ];
}

// =========================================================================
// Telegram Bot API (cURL)
// =========================================================================

function tgRequest(string $apiBase, string $token, string $method, array $fields, bool $multipart = false): array
{
    if (!function_exists('curl_init')) {
        return ['ok' => false, 'error' => 'cURL extension is not enabled'];
    }
    $url = rtrim($apiBase, '/') . '/bot' . $token . '/' . $method;
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_POST           => true,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CONNECTTIMEOUT => 8,
        CURLOPT_TIMEOUT        => 20,
        CURLOPT_POSTFIELDS     => $multipart ? $fields : http_build_query($fields),
    ]);
    $resp = curl_exec($ch);
    $err = curl_error($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if ($resp === false) {
        return ['ok' => false, 'error' => $err ?: 'cURL failed'];
    }
    $decoded = json_decode($resp, true);
    if (!is_array($decoded) || empty($decoded['ok']) || $code >= 400) {
        return ['ok' => false, 'error' => is_array($decoded) ? (string)($decoded['description'] ?? 'Telegram error') : "HTTP {$code}"];
    }
    return ['ok' => true, 'result' => $decoded['result'] ?? null];
}

$logDir = $privateDir;
if (!is_dir($logDir)) {
    @mkdir($logDir, 0750, true);
}
@file_put_contents(
    $logDir . '/orders.jsonl',
    json_encode($order, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . PHP_EOL,
    FILE_APPEND | LOCK_EX
);

$channelLabels = [
    'telegram' => 'Telegram',
    'whatsapp' => 'WhatsApp',
    'email'    => 'Email',
];

$tgToken   = trim((string)($cfg['telegram']['bot_token'] ?? ''));
$tgChatId  = trim((string)($cfg['telegram']['chat_id'] ?? ''));
$tgApiBase = trim((string)($cfg['telegram']['api_base'] ?? 'https://api.telegram.org'));
$sbpPhone  = trim((string)($cfg['telegram']['sbp_phone'] ?? $cfg['studio']['phone']));

$telegramSent = false;
$telegramError = '';
$filesSent = ['png' => false, 'pdf' => false];
$generatedFiles = null;

try {
    if ($tgToken !== '' && $tgChatId !== '') {
        $deliveryText = $order['delivery_mode'] === 'scheduled' && $order['send_at'] !== ''
            ? ('К дате: ' . escHtml(str_replace('T', ' ', $order['send_at'])))
            : 'Сразу после оплаты';

        $lines = [
            '🎁 <b>Новая заявка на сертификат · ' . escHtml($cfg['studio']['brand']) . '</b>',
            'Номер: <code>' . escHtml($order['code']) . '</code>',
            '',
            '<b>Номинал:</b> ' . escHtml($order['price_display']),
            '<b>Оформление:</b> ' . escHtml($order['audience_label']),
            '<b>Дизайн:</b> ' . escHtml($order['edition_label']) . ' / конверт «' . escHtml($order['ribbon_label']) . '»',
            '',
            '<b>Кому:</b> ' . escHtml($order['rec']),
        ];
        if ($order['snd'] !== '') {
            $lines[] = '<b>От кого:</b> ' . escHtml($order['snd']);
        }
        $lines[] = '<b>Поздравление:</b> «' . escHtml($order['wish']) . '»';
        $lines[] = '<b>Вручение:</b> ' . $deliveryText;
        $lines[] = '';
        $lines[] = '<b>Телефон клиента:</b> <code>' . escHtml($order['phone']) . '</code>';
        $lines[] = '<b>Удобно получить в:</b> ' . escHtml($channelLabels[$order['channel']] ?? $order['channel']);
        if ($order['tg_handle'] !== '') {
            $lines[] = '<b>Telegram клиента:</b> @' . escHtml($order['tg_handle']);
        }
        if ($order['email'] !== '') {
            $lines[] = '<b>Email клиента:</b> ' . escHtml($order['email']);
        }
        $lines[] = '💬 <a href="https://wa.me/' . escHtml($order['phone_digits']) . '">Написать в WhatsApp</a>';
        $lines[] = '';
        $lines[] = '<i>Быстрый ответ клиенту (нажмите, чтобы скопировать):</i>';
        $lines[] = '<code>Здравствуйте! Приняли вашу заявку на сертификат ' . escHtml($order['code']) . ' на сумму ' . escHtml($order['price_display']) . ' (' . escHtml($order['audience_label']) . '). Для оплаты можно перевести по СБП на номер ' . escHtml($sbpPhone) . ', после чего сразу отправим готовую именную открытку в PNG и PDF!</code>';

        $msgRes = tgRequest($tgApiBase, $tgToken, 'sendMessage', [
            'chat_id'                  => $tgChatId,
            'text'                     => implode("\n", $lines),
            'parse_mode'               => 'HTML',
            'disable_web_page_preview' => 'true',
        ]);
        $telegramSent = !empty($msgRes['ok']);

        if ($telegramSent) {
            $generatedFiles = renderCertificateFiles($order, $cfg);
            if ($generatedFiles !== null) {
                if (is_file($generatedFiles['png'])) {
                    $pngRes = tgRequest($tgApiBase, $tgToken, 'sendPhoto', [
                        'chat_id' => $tgChatId,
                        'photo'   => new CURLFile($generatedFiles['png'], 'image/png', 'Sertifikat_' . $order['code'] . '.png'),
                        'caption' => '🖼 Именной сертификат № ' . $order['code'] . ' (PNG — перешлите клиенту после оплаты)',
                    ], true);
                    $filesSent['png'] = !empty($pngRes['ok']);
                }
                if (is_file($generatedFiles['pdf'])) {
                    $pdfRes = tgRequest($tgApiBase, $tgToken, 'sendDocument', [
                        'chat_id'  => $tgChatId,
                        'document' => new CURLFile($generatedFiles['pdf'], 'application/pdf', 'Sertifikat_' . $order['code'] . '_A5.pdf'),
                        'caption'  => '📄 Версия для печати PDF A5 · № ' . $order['code'],
                    ], true);
                    $filesSent['pdf'] = !empty($pdfRes['ok']);
                }
            }
        } else {
            $telegramError = (string)($msgRes['error'] ?? 'unknown');
            @file_put_contents(
                $logDir . '/telegram_errors.log',
                date('Y-m-d H:i:s') . ' | ' . $order['code'] . ' | ' . $telegramError . PHP_EOL,
                FILE_APPEND | LOCK_EX
            );
        }
    }
} finally {
    if (is_array($generatedFiles)) {
        if (!empty($generatedFiles['png']) && is_file($generatedFiles['png'])) {
            @unlink($generatedFiles['png']);
        }
        if (!empty($generatedFiles['pdf']) && is_file($generatedFiles['pdf'])) {
            @unlink($generatedFiles['pdf']);
        }
    }
}

$contactUrl = '';
$contactLabel = '';
$shortText = "Здравствуйте! Оформил(а) заявку на подарочный сертификат № {$order['code']} на сумму {$order['price_display']} ({$order['audience_label']}). Подскажите реквизиты для оплаты.";

$mgrTg = ltrim(trim((string)($cfg['telegram']['manager_tg'] ?? '')), '@');
$mgrWa = preg_replace('/\D+/', '', (string)($cfg['telegram']['manager_wa'] ?? '')) ?? '';

if ($order['channel'] === 'whatsapp' && strlen($mgrWa) >= 10) {
    $contactUrl = 'https://wa.me/' . $mgrWa . '?text=' . rawurlencode($shortText);
    $contactLabel = 'Написать в WhatsApp для оплаты';
} elseif ($mgrTg !== '') {
    $contactUrl = 'https://t.me/' . $mgrTg . '?text=' . rawurlencode($shortText);
    $contactLabel = 'Написать в Telegram для оплаты';
} elseif (strlen($mgrWa) >= 10) {
    $contactUrl = 'https://wa.me/' . $mgrWa . '?text=' . rawurlencode($shortText);
    $contactLabel = 'Написать в WhatsApp для оплаты';
}

jsonOut(200, [
    'ok'             => true,
    'order_code'     => $order['code'],
    'service_title'  => $order['service_title'],
    'audience_label' => $order['audience_label'],
    'total'          => $order['price'],
    'total_display'  => $order['price_display'],
    'telegram_sent'  => $telegramSent,
    'files_sent'     => $filesSent,
    'test_mode'      => ($tgToken === '' || $tgChatId === ''),
    'contact_url'    => $contactUrl,
    'contact_label'  => $contactLabel,
]);
