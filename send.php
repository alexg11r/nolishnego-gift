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

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    jsonOut(405, ['ok' => false, 'error' => 'Метод не поддерживается.']);
}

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

$rawBody = file_get_contents('php://input', false, null, 0, 16385);
if ($rawBody === false || strlen($rawBody) > 16384) {
    jsonOut(413, ['ok' => false, 'error' => 'Слишком большой объём данных.']);
}
$input = json_decode($rawBody, true);
if (!is_array($input)) {
    jsonOut(400, ['ok' => false, 'error' => 'Некорректный формат запроса.']);
}

if (trim((string)($input['website'] ?? '')) !== '') {
    jsonOut(200, [
        'ok'            => true,
        'order_code'    => 'NL-26-0000',
        'service_title' => 'Заявка принята',
        'total'         => 0,
        'telegram_sent' => false,
    ]);
}

$minFillSec = (int)($cfg['security']['min_fill_seconds'] ?? 2);
$openedAtMs = (int)($input['opened_at'] ?? 0);
$nowMs = (int)round(microtime(true) * 1000);
if ($openedAtMs > 0 && ($nowMs - $openedAtMs) < ($minFillSec * 1000)) {
    jsonOut(429, ['ok' => false, 'error' => 'Слишком быстрая отправка. Повторите через пару секунд.']);
}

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

$defaultEdition = $audience === 'men' ? 'men_concrete' : 'women_concrete';
$edition = cleanStr((string)($input['edition'] ?? $defaultEdition), 24);
if (!isset($cfg['editions'][$edition])) {
    $edition = $defaultEdition;
}

$defaultRibbon = $audience === 'men' ? 'steel' : 'bronze';
$ribbon = cleanStr((string)($input['ribbon'] ?? $defaultRibbon), 24);
if (!isset($cfg['ribbons'][$ribbon])) {
    $ribbon = $defaultRibbon;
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
// Серверный генератор сертификата с фирменными бетонными текстурами,
// персонажами и цветами Катерины (#8C5E3C женский / #4A5568 мужской)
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
        'women_concrete' => [
            'bg1' => '#ECEAE8', 'bg2' => '#D9D7D4',
            'tex' => __DIR__ . '/assets/concrete-light.jpg',
            'tint' => '#F5F3F2', 'tintAlpha' => 92,
            'fg' => '#1D1D1D', 'acc' => '#8C5E3C', 'accText' => '#8C5E3C',
            'muted' => '#444444', 'badgeBg' => '#8C5E3C', 'badgeFg' => '#F5F3F2',
            'logo' => __DIR__ . '/assets/logo-nolishnego-dark.png',
            'char' => __DIR__ . '/assets/char-women.png',
        ],
        'women_bronze' => [
            'bg1' => '#8C5E3C', 'bg2' => '#5C3A21',
            'tex' => __DIR__ . '/assets/concrete-light.jpg',
            'tint' => '#734B2E', 'tintAlpha' => 24,
            'fg' => '#F5F3F2', 'acc' => '#E5D1BE', 'accText' => '#F3E3D3',
            'muted' => '#EAD9C9', 'badgeBg' => '#1D1D1D', 'badgeFg' => '#F5F3F2',
            'logo' => __DIR__ . '/assets/logo-nolishnego-light.png',
            'char' => __DIR__ . '/assets/char-women.png',
        ],
        'men_concrete' => [
            'bg1' => '#26292E', 'bg2' => '#15171B',
            'tex' => __DIR__ . '/assets/concrete-dark.jpg',
            'tint' => '#191C22', 'tintAlpha' => 58,
            'fg' => '#F5F3F2', 'acc' => '#4A5568', 'accText' => '#A8B8CC',
            'muted' => '#C6CCD4', 'badgeBg' => '#4A5568', 'badgeFg' => '#F5F3F2',
            'logo' => __DIR__ . '/assets/logo-nolishnego-light.png',
            'char' => __DIR__ . '/assets/char-men.png',
        ],
        'men_steel' => [
            'bg1' => '#4A5568', 'bg2' => '#242B37',
            'tex' => __DIR__ . '/assets/concrete-dark.jpg',
            'tint' => '#3A4454', 'tintAlpha' => 26,
            'fg' => '#F5F3F2', 'acc' => '#CBD5E0', 'accText' => '#DCE4EE',
            'muted' => '#D4DCE6', 'badgeBg' => '#1A202C', 'badgeFg' => '#F5F3F2',
            'logo' => __DIR__ . '/assets/logo-nolishnego-light.png',
            'char' => __DIR__ . '/assets/char-men.png',
        ],
    ];
    $pal = $palettes[$order['edition']] ?? $palettes['women_concrete'];

    // 1. Фон: реальная бетонная текстура от клиента + фирменный тинт
    $texDrawn = false;
    if (!empty($pal['tex']) && is_file($pal['tex'])) {
        $texImg = @imagecreatefromjpeg($pal['tex']);
        if ($texImg !== false) {
            imagecopyresampled($img, $texImg, 0, 0, 0, 0, $w, $h, imagesx($texImg), imagesy($texImg));
            imagedestroy($texImg);
            [$tr, $tg, $tb] = hexToRgb($pal['tint']);
            $cTint = imagecolorallocatealpha($img, $tr, $tg, $tb, (int)$pal['tintAlpha']);
            imagefilledrectangle($img, 0, 0, $w, $h, $cTint);
            $texDrawn = true;
        }
    }
    if (!$texDrawn) {
        [$r1, $g1, $b1] = hexToRgb($pal['bg1']);
        [$r2, $g2, $b2] = hexToRgb($pal['bg2']);
        for ($y = 0; $y < $h; $y++) {
            $t = $y / ($h - 1);
            $col = imagecolorallocate(
                $img,
                (int)round($r1 + ($r2 - $r1) * $t),
                (int)round($g1 + ($g2 - $g1) * $t),
                (int)round($b1 + ($b2 - $b1) * $t)
            );
            imageline($img, 0, $y, $w, $y, $col);
        }
    }

    // 2. Персонаж клиента справа (до нижней линии рамки, оставляя чистую левую зону под текст)
    if (!empty($pal['char']) && is_file($pal['char'])) {
        $charImg = @imagecreatefrompng($pal['char']);
        if ($charImg !== false) {
            $cw = imagesx($charImg);
            $ch = imagesy($charImg);
            $targetH = 870;
            $targetW = (int)round($cw * ($targetH / $ch));
            $dstX = $w - $targetW - 58;
            $dstY = $h - $targetH - 44;
            imagecopyresampled($img, $charImg, $dstX, $dstY, 0, 0, $targetW, $targetH, $cw, $ch);
            imagedestroy($charImg);
        }
    }

    [$fr, $fg, $fb] = hexToRgb($pal['fg']);
    [$ar, $ag, $ab] = hexToRgb($pal['acc']);
    [$atr, $atg, $atb] = hexToRgb($pal['accText']);
    [$mr, $mg, $mb] = hexToRgb($pal['muted']);
    [$bbr, $bbg, $bbb] = hexToRgb($pal['badgeBg']);
    [$bfr, $bfg, $bfb] = hexToRgb($pal['badgeFg']);

    $cFg      = imagecolorallocate($img, $fr, $fg, $fb);
    $cAcc     = imagecolorallocate($img, $ar, $ag, $ab);
    $cAccText = imagecolorallocate($img, $atr, $atg, $atb);
    $cMuted   = imagecolorallocate($img, $mr, $mg, $mb);
    $cBadgeBg = imagecolorallocate($img, $bbr, $bbg, $bbb);
    $cBadgeFg = imagecolorallocate($img, $bfr, $bfg, $bfb);
    $cLine1   = imagecolorallocatealpha($img, $ar, $ag, $ab, 32);
    $cLine2   = imagecolorallocatealpha($img, $fr, $fg, $fb, 92);

    // 3. Строгая архитектурная рамка + уголки
    imagesetthickness($img, 2);
    imagerectangle($img, 42, 42, $w - 42, $h - 42, $cLine1);
    imagesetthickness($img, 1);
    imagerectangle($img, 54, 54, $w - 54, $h - 54, $cLine2);

    imagesetthickness($img, 5);
    $corners = [
        [42, 98, 42, 42, 98, 42],
        [$w - 98, 42, $w - 42, 42, $w - 42, 98],
        [42, $h - 98, 42, $h - 42, 98, $h - 42],
        [$w - 98, $h - 42, $w - 42, $h - 42, $w - 42, $h - 98],
    ];
    foreach ($corners as [$x1, $y1, $x2, $y2, $x3, $y3]) {
        imageline($img, $x1, $y1, $x2, $y2, $cAcc);
        imageline($img, $x2, $y2, $x3, $y3, $cAcc);
    }
    imagesetthickness($img, 1);

    // 4. Шапка слева: оригинальный логотип nolishnego.ru
    $logoLoaded = false;
    if (!empty($pal['logo']) && is_file($pal['logo'])) {
        $logoImg = @imagecreatefrompng($pal['logo']);
        if ($logoImg !== false) {
            $lw = imagesx($logoImg);
            $lh = imagesy($logoImg);
            $targetH = 78;
            $targetW = (int)round($lw * ($targetH / $lh));
            imagecopyresampled($img, $logoImg, 102, 94, 0, 0, $targetW, $targetH, $lw, $lh);
            imagedestroy($logoImg);
            $logoLoaded = true;
        }
    }
    if (!$logoLoaded) {
        @imagettftext($img, 54, 0, 102, 158, $cFg, $fontDisplay, $cfg['studio']['brand']);
    }

    // Бейдж сертификата и номер (левый блок, чтобы не спорить с персонажем справа)
    imagefilledrectangle($img, 102, 198, 456, 236, $cBadgeBg);
    @imagettftext($img, 17, 0, 120, 224, $cBadgeFg, $fontBold, 'ПОДАРОЧНЫЙ СЕРТИФИКАТ');
    @imagettftext($img, 20, 0, 476, 226, $cFg, $fontMedium, '№ ' . $order['code']);

    // 5. Номинал крупно (Bebas Neue + ₽ из Manrope)
    $titleUpper = upperUtf8($order['card_title']);
    $titleSize = fitFontSize(str_replace('₽', 'Р', $titleUpper), $fontDisplay, 82.0, 48.0, 900);
    drawBebasWithRub($img, $titleSize, 102, 356, $cFg, $fontDisplay, $fontBold, $titleUpper);

    // Применимость на все услуги и абонементы
    @imagettftext($img, 19, 0, 102, 400, $cMuted, $fontMedium, 'Лазерная эпиляция · Восковая депиляция · Шугаринг');
    @imagettftext($img, 18, 0, 102, 430, $cMuted, $fontBody, 'Возможна полная или частичная оплата абонемента');

    // Фирменный акцент-штрих
    imagefilledrectangle($img, 102, 458, 210, 464, $cAcc);

    // 6. Получатель + поздравление (в чистой левой зоне шириной 840px)
    $recUpper = upperUtf8($order['rec']);
    $recSize = fitFontSize($recUpper, $fontDisplay, 60.0, 36.0, 840);
    @imagettftext($img, $recSize, 0, 102, 550, $cAccText, $fontDisplay, $recUpper);

    $wishLines = wrapTtfLines($order['wish'], $fontBody, 23.0, 820, 3);
    $wy = 616;
    foreach ($wishLines as $line) {
        @imagettftext($img, 23, 0, 102, $wy, $cMuted, $fontBody, $line);
        $wy += 38;
    }

    // 7. Нижние реквизиты
    imageline($img, 102, 774, 920, 774, $cLine2);
    $fromLabel = $order['snd'] !== '' ? $order['snd'] : ('Салон ' . $cfg['studio']['brand']);
    @imagettftext($img, 22, 0, 102, 826, $cFg, $fontMedium, $fromLabel);
    @imagettftext(
        $img,
        17,
        0,
        102,
        866,
        $cMuted,
        $fontBody,
        $cfg['studio']['city'] . ', ' . $cfg['studio']['metro'] . ' · ' . $cfg['studio']['addr']
    );
    @imagettftext(
        $img,
        17,
        0,
        102,
        898,
        $cMuted,
        $fontBody,
        $cfg['studio']['phone'] . '  ·  ' . $cfg['studio']['hours'] . '  ·  nolishnego.ru'
    );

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
