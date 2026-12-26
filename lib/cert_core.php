<?php
declare(strict_types=1);

if (!defined('NOLISHNEGO_APP_INIT')) {
    http_response_code(403);
    exit('Forbidden');
}

function nlJsonOut(int $status, array $payload): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header('X-Content-Type-Options: nosniff');
    echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function nlCleanStr($value, int $maxLen = 120, bool $allowNewlines = false): string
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

function nlUpper(string $s): string
{
    return function_exists('mb_strtoupper') ? mb_strtoupper($s, 'UTF-8') : strtoupper($s);
}

function nlEsc(string $s): string
{
    return htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function nlRub(int $amount): string
{
    return number_format($amount, 0, '.', ' ') . ' ₽';
}

function nlNormalizeHost(string $host): string
{
    $host = strtolower(trim($host));
    $host = preg_replace('/:\d+$/', '', $host) ?? $host;
    return preg_replace('/^www\./', '', $host) ?? $host;
}

function nlClientIp(): string
{
    $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    return preg_replace('/[^0-9a-fA-F:.,]/', '', (string)$ip) ?: '0.0.0.0';
}

function nlBaseUrl(): string
{
    $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https')
        || ((int)($_SERVER['SERVER_PORT'] ?? 80) === 443);
    $scheme = $isHttps ? 'https' : 'http';
    $host = (string)($_SERVER['HTTP_HOST'] ?? 'gift.nolishnego.ru');
    $dir = rtrim(str_replace('\\', '/', dirname((string)($_SERVER['SCRIPT_NAME'] ?? '/'))), '/');
    return $scheme . '://' . $host . ($dir === '' ? '' : $dir);
}

function nlPrivateDir(): string
{
    $siteRoot = dirname(__DIR__);
    $parentDir = dirname($siteRoot);
    $dir = (is_dir($parentDir) && is_writable($parentDir))
        ? ($parentDir . '/nolishnego_private')
        : ($siteRoot . '/data');
    if (!is_dir($dir)) {
        @mkdir($dir, 0750, true);
    }
    if ($dir === $siteRoot . '/data') {
        $ht = $dir . '/.htaccess';
        if (!is_file($ht)) {
            @file_put_contents($ht, "Require all denied\nDeny from all\n");
        }
    }
    return $dir;
}

function nlLog(string $file, string $message): void
{
    $dir = nlPrivateDir();
    @file_put_contents(
        $dir . '/' . $file,
        date('Y-m-d H:i:s') . ' | ' . $message . PHP_EOL,
        FILE_APPEND | LOCK_EX
    );
}

function nlOrderPath(string $orderId): string
{
    $safe = preg_replace('/[^a-zA-Z0-9_-]/', '', $orderId) ?? '';
    $ordersDir = nlPrivateDir() . '/orders';
    if (!is_dir($ordersDir)) {
        @mkdir($ordersDir, 0750, true);
    }
    return $ordersDir . '/' . $safe . '.json';
}

function nlTokenIndexPath(string $token): string
{
    $safe = preg_replace('/[^a-f0-9]/', '', strtolower($token)) ?? '';
    $idxDir = nlPrivateDir() . '/tokens';
    if (!is_dir($idxDir)) {
        @mkdir($idxDir, 0750, true);
    }
    return $idxDir . '/' . $safe . '.txt';
}

function nlSaveOrder(array $order): void
{
    $path = nlOrderPath((string)$order['order_id']);
    file_put_contents(
        $path,
        json_encode($order, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT),
        LOCK_EX
    );
    if (!empty($order['access_token'])) {
        file_put_contents(
            nlTokenIndexPath((string)$order['access_token']),
            (string)$order['order_id'],
            LOCK_EX
        );
    }
}

function nlLoadOrder(string $orderId): ?array
{
    if ($orderId === '') {
        return null;
    }
    $path = nlOrderPath($orderId);
    if (!is_file($path)) {
        return null;
    }
    $raw = @file_get_contents($path);
    if ($raw === false) {
        return null;
    }
    $data = json_decode($raw, true);
    return is_array($data) ? $data : null;
}

function nlFindOrderByToken(string $token): ?array
{
    $safe = preg_replace('/[^a-f0-9]/', '', strtolower($token)) ?? '';
    if (strlen($safe) < 16) {
        return null;
    }
    $idxPath = nlTokenIndexPath($safe);
    if (!is_file($idxPath)) {
        return null;
    }
    $orderId = trim((string)@file_get_contents($idxPath));
    if ($orderId === '') {
        return null;
    }
    $order = nlLoadOrder($orderId);
    if ($order === null || !hash_equals((string)($order['access_token'] ?? ''), $safe)) {
        return null;
    }
    return $order;
}

// =========================================================================
// Т-Банк (Tinkoff EACQ v2) — SHA-256 Token & HTTP JSON client
// =========================================================================

function nlTbankSign(array $params, string $password): string
{
    $flat = ['Password' => $password];
    foreach ($params as $key => $val) {
        if ($key === 'Token' || is_array($val) || is_object($val) || $val === null) {
            continue;
        }
        if (is_bool($val)) {
            $flat[$key] = $val ? 'true' : 'false';
        } else {
            $flat[$key] = (string)$val;
        }
    }
    ksort($flat, SORT_STRING);
    return hash('sha256', implode('', array_values($flat)));
}

function nlTbankRequest(array $cfg, string $endpoint, array $payload): array
{
    if (!function_exists('curl_init')) {
        return ['Success' => false, 'Message' => 'cURL extension is not enabled'];
    }
    $apiBase = rtrim((string)($cfg['tbank']['api_base'] ?? 'https://securepay.tinkoff.ru/v2'), '/');
    $password = (string)($cfg['tbank']['password'] ?? '');
    $payload['TerminalKey'] = (string)($cfg['tbank']['terminal_key'] ?? '');
    $payload['Token'] = nlTbankSign($payload, $password);

    $ch = curl_init($apiBase . '/' . ltrim($endpoint, '/'));
    curl_setopt_array($ch, [
        CURLOPT_POST           => true,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CONNECTTIMEOUT => 10,
        CURLOPT_TIMEOUT        => 25,
        CURLOPT_HTTPHEADER     => ['Content-Type: application/json; charset=utf-8'],
        CURLOPT_POSTFIELDS     => json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
    ]);
    $resp = curl_exec($ch);
    $err = curl_error($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if ($resp === false) {
        return ['Success' => false, 'Message' => $err ?: 'cURL connection error'];
    }
    $decoded = json_decode($resp, true);
    if (!is_array($decoded)) {
        return ['Success' => false, 'Message' => "Unexpected HTTP {$code} from T-Bank"];
    }
    return $decoded;
}

// =========================================================================
// Telegram Bot API (cURL)
// =========================================================================

function nlTgRequest(array $cfg, string $method, array $fields, bool $multipart = false): array
{
    $token = trim((string)($cfg['telegram']['bot_token'] ?? ''));
    if ($token === '' || !function_exists('curl_init')) {
        return ['ok' => false, 'error' => 'Telegram not configured'];
    }
    $apiBase = rtrim((string)($cfg['telegram']['api_base'] ?? 'https://api.telegram.org'), '/');
    $ch = curl_init($apiBase . '/bot' . $token . '/' . $method);
    curl_setopt_array($ch, [
        CURLOPT_POST           => true,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_CONNECTTIMEOUT => 8,
        CURLOPT_TIMEOUT        => 22,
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

// =========================================================================
// Генератор именной открытки PNG 1600x1000 + PDF A5 (с текстурами и персонажами)
// =========================================================================

function nlHexToRgb(string $hex): array
{
    $hex = ltrim($hex, '#');
    return [
        hexdec(substr($hex, 0, 2)),
        hexdec(substr($hex, 2, 2)),
        hexdec(substr($hex, 4, 2)),
    ];
}

function nlFitFontSize(string $text, string $font, float $maxSize, float $minSize, int $maxWidth): float
{
    $size = $maxSize;
    while ($size > $minSize) {
        $box = @imagettfbbox($size, 0, $font, $text);
        if ($box === false) {
            break;
        }
        if (abs($box[2] - $box[0]) <= $maxWidth) {
            return $size;
        }
        $size -= 2.0;
    }
    return $minSize;
}

function nlWrapLines(string $text, string $font, float $size, int $maxWidth, int $maxLines = 3): array
{
    $words = preg_split('/\s+/u', trim($text)) ?: [];
    $lines = [];
    $current = '';
    foreach ($words as $word) {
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

function nlDrawBebasRub($img, float $size, int $x, int $y, int $color, string $fontBebas, string $fontRub, string $text): void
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

function nlBuildA5Pdf(string $jpegData, int $imgW, int $imgH): string
{
    $pageW = 595.28;
    $pageH = 419.53;
    $marginX = 18.0;
    $drawW = $pageW - ($marginX * 2.0);
    $drawH = $drawW * ($imgH / $imgW);
    $drawY = ($pageH - $drawH) / 2.0;

    $content = sprintf(
        "0.902 0.898 0.890 rg 0 0 %.2f %.2f re f\nq %.2f 0 0 %.2f %.2f %.2f cm /Im0 Do Q\n",
        $pageW, $pageH, $drawW, $drawH, $marginX, $drawY
    );

    $objects = [];
    $objects[1] = '<< /Type /Catalog /Pages 2 0 R >>';
    $objects[2] = '<< /Type /Pages /Kids [3 0 R] /Count 1 >>';
    $objects[3] = sprintf(
        '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /XObject << /Im0 4 0 R >> >> /Contents 5 0 R >>',
        $pageW, $pageH
    );
    $objects[4] = sprintf(
        "<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length %d >>\nstream\n%s\nendstream",
        $imgW, $imgH, strlen($jpegData), $jpegData
    );
    $objects[5] = sprintf(
        "<< /Length %d >>\nstream\n%s\nendstream",
        strlen($content), $content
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

function nlFilledPolygon($img, array $points, int $color): void
{
    if (PHP_VERSION_ID >= 80100) {
        @imagefilledpolygon($img, $points, $color);
    } else {
        @imagefilledpolygon($img, $points, (int)(count($points) / 2), $color);
    }
}

function nlEnsureCertificateFiles(array $order, array $cfg): ?array
{
    $certsDir = nlPrivateDir() . '/certs';
    if (!is_dir($certsDir)) {
        @mkdir($certsDir, 0750, true);
    }
    $safeId = preg_replace('/[^a-zA-Z0-9_-]/', '', (string)$order['order_id']) ?? 'cert';
    $pngPath = $certsDir . '/' . $safeId . '.png';
    $pdfPath = $certsDir . '/' . $safeId . '.pdf';

    if (is_file($pngPath) && is_file($pdfPath)) {
        return ['png' => $pngPath, 'pdf' => $pdfPath];
    }
    if (!extension_loaded('gd') || !function_exists('imagettftext')) {
        return null;
    }

    $root = dirname(__DIR__);
    $fontsDir    = $root . '/server_fonts';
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

    // 1. Фон и геометрия выбранного конверта (ribbon)
    $ribbons = [
        'bronze'   => ['bg1' => '#8C5E3C', 'bg2' => '#5E3C23', 'flap' => '#734B2E', 'line' => '#C7A282', 'sealBg' => '#472C18', 'sealFg' => '#F5F3F2'],
        'concrete' => ['bg1' => '#C2BFBB', 'bg2' => '#9A9792', 'flap' => '#ABA8A3', 'line' => '#F5F3F2', 'sealBg' => '#1D1D1D', 'sealFg' => '#F5F3F2'],
        'steel'    => ['bg1' => '#4A5568', 'bg2' => '#2D3646', 'flap' => '#3C4657', 'line' => '#A0AEC0', 'sealBg' => '#1E2530', 'sealFg' => '#F5F3F2'],
        'graphite' => ['bg1' => '#2B2E35', 'bg2' => '#16181C', 'flap' => '#202329', 'line' => '#6B7280', 'sealBg' => '#111317', 'sealFg' => '#F5F3F2'],
    ];
    $ribKey = (string)($order['ribbon'] ?? (($order['audience'] ?? 'women') === 'men' ? 'steel' : 'bronze'));
    $rib = $ribbons[$ribKey] ?? $ribbons['bronze'];

    [$er1, $eg1, $eb1] = nlHexToRgb($rib['bg1']);
    [$er2, $eg2, $eb2] = nlHexToRgb($rib['bg2']);
    for ($y = 0; $y < $h; $y++) {
        $t = $y / ($h - 1);
        $col = imagecolorallocate(
            $img,
            (int)round($er1 + ($er2 - $er1) * $t),
            (int)round($eg1 + ($eg2 - $eg1) * $t),
            (int)round($eb1 + ($eb2 - $eb1) * $t)
        );
        imageline($img, 0, $y, $w, $y, $col);
    }

    [$flr, $flg, $flb] = nlHexToRgb($rib['flap']);
    [$lnr, $lng, $lnb] = nlHexToRgb($rib['line']);
    $cFlap = imagecolorallocatealpha($img, $flr, $flg, $flb, 48);
    $cEnvLine = imagecolorallocatealpha($img, $lnr, $lng, $lnb, 56);

    $pocketY = $h - 150;
    nlFilledPolygon($img, [0, $pocketY, (int)($w / 2), $h - 18, 0, $h], $cFlap);
    nlFilledPolygon($img, [$w, $pocketY, (int)($w / 2), $h - 18, $w, $h], $cFlap);
    imagesetthickness($img, 2);
    imageline($img, 0, $pocketY, (int)($w / 2), $h - 18, $cEnvLine);
    imageline($img, (int)($w / 2), $h - 18, $w, $pocketY, $cEnvLine);
    imagesetthickness($img, 1);

    // 2. Внутренняя карточка сертификата (1488x856) поверх конверта
    $mX = 56;
    $mTop = 44;
    $cW = $w - $mX * 2;
    $cH = 856;

    foreach ([[14, 114], [10, 108], [6, 100]] as [$off, $shAlpha]) {
        $cSh = imagecolorallocatealpha($img, 0, 0, 0, $shAlpha);
        imagefilledrectangle($img, $mX - (int)($off / 2), $mTop + $off, $mX + $cW + (int)($off / 2), $mTop + $cH + $off, $cSh);
    }

    $card = imagecreatetruecolor($cW, $cH);
    if ($card === false) {
        imagedestroy($img);
        return null;
    }
    imagealphablending($card, true);
    imagesavealpha($card, true);

    $palettes = [
        'women_concrete' => [
            'bg1' => '#ECEAE8', 'bg2' => '#D9D7D4',
            'tex' => $root . '/assets/concrete-light.jpg',
            'tint' => '#F5F3F2', 'tintAlpha' => 92,
            'fg' => '#1D1D1D', 'acc' => '#8C5E3C', 'accText' => '#8C5E3C',
            'muted' => '#444444', 'badgeBg' => '#8C5E3C', 'badgeFg' => '#F5F3F2',
            'logo' => $root . '/assets/logo-nolishnego-dark.png',
            'char' => $root . '/assets/char-women.png',
        ],
        'women_bronze' => [
            'bg1' => '#8C5E3C', 'bg2' => '#5C3A21',
            'tex' => $root . '/assets/concrete-light.jpg',
            'tint' => '#734B2E', 'tintAlpha' => 24,
            'fg' => '#F5F3F2', 'acc' => '#E5D1BE', 'accText' => '#F3E3D3',
            'muted' => '#EAD9C9', 'badgeBg' => '#1D1D1D', 'badgeFg' => '#F5F3F2',
            'logo' => $root . '/assets/logo-nolishnego-light.png',
            'char' => $root . '/assets/char-women.png',
        ],
        'men_concrete' => [
            'bg1' => '#26292E', 'bg2' => '#15171B',
            'tex' => $root . '/assets/concrete-dark.jpg',
            'tint' => '#191C22', 'tintAlpha' => 58,
            'fg' => '#F5F3F2', 'acc' => '#4A5568', 'accText' => '#A8B8CC',
            'muted' => '#C6CCD4', 'badgeBg' => '#4A5568', 'badgeFg' => '#F5F3F2',
            'logo' => $root . '/assets/logo-nolishnego-light.png',
            'char' => $root . '/assets/char-men.png',
        ],
        'men_steel' => [
            'bg1' => '#4A5568', 'bg2' => '#242B37',
            'tex' => $root . '/assets/concrete-dark.jpg',
            'tint' => '#3A4454', 'tintAlpha' => 26,
            'fg' => '#F5F3F2', 'acc' => '#CBD5E0', 'accText' => '#DCE4EE',
            'muted' => '#D4DCE6', 'badgeBg' => '#1A202C', 'badgeFg' => '#F5F3F2',
            'logo' => $root . '/assets/logo-nolishnego-light.png',
            'char' => $root . '/assets/char-men.png',
        ],
    ];
    $pal = $palettes[$order['edition'] ?? 'women_concrete'] ?? $palettes['women_concrete'];

    $texDrawn = false;
    if (!empty($pal['tex']) && is_file($pal['tex'])) {
        $texImg = @imagecreatefromjpeg($pal['tex']);
        if ($texImg !== false) {
            imagecopyresampled($card, $texImg, 0, 0, 0, 0, $cW, $cH, imagesx($texImg), imagesy($texImg));
            imagedestroy($texImg);
            [$tr, $tg, $tb] = nlHexToRgb($pal['tint']);
            $cTint = imagecolorallocatealpha($card, $tr, $tg, $tb, (int)$pal['tintAlpha']);
            imagefilledrectangle($card, 0, 0, $cW, $cH, $cTint);
            $texDrawn = true;
        }
    }
    if (!$texDrawn) {
        [$r1, $g1, $b1] = nlHexToRgb($pal['bg1']);
        [$r2, $g2, $b2] = nlHexToRgb($pal['bg2']);
        for ($y = 0; $y < $cH; $y++) {
            $t = $y / ($cH - 1);
            $col = imagecolorallocate(
                $card,
                (int)round($r1 + ($r2 - $r1) * $t),
                (int)round($g1 + ($g2 - $g1) * $t),
                (int)round($b1 + ($b2 - $b1) * $t)
            );
            imageline($card, 0, $y, $cW, $y, $col);
        }
    }

    if (!empty($pal['char']) && is_file($pal['char'])) {
        $charImg = @imagecreatefrompng($pal['char']);
        if ($charImg !== false) {
            $cw = imagesx($charImg);
            $ch = imagesy($charImg);
            $targetH = 770;
            $targetW = (int)round($cw * ($targetH / $ch));
            imagecopyresampled($card, $charImg, $cW - $targetW - 42, $cH - $targetH - 28, 0, 0, $targetW, $targetH, $cw, $ch);
            imagedestroy($charImg);
        }
    }

    [$fr, $fg, $fb]    = nlHexToRgb($pal['fg']);
    [$ar, $ag, $ab]    = nlHexToRgb($pal['acc']);
    [$atr, $atg, $atb] = nlHexToRgb($pal['accText']);
    [$mr, $mg, $mb]    = nlHexToRgb($pal['muted']);
    [$bbr, $bbg, $bbb] = nlHexToRgb($pal['badgeBg']);
    [$bfr, $bfg, $bfb] = nlHexToRgb($pal['badgeFg']);

    $cFg      = imagecolorallocate($card, $fr, $fg, $fb);
    $cAcc     = imagecolorallocate($card, $ar, $ag, $ab);
    $cAccText = imagecolorallocate($card, $atr, $atg, $atb);
    $cMuted   = imagecolorallocate($card, $mr, $mg, $mb);
    $cBadgeBg = imagecolorallocate($card, $bbr, $bbg, $bbb);
    $cBadgeFg = imagecolorallocate($card, $bfr, $bfg, $bfb);
    $cLine1   = imagecolorallocatealpha($card, $ar, $ag, $ab, 32);
    $cLine2   = imagecolorallocatealpha($card, $fr, $fg, $fb, 92);

    imagesetthickness($card, 2);
    imagerectangle($card, 24, 24, $cW - 24, $cH - 24, $cLine1);
    imagesetthickness($card, 1);
    imagerectangle($card, 34, 34, $cW - 34, $cH - 34, $cLine2);

    imagesetthickness($card, 4);
    foreach ([
        [24, 72, 24, 24, 72, 24],
        [$cW - 72, 24, $cW - 24, 24, $cW - 24, 72],
        [24, $cH - 72, 24, $cH - 24, 72, $cH - 24],
        [$cW - 72, $cH - 24, $cW - 24, $cH - 24, $cW - 24, $cH - 72],
    ] as [$x1, $y1, $x2, $y2, $x3, $y3]) {
        imageline($card, $x1, $y1, $x2, $y2, $cAcc);
        imageline($card, $x2, $y2, $x3, $y3, $cAcc);
    }
    imagesetthickness($card, 1);

    $logoLoaded = false;
    if (!empty($pal['logo']) && is_file($pal['logo'])) {
        $logoImg = @imagecreatefrompng($pal['logo']);
        if ($logoImg !== false) {
            $lw = imagesx($logoImg);
            $lh = imagesy($logoImg);
            $targetH = 68;
            $targetW = (int)round($lw * ($targetH / $lh));
            imagecopyresampled($card, $logoImg, 74, 62, 0, 0, $targetW, $targetH, $lw, $lh);
            imagedestroy($logoImg);
            $logoLoaded = true;
        }
    }
    if (!$logoLoaded) {
        @imagettftext($card, 48, 0, 74, 118, $cFg, $fontDisplay, $cfg['studio']['brand']);
    }

    imagefilledrectangle($card, 74, 152, 434, 190, $cBadgeBg);
    @imagettftext($card, 16, 0, 92, 178, $cBadgeFg, $fontBold, 'ПОДАРОЧНЫЙ СЕРТИФИКАТ');
    @imagettftext($card, 19, 0, 454, 180, $cFg, $fontMedium, '№ ' . $order['code']);

    $titleUpper = nlUpper((string)$order['card_title']);
    $titleSize = nlFitFontSize(str_replace('₽', 'Р', $titleUpper), $fontDisplay, 76.0, 44.0, 760);
    nlDrawBebasRub($card, $titleSize, 74, 298, $cFg, $fontDisplay, $fontMedium, $titleUpper);

    @imagettftext($card, 18, 0, 74, 340, $cMuted, $fontMedium, 'Лазерная эпиляция · Восковая депиляция · Шугаринг');
    @imagettftext($card, 17, 0, 74, 368, $cMuted, $fontBody, 'Возможна полная или частичная оплата абонемента');

    imagefilledrectangle($card, 74, 394, 178, 400, $cAcc);

    $recUpper = nlUpper((string)$order['rec']);
    $recSize = nlFitFontSize($recUpper, $fontDisplay, 56.0, 32.0, 750);
    @imagettftext($card, $recSize, 0, 74, 480, $cAccText, $fontDisplay, $recUpper);

    $wishLines = nlWrapLines((string)$order['wish'], $fontBody, 22.0, 730, 3);
    $wy = 540;
    foreach ($wishLines as $line) {
        @imagettftext($card, 22, 0, 74, $wy, $cMuted, $fontBody, $line);
        $wy += 36;
    }

    imageline($card, 74, 678, 820, 678, $cLine2);
    $fromLabel = ($order['snd'] ?? '') !== '' ? (string)$order['snd'] : ('Салон ' . $cfg['studio']['brand']);
    @imagettftext($card, 20, 0, 74, 724, $cFg, $fontMedium, $fromLabel);
    @imagettftext(
        $card, 16, 0, 74, 760, $cMuted, $fontBody,
        $cfg['studio']['city'] . ', ' . $cfg['studio']['metro'] . ' · ' . $cfg['studio']['addr']
    );
    @imagettftext(
        $card, 16, 0, 74, 790, $cMuted, $fontBody,
        $cfg['studio']['phone'] . '  ·  ' . $cfg['studio']['hours'] . '  ·  nolishnego.ru'
    );

    // Переносим готовую карточку на конверт
    imagecopy($img, $card, $mX, $mTop, 0, 0, $cW, $cH);
    imagedestroy($card);

    // 3. Передний клапан конверта и фирменная печать «НЛ»
    $cLip = imagecolorallocatealpha($img, $er1, $eg1, $eb1, 4);
    $cLipLine = imagecolorallocatealpha($img, $lnr, $lng, $lnb, 30);
    nlFilledPolygon($img, [0, $h - 96, (int)($w / 2), $h - 56, $w, $h - 96, $w, $h, 0, $h], $cLip);
    imagesetthickness($img, 3);
    imageline($img, 0, $h - 96, (int)($w / 2), $h - 56, $cLipLine);
    imageline($img, (int)($w / 2), $h - 56, $w, $h - 96, $cLipLine);
    imagesetthickness($img, 1);

    [$sbr, $sbg, $sbb] = nlHexToRgb($rib['sealBg']);
    [$sfr, $sfg, $sfb] = nlHexToRgb($rib['sealFg']);
    $cx = (int)($w / 2);
    $cy = $h - 56;
    $rad = 38;
    $cSealShadow = imagecolorallocatealpha($img, 0, 0, 0, 96);
    $cSealRing   = imagecolorallocate($img, $lnr, $lng, $lnb);
    $cSealBg     = imagecolorallocate($img, $sbr, $sbg, $sbb);
    $cSealFg     = imagecolorallocate($img, $sfr, $sfg, $sfb);

    imagefilledellipse($img, $cx, $cy + 2, ($rad + 4) * 2, ($rad + 4) * 2, $cSealShadow);
    imagefilledellipse($img, $cx, $cy, $rad * 2, $rad * 2, $cSealRing);
    imagefilledellipse($img, $cx, $cy, ($rad - 3) * 2, ($rad - 3) * 2, $cSealBg);

    $mono = (string)($cfg['studio']['mono'] ?? 'НЛ');
    $mBox = @imagettfbbox(28.0, 0, $fontDisplay, $mono);
    $mw = $mBox ? abs($mBox[2] - $mBox[0]) : 30;
    $mh = $mBox ? abs($mBox[7] - $mBox[1]) : 28;
    @imagettftext($img, 28.0, 0, (int)round($cx - $mw / 2), (int)round($cy + $mh / 2), $cSealFg, $fontDisplay, $mono);

    imagepng($img, $pngPath, 6);

    ob_start();
    imagejpeg($img, null, 94);
    $jpegBytes = (string)ob_get_clean();
    imagedestroy($img);

    file_put_contents($pdfPath, nlBuildA5Pdf($jpegBytes, $w, $h), LOCK_EX);

    return ['png' => $pngPath, 'pdf' => $pdfPath];
}

// =========================================================================
// Отправка Email с вложенными PNG + PDF (native mail() на платном хостинге)
// =========================================================================

function nlSendCertEmail(array $order, array $files, array $cfg): bool
{
    if (empty($cfg['mail']['enabled'])) {
        return false;
    }
    $to = trim((string)($order['email'] ?? ''));
    if ($to === '' || filter_var($to, FILTER_VALIDATE_EMAIL) === false) {
        return false;
    }

    $fromEmail = (string)($cfg['mail']['from_email'] ?? 'gift@nolishnego.ru');
    $fromName  = (string)($cfg['mail']['from_name'] ?? 'Салон «Ничего лишнего»');
    $subject   = 'Ваш подарочный сертификат № ' . $order['code'] . ' — Ничего лишнего';
    $encSubj   = '=?UTF-8?B?' . base64_encode($subject) . '?=';
    $encFrom   = '=?UTF-8?B?' . base64_encode($fromName) . '?= <' . $fromEmail . '>';
    $boundary  = 'NL_' . bin2hex(random_bytes(12));

    $bodyText = "Здравствуйте!\n\n"
        . "Спасибо за покупку подарочного сертификата салона «Ничего лишнего».\n"
        . "Номер сертификата: {$order['code']}\n"
        . "Номинал: {$order['price_display']}\n"
        . "Получатель: {$order['rec']}\n\n"
        . "Во вложении два файла:\n"
        . "— PNG (удобно переслать в мессенджер)\n"
        . "— PDF A5 (готово к печати на плотной бумаге)\n\n"
        . "Сертификат действует на все услуги салона (лазерная эпиляция, восковая депиляция, шугаринг) и на полную или частичную оплату абонемента.\n\n"
        . "Ждём по адресу: Москва, м. Водный стадион, ул. Смольная, д. 2, БЦ «Смола», офис 318.\n"
        . "Запись: {$cfg['studio']['phone']} · https://t.me/nolishnego\n";

    $headers = [
        'From: ' . $encFrom,
        'Reply-To: ' . $fromEmail,
        'MIME-Version: 1.0',
        'Content-Type: multipart/mixed; boundary="' . $boundary . '"',
    ];

    $msg = "--{$boundary}\r\n"
        . "Content-Type: text/plain; charset=\"UTF-8\"\r\n"
        . "Content-Transfer-Encoding: base64\r\n\r\n"
        . chunk_split(base64_encode($bodyText)) . "\r\n";

    $attachments = [
        ['path' => $files['png'] ?? '', 'mime' => 'image/png', 'name' => 'Sertifikat_' . $order['code'] . '.png'],
        ['path' => $files['pdf'] ?? '', 'mime' => 'application/pdf', 'name' => 'Sertifikat_' . $order['code'] . '_A5.pdf'],
    ];
    foreach ($attachments as $att) {
        if ($att['path'] !== '' && is_file($att['path'])) {
            $data = @file_get_contents($att['path']);
            if ($data !== false) {
                $msg .= "--{$boundary}\r\n"
                    . "Content-Type: {$att['mime']}; name=\"{$att['name']}\"\r\n"
                    . "Content-Transfer-Encoding: base64\r\n"
                    . "Content-Disposition: attachment; filename=\"{$att['name']}\"\r\n\r\n"
                    . chunk_split(base64_encode($data)) . "\r\n";
            }
        }
    }
    $msg .= "--{$boundary}--\r\n";

    return @mail($to, $encSubj, $msg, implode("\r\n", $headers));
}

// =========================================================================
// Идемпотентная финализация оплаченного заказа (вызывается из webhook и success)
// =========================================================================

function nlFinalizePaidOrder(string $orderId, array $cfg, array $paymentMeta = []): ?array
{
    $lockPath = nlPrivateDir() . '/finalize_' . preg_replace('/[^a-zA-Z0-9_-]/', '', $orderId) . '.lock';
    $fp = @fopen($lockPath, 'c+');
    if ($fp !== false) {
        flock($fp, LOCK_EX);
    }

    try {
        $order = nlLoadOrder($orderId);
        if ($order === null) {
            return null;
        }
        $files = nlEnsureCertificateFiles($order, $cfg);

        if (!empty($order['paid_processed'])) {
            return $order;
        }

        $order['status'] = 'paid';
        $order['paid_at'] = date('Y-m-d H:i:s');
        $order['paid_processed'] = true;
        if (!empty($paymentMeta['PaymentId'])) {
            $order['payment_id'] = (string)$paymentMeta['PaymentId'];
        }
        if (!empty($paymentMeta['Pan'])) {
            $order['card_pan'] = (string)$paymentMeta['Pan'];
        }

        // 1. Уведомление Катерине (и всем admin_chat_ids) в Telegram
        $adminIds = $cfg['telegram']['admin_chat_ids'] ?? [];
        if (!is_array($adminIds)) {
            $adminIds = [$adminIds];
        }
        $adminIds = array_values(array_filter(array_map('trim', array_map('strval', $adminIds))));

        $channelLabels = [
            'telegram' => 'Telegram',
            'whatsapp' => 'WhatsApp',
            'email'    => 'Email',
        ];
        $channelLabel = $channelLabels[$order['channel'] ?? 'telegram'] ?? 'Telegram';

        $deliveryText = 'Сразу после оплаты (автовыдача)';
        if (($order['delivery_mode'] ?? 'now') === 'scheduled' && !empty($order['send_at'])) {
            $rawAt = (string)$order['send_at'];
            $tsAt = strtotime($rawAt);
            $fmtAt = $tsAt !== false ? date('d.m.Y H:i', $tsAt) : str_replace('T', ' ', $rawAt);
            $deliveryText = 'К дате: ' . nlEsc($fmtAt) . ' (МСК)';
        }

        $lines = [
            '✅ <b>ОПЛАЧЕН СЕРТИФИКАТ · ' . nlEsc($cfg['studio']['brand']) . '</b>',
            'Номер: <code>' . nlEsc((string)$order['code']) . '</code>',
            '',
            '<b>Сумма:</b> ' . nlEsc((string)$order['price_display']) . ' (Т-Банк · ОПЛАЧЕНО)',
            '<b>Оформление:</b> ' . nlEsc((string)$order['edition_label']),
            '<b>Конверт:</b> ' . nlEsc((string)($order['ribbon_label'] ?? $order['ribbon'] ?? 'Бронза')),
            '',
            '<b>Кому:</b> ' . nlEsc((string)$order['rec']),
        ];
        if (!empty($order['snd'])) {
            $lines[] = '<b>От кого:</b> ' . nlEsc((string)$order['snd']);
        }
        $lines[] = '<b>Поздравление:</b> «' . nlEsc((string)$order['wish']) . '»';
        $lines[] = '';
        $lines[] = '<b>Способ получения:</b> ' . nlEsc($channelLabel);
        $lines[] = '<b>Вручение:</b> ' . $deliveryText;
        $lines[] = '<b>Телефон покупателя:</b> <code>' . nlEsc((string)$order['phone']) . '</code>';
        if (!empty($order['tg_handle'])) {
            $lines[] = '<b>Telegram:</b> @' . nlEsc((string)$order['tg_handle']);
        }
        if (!empty($order['email'])) {
            $lines[] = '<b>Email:</b> ' . nlEsc((string)$order['email']);
        }
        if (!empty($order['phone_digits'])) {
            $lines[] = '💬 <a href="https://wa.me/' . nlEsc((string)$order['phone_digits']) . '">Написать в WhatsApp</a>';
        }

        $tgOk = false;
        foreach ($adminIds as $chatId) {
            $res = nlTgRequest($cfg, 'sendMessage', [
                'chat_id'                  => $chatId,
                'text'                     => implode("\n", $lines),
                'parse_mode'               => 'HTML',
                'disable_web_page_preview' => 'true',
            ]);
            if (!empty($res['ok'])) {
                $tgOk = true;
                if ($files !== null) {
                    if (is_file($files['png'])) {
                        nlTgRequest($cfg, 'sendPhoto', [
                            'chat_id' => $chatId,
                            'photo'   => new CURLFile($files['png'], 'image/png', 'Sertifikat_' . $order['code'] . '.png'),
                            'caption' => '🖼 Копия оплаченного сертификата № ' . $order['code'] . ' (PNG)',
                        ], true);
                    }
                    if (is_file($files['pdf'])) {
                        nlTgRequest($cfg, 'sendDocument', [
                            'chat_id'  => $chatId,
                            'document' => new CURLFile($files['pdf'], 'application/pdf', 'Sertifikat_' . $order['code'] . '_A5.pdf'),
                            'caption'  => '📄 Версия для печати PDF A5 · № ' . $order['code'],
                        ], true);
                    }
                }
            } else {
                nlLog('telegram_errors.log', $order['code'] . ' | chat=' . $chatId . ' | ' . (string)($res['error'] ?? 'unknown'));
            }
        }
        $order['admin_notified'] = $tgOk;

        // 2. Копия покупателю на Email (если указал почту)
        if ($files !== null && !empty($order['email'])) {
            $order['email_sent'] = nlSendCertEmail($order, $files, $cfg);
        }

        nlSaveOrder($order);
        @file_put_contents(
            nlPrivateDir() . '/paid_orders.jsonl',
            json_encode($order, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . PHP_EOL,
            FILE_APPEND | LOCK_EX
        );

        return $order;
    } finally {
        if ($fp !== false) {
            flock($fp, LOCK_UN);
            fclose($fp);
        }
        @unlink($lockPath);
    }
}
