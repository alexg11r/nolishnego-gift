<?php
declare(strict_types=1);

define('NOLISHNEGO_APP_INIT', true);

require_once __DIR__ . '/lib/cert_core.php';

$cfgPath = __DIR__ . '/config.php';
if (!is_file($cfgPath)) {
    http_response_code(500);
    exit('Конфигурация не найдена.');
}
$cfg = require $cfgPath;

header('Content-Type: text/html; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');

$orderId = preg_replace('/[^a-zA-Z0-9_-]/', '', (string)($_GET['o'] ?? '')) ?? '';
$token = preg_replace('/[^a-f0-9]/', '', strtolower((string)($_GET['t'] ?? ''))) ?? '';

$order = null;
if ($orderId !== '' && strlen($token) >= 16) {
    $loaded = nlLoadOrder($orderId);
    if ($loaded !== null && hash_equals((string)($loaded['access_token'] ?? ''), $token)) {
        $order = $loaded;
    }
}

// Если вебхук ещё не успел дойти — синхронно проверяем статус в Т-Банке через v2/GetState
if ($order !== null && empty($order['paid_processed']) && !empty($order['payment_id'])) {
    $state = nlTbankRequest($cfg, 'GetState', [
        'PaymentId' => (string)$order['payment_id'],
    ]);
    if (!empty($state['Success']) && ($state['Status'] ?? '') === 'CONFIRMED') {
        $amountOk = !isset($state['Amount']) || ((int)$state['Amount'] === (int)$order['price'] * 100);
        if ($amountOk) {
            $updated = nlFinalizePaidOrder($order['order_id'], $cfg, $state);
            if ($updated !== null) {
                $order = $updated;
            }
        }
    }
}

$isPaid = ($order !== null && ($order['status'] ?? '') === 'paid');
$isPending = ($order !== null && !$isPaid && in_array((string)($order['status'] ?? ''), ['pending'], true));
$isMen = ($order !== null && ($order['audience'] ?? 'women') === 'men');
$accent = $isMen ? '#4A5568' : '#8C5E3C';
$accentHover = $isMen ? '#353E4D' : '#6E462A';
$botUsername = ltrim(trim((string)($cfg['telegram']['bot_username'] ?? '')), '@');
$managerTg = ltrim(trim((string)($cfg['telegram']['manager_tg'] ?? 'nolishnego')), '@');

if ($isPaid) {
    nlEnsureCertificateFiles($order, $cfg);
}

$qs = $order !== null ? ('o=' . rawurlencode((string)$order['order_id']) . '&t=' . rawurlencode((string)$order['access_token'])) : '';
$pngInlineUrl = './download.php?' . $qs . '&type=png&inline=1';
$pngDlUrl = './download.php?' . $qs . '&type=png';
$pdfDlUrl = './download.php?' . $qs . '&type=pdf';
$tgDeepLink = ($botUsername !== '' && $order !== null) ? ('https://t.me/' . rawurlencode($botUsername) . '?start=' . rawurlencode((string)$order['access_token'])) : '';
?>
<!DOCTYPE html>
<html lang="ru">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title><?= $isPaid ? ('Сертификат № ' . nlEsc((string)$order['code']) . ' готов') : 'Статус оплаты' ?> · НИЧЕГО ЛИШНЕГО</title>
  <link rel="icon" type="image/png" href="./assets/favicon.png">
  <?php if ($isPending): ?>
  <meta http-equiv="refresh" content="4">
  <?php endif; ?>
  <style>
    @font-face {
      font-family: "BebasNeueCyr";
      src: url("./assets/fonts/BebasNeue-Cyrillic.woff") format("woff");
      font-weight: 400;
      font-style: normal;
      font-display: swap;
    }
    :root {
      --concrete: #D9D9D9;
      --paper: #F5F3F2;
      --ink: #1D1D1D;
      --muted: #525252;
      --accent: <?= $accent ?>;
      --accent-hover: <?= $accentHover ?>;
      --border: rgba(29, 29, 29, 0.14);
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      background: var(--concrete);
      color: var(--ink);
      font-family: "Manrope", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      line-height: 1.5;
      display: flex;
      flex-direction: column;
    }
    .hdr {
      background: var(--ink);
      color: var(--paper);
      padding: 18px 0;
      border-bottom: 3px solid var(--accent);
    }
    .wrap {
      width: min(100% - 32px, 920px);
      margin: 0 auto;
    }
    .hdr-in {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      flex-wrap: wrap;
    }
    .hdr img {
      height: 34px;
      width: auto;
      display: block;
    }
    .hdr a.back-link {
      color: #D9D9D9;
      text-decoration: none;
      font-size: 0.92rem;
      font-weight: 500;
    }
    .hdr a.back-link:hover { color: #FFFFFF; }
    main {
      flex: 1;
      padding: 36px 0 56px;
    }
    .card {
      background: var(--paper);
      border: 1px solid var(--border);
      border-radius: 3px;
      padding: clamp(22px, 4vw, 38px);
      box-shadow: 0 18px 42px rgba(0, 0, 0, 0.08);
    }
    .badge {
      display: inline-block;
      background: var(--accent);
      color: var(--paper);
      font-size: 0.78rem;
      font-weight: 700;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      padding: 6px 12px;
      border-radius: 3px;
      margin-bottom: 14px;
    }
    h1 {
      font-family: "BebasNeueCyr", Impact, sans-serif;
      font-weight: 400;
      font-size: clamp(2.1rem, 5vw, 3.1rem);
      line-height: 1.04;
      letter-spacing: 0.02em;
      margin: 0 0 10px;
      text-transform: uppercase;
    }
    .lead {
      color: var(--muted);
      font-size: 1rem;
      margin: 0 0 24px;
      max-width: 62ch;
    }
    .cert-preview {
      border-radius: 3px;
      overflow: hidden;
      border: 1px solid var(--border);
      background: #E8E6E4;
      margin-bottom: 24px;
    }
    .cert-preview img {
      display: block;
      width: 100%;
      height: auto;
    }
    .actions {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 12px;
      margin-bottom: 26px;
    }
    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      min-height: 52px;
      padding: 12px 18px;
      border-radius: 3px;
      font-size: 0.98rem;
      font-weight: 600;
      text-decoration: none;
      border: 1px solid transparent;
      cursor: pointer;
      transition: background-color 0.16s ease, border-color 0.16s ease, color 0.16s ease;
      text-align: center;
    }
    .btn-primary {
      background: var(--accent);
      color: var(--paper);
    }
    .btn-primary:hover { background: var(--accent-hover); }
    .btn-dark {
      background: var(--ink);
      color: var(--paper);
    }
    .btn-dark:hover { background: #333333; }
    .btn-outline {
      background: transparent;
      border-color: var(--ink);
      color: var(--ink);
    }
    .btn-outline:hover {
      background: var(--ink);
      color: var(--paper);
    }
    .note-box {
      background: #ECEAE8;
      border-left: 3px solid var(--accent);
      padding: 14px 16px;
      border-radius: 3px;
      font-size: 0.94rem;
      margin-bottom: 24px;
    }
    .meta-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 14px;
      padding-top: 20px;
      border-top: 1px solid var(--border);
      font-size: 0.92rem;
    }
    .meta-item span {
      display: block;
      color: var(--muted);
      font-size: 0.82rem;
      margin-bottom: 2px;
    }
    .meta-item strong {
      font-weight: 600;
      color: var(--ink);
    }
    .ftr {
      background: var(--ink);
      color: #B8B8B8;
      font-size: 0.86rem;
      padding: 20px 0;
    }
    .ftr a { color: #F5F3F2; }
  </style>
</head>
<body>
  <header class="hdr">
    <div class="wrap hdr-in">
      <a href="./" aria-label="Витрина сертификатов Ничего лишнего">
        <img src="./assets/logo-nolishnego-light.png" alt="Ничего лишнего">
      </a>
      <a href="./" class="back-link">Вернуться на витрину</a>
    </div>
  </header>

  <main>
    <div class="wrap">
      <div class="card">
        <?php if ($isPaid): ?>
          <span class="badge">Оплата прошла · Сертификат готов</span>
          <h1>Сертификат № <?= nlEsc((string)$order['code']) ?></h1>
          <p class="lead">
            Сохраните открытку в PNG для отправки в мессенджер или PDF A5 для печати. Вы также можете получить оба файла прямо в Telegram-боте салона.
          </p>

          <div class="cert-preview">
            <img src="<?= nlEsc($pngInlineUrl) ?>" alt="Готовый подарочный сертификат № <?= nlEsc((string)$order['code']) ?>">
          </div>

          <div class="actions">
            <a href="<?= nlEsc($pngDlUrl) ?>" class="btn btn-primary">Скачать открытку (PNG)</a>
            <a href="<?= nlEsc($pdfDlUrl) ?>" class="btn btn-dark">Скачать для печати (PDF A5)</a>
            <?php if ($tgDeepLink !== ''): ?>
              <a href="<?= nlEsc($tgDeepLink) ?>" class="btn btn-outline" target="_blank" rel="noopener">Получить в Telegram</a>
            <?php endif; ?>
          </div>

          <?php if (!empty($order['email_sent']) && !empty($order['email'])): ?>
            <div class="note-box">
              Копия сертификата (PNG + PDF A5) также отправлена на почту <strong><?= nlEsc((string)$order['email']) ?></strong>.
            </div>
          <?php endif; ?>

          <div class="meta-grid">
            <div class="meta-item">
              <span>Номинал</span>
              <strong><?= nlEsc((string)$order['price_display']) ?></strong>
            </div>
            <div class="meta-item">
              <span>Оформление</span>
              <strong><?= nlEsc((string)$order['audience_label']) ?></strong>
            </div>
            <div class="meta-item">
              <span>Получатель</span>
              <strong><?= nlEsc((string)$order['rec']) ?></strong>
            </div>
            <div class="meta-item">
              <span>Запись в салон</span>
              <strong><?= nlEsc((string)$cfg['studio']['phone']) ?> · @<?= nlEsc($managerTg) ?></strong>
            </div>
          </div>

        <?php elseif ($isPending): ?>
          <span class="badge">Ожидаем подтверждение банка</span>
          <h1>Проверяем статус оплаты…</h1>
          <p class="lead">
            Заказ № <?= nlEsc((string)$order['code']) ?> создан. Страница обновится автоматически через несколько секунд, как только Т-Банк подтвердит платёж.
          </p>
          <div class="actions">
            <a href="<?= nlEsc('./success.php?' . $qs) ?>" class="btn btn-primary">Обновить статус</a>
            <a href="https://t.me/<?= nlEsc($managerTg) ?>" class="btn btn-outline" target="_blank" rel="noopener">Написать в Telegram</a>
          </div>

        <?php else: ?>
          <span class="badge">Ссылка недействительна</span>
          <h1>Сертификат не найден</h1>
          <p class="lead">
            Проверьте ссылку из истории браузера или напишите администратору салона — мы сразу вышлем ваш сертификат вручную.
          </p>
          <div class="actions">
            <a href="./" class="btn btn-primary">Оформить новый сертификат</a>
            <a href="https://t.me/<?= nlEsc($managerTg) ?>" class="btn btn-outline" target="_blank" rel="noopener">Связаться в Telegram</a>
          </div>
        <?php endif; ?>
      </div>
    </div>
  </main>

  <footer class="ftr">
    <div class="wrap">
      <?= nlEsc((string)$cfg['studio']['city']) ?>, <?= nlEsc((string)$cfg['studio']['metro']) ?>, <?= nlEsc((string)$cfg['studio']['addr']) ?> ·
      <a href="tel:+79017050205"><?= nlEsc((string)$cfg['studio']['phone']) ?></a> ·
      <a href="https://t.me/<?= nlEsc($managerTg) ?>" target="_blank" rel="noopener">@<?= nlEsc($managerTg) ?></a>
    </div>
  </footer>
</body>
</html>
