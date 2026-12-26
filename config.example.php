<?php
declare(strict_types=1);

// Шаблон конфигурации. Скопируйте в config.php и заполните боевые ключи.
// Файл config.php добавлен в .gitignore и не должен попадать в публичный Git.

if (!defined('NOLISHNEGO_APP_INIT')) {
    http_response_code(403);
    exit('Forbidden');
}

return [
    'studio' => [
        'brand'    => 'НИЧЕГО ЛИШНЕГО',
        'subtitle' => 'САЛОН ЛАЗЕРНОЙ ЭПИЛЯЦИИ',
        'mono'     => 'НЛ',
        'city'     => 'Москва',
        'metro'    => 'м. Водный стадион',
        'addr'     => 'ул. Смольная, д. 2, БЦ «Смола», офис 318',
        'phone'    => '+7 (901) 705-02-05',
        'hours'    => 'Ежедневно 10:00–22:00',
        'site'     => 'nolishnego.ru',
        'legal'    => 'ИП Анохина Екатерина Юрьевна · ИНН 780242159030 · ОГРН 324774600640490',
    ],

    // Интернет-эквайринг Т-Банк (EACQ API v2)
    'tbank' => [
        'terminal_key'    => '',
        'password'        => '',
        'api_base'        => 'https://securepay.tinkoff.ru/v2',
        'receipt_enabled' => true,
        'taxation'        => 'usn_income', // usn_income | usn_income_outcome | patent | osn
        'tax'             => 'none',       // none | vat0 | vat10 | vat20
    ],

    // Telegram-бот (уведомления владельцу + автовыдача покупателю по /start)
    'telegram' => [
        'bot_token'      => '',
        'bot_username'   => '', // без @
        'webhook_secret' => '', // опциональный секрет X-Telegram-Bot-Api-Secret-Token
        'admin_chat_ids' => [], // массив chat_id, например ['123456789']
        'api_base'       => 'https://api.telegram.org',
        'manager_tg'     => 'nolishnego',
        'manager_wa'     => '79586387477',
    ],

    // Копия сертификата на Email покупателя
    'mail' => [
        'enabled'    => true,
        'from_email' => 'gift@nolishnego.ru',
        'from_name'  => 'Салон «Ничего лишнего»',
        'smtp_host'  => '',
        'smtp_port'  => 465,
        'smtp_user'  => '',
        'smtp_pass'  => '',
    ],

    'services' => [
        'nom_5000' => [
            'title'      => 'Подарочный сертификат · 5 000 ₽',
            'card_title' => 'Сертификат на 5 000 ₽',
            'price'      => 5000,
        ],
        'nom_7500' => [
            'title'      => 'Подарочный сертификат · 7 500 ₽',
            'card_title' => 'Сертификат на 7 500 ₽',
            'price'      => 7500,
        ],
        'nom_10000' => [
            'title'      => 'Подарочный сертификат · 10 000 ₽',
            'card_title' => 'Сертификат на 10 000 ₽',
            'price'      => 10000,
        ],
        'nom_15000' => [
            'title'      => 'Подарочный сертификат · 15 000 ₽',
            'card_title' => 'Сертификат на 15 000 ₽',
            'price'      => 15000,
        ],
        'nom_20000' => [
            'title'      => 'Подарочный сертификат · 20 000 ₽',
            'card_title' => 'Сертификат на 20 000 ₽',
            'price'      => 20000,
        ],
    ],

    'audiences' => [
        'women' => 'Для неё',
        'men'   => 'Для него',
    ],

    'editions' => [
        'women_concrete' => 'Для неё · Светлый бетон',
        'women_bronze'   => 'Для неё · Тёплая бронза',
        'men_concrete'   => 'Для него · Тёмный бетон',
        'men_steel'      => 'Для него · Стальной синий',
    ],

    'ribbons' => [
        'bronze'   => 'Бронза',
        'concrete' => 'Светлый бетон',
        'steel'    => 'Стальной синий',
        'graphite' => 'Тёмный графит',
    ],

    'security' => [
        'min_fill_seconds'    => 2,
        'rate_limit_window'   => 900,
        'rate_limit_max'      => 8,
        'rate_limit_cooldown' => 10,
        'allowed_hosts'       => [],
    ],
];
