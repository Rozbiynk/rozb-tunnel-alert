# rozb-tunnel-alert

Cloudflare Worker для внешнего мониторинга Cloudflare Tunnel с оповещениями в Telegram. Позволяет отличить падение интернета/питания на домашнем сервере от сбоя самого `cloudflared` или VPN.

## Как работает

1. При изменении статуса туннеля Cloudflare Notifications отправляет `tunnel_health_event` на webhook этого Worker.
2. Worker проверяет заголовок `cf-webhook-auth`, отсекает тестовые запросы, события других туннелей (по `TUNNEL_ID`) и шум `degraded` / `degraded -> healthy`.
3. При `down` / `inactive` или `healthy` делает `HEAD`-запрос на прямой URL вашего сервера (`DIRECT_CHECK_URL`):
   - туннель упал и прямой URL не отвечает — пропал интернет или питание;
   - туннель упал, но прямой URL отвечает — интернет жив, проблема в `cloudflared` / VPN;
   - туннель вернулся в `healthy` — уведомление о восстановлении со статусом прямого URL.

## Маршруты

Все маршруты принимают `POST` с заголовком `cf-webhook-auth`:

- `POST /` — приёмник webhook от Cloudflare Notifications;
- `POST /check` — проверка `DIRECT_CHECK_URL` без отправки в Telegram;
- `POST /test` — проверка `DIRECT_CHECK_URL` и отправка тестового сообщения в Telegram.

## Настройка и деплой

1. Скопируйте шаблон конфигурации:
   ```bash
   cp wrangler.jsonc.example wrangler.jsonc
   ```
   Заполните `vars`:
   - `DIRECT_CHECK_URL` — прямой HTTPS-адрес (без Cloudflare Proxy) на ваш сервер;
   - `TUNNEL_ID` — UUID целевого туннеля;
   - `TUNNEL_NAME` и `SERVER_NAME` — отображаемые имена в сообщениях;
   - `TELEGRAM_TOPIC_ID` — ID темы супергруппы (если используется форум);
   - `DIRECT_TIMEOUT_MS` — таймаут проверки прямого адреса в миллисекундах (по умолчанию `5000`).

2. Задайте секреты Worker:
   ```bash
   npx wrangler secret put WEBHOOK_SECRET
   npx wrangler secret put TELEGRAM_TOKEN
   npx wrangler secret put TELEGRAM_CHAT
   ```

3. Задеплойте Worker:
   ```bash
   npx wrangler deploy
   ```

4. В Cloudflare Dashboard -> **Notifications** создайте правило *Tunnel Health* с типом *Webhook*, указав URL воркера и `WEBHOOK_SECRET`.

## Тесты

```bash
node --test test/index.test.mjs
```

## Лицензия

MIT
