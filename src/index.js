const MAX_BODY_BYTES = 65536;
const KNOWN_STATUSES = new Set(["down", "inactive", "healthy", "degraded"]);

/**
 * Create a JSON response with explicit content type.
 * @param {unknown} data
 * @param {number} [status=200]
 * @param {Record<string, string>} [extraHeaders]
 * @returns {Response}
 */
function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...extraHeaders,
    },
  });
}

/**
 * Escape special HTML characters for Telegram HTML parse mode.
 * @param {unknown} value
 * @returns {string}
 */
function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

/**
 * Normalize a Cloudflare tunnel status value into a canonical lowercase token.
 * @param {unknown} raw
 * @returns {"down" | "inactive" | "healthy" | "degraded" | null}
 */
function normalizeStatus(raw) {
  if (typeof raw !== "string") {
    return null;
  }
  const normalized = raw.trim().toLowerCase().replace(/^tunnel_status_type_/, "");
  return KNOWN_STATUSES.has(normalized) ? normalized : null;
}

/**
 * Verify a shared secret header in constant time using SHA-256 digests.
 * @param {string | null} provided
 * @param {string | undefined} expected
 * @returns {Promise<boolean>}
 */
export async function verifySecret(provided, expected) {
  if (typeof provided !== "string" || typeof expected !== "string" || !provided || !expected) {
    return false;
  }
  const encoder = new TextEncoder();
  const [providedHash, expectedHash] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(provided)),
    crypto.subtle.digest("SHA-256", encoder.encode(expected)),
  ]);
  if (typeof crypto.subtle.timingSafeEqual === "function") {
    return crypto.subtle.timingSafeEqual(providedHash, expectedHash);
  }
  // Fallback for Node test runtime where subtle.timingSafeEqual is unavailable.
  const a = new Uint8Array(providedHash);
  const b = new Uint8Array(expectedHash);
  let diff = a.length ^ b.length;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Read request body up to maxBytes to prevent unbounded buffering.
 * @param {Request} request
 * @param {number} [maxBytes=MAX_BODY_BYTES]
 * @returns {Promise<{ ok: true, text: string } | { ok: false, response: Response }>}
 */
async function readBoundedBody(request, maxBytes = MAX_BODY_BYTES) {
  const lenHeader = request.headers.get("Content-Length");
  if (lenHeader !== null) {
    const declared = Number(lenHeader);
    if (!Number.isFinite(declared) || declared < 0 || declared > maxBytes) {
      return { ok: false, response: json({ error: "Payload too large" }, 413) };
    }
  }
  if (!request.body) {
    return { ok: true, text: "" };
  }

  const reader = request.body.getReader();
  const decoder = new TextDecoder();
  let total = 0;
  let text = "";

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return { ok: false, response: json({ error: "Payload too large" }, 413) };
      }
      text += decoder.decode(value, { stream: true });
    }
    text += decoder.decode();
    return { ok: true, text };
  } finally {
    reader.releaseLock();
  }
}

/**
 * Extract normalized tunnel health transition fields from a Cloudflare alert payload.
 * @param {Record<string, any>} payload
 * @returns {{ tunnelId: string | null, tunnelName: string | null, newStatus: string | null, prevStatus: string | null }}
 */
export function parseTunnelEvent(payload) {
  const data = payload?.data && typeof payload.data === "object" ? payload.data : {};
  const text = typeof payload?.text === "string" ? payload.text : "";

  let newStatus = normalizeStatus(data.new_status ?? data.tunnel_status ?? data.status);
  if (!newStatus && text) {
    const match = text.match(/\b(?:to|is now)\s+(down|inactive|healthy|degraded)\b/i);
    if (match) {
      newStatus = normalizeStatus(match[1]);
    }
  }

  let prevStatus = normalizeStatus(data.previous_status ?? data.old_status);
  if (!prevStatus && text) {
    const match = text.match(/\bfrom\s+(down|inactive|healthy|degraded)\b/i);
    if (match) {
      prevStatus = normalizeStatus(match[1]);
    }
  }

  return {
    tunnelId: typeof data.tunnel_id === "string" ? data.tunnel_id : null,
    tunnelName: typeof data.tunnel_name === "string" ? data.tunnel_name : null,
    newStatus,
    prevStatus,
  };
}

/**
 * Probe the direct home IP URL to distinguish full internet outage from tunnel/VPN failure.
 * @param {string} url
 * @param {number} [timeoutMs=5000]
 * @returns {Promise<{ ok: boolean, status: number | null, ms: number, error?: string }>}
 */
export async function checkDirectUrl(url, timeoutMs = 5000) {
  const start = Date.now();
  try {
    const res = await fetch(url, {
      method: "HEAD",
      redirect: "manual",
      headers: { "User-Agent": "rozb-tunnel-alert/1.0" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    await res.body?.cancel().catch(() => {});
    const ms = Date.now() - start;
    if (res.status < 500) {
      return { ok: true, status: res.status, ms };
    }
    return { ok: false, status: res.status, ms, error: `HTTP ${res.status}` };
  } catch (error) {
    const ms = Date.now() - start;
    const message = error instanceof Error
      ? (error.name === "TimeoutError" ? `таймаут ${timeoutMs} мс` : error.message)
      : String(error);
    return { ok: false, status: null, ms, error: message };
  }
}

/**
 * Format a Telegram HTML message from a tunnel event and direct IP check result.
 * @param {{ newStatus: string | null, prevStatus: string | null, tunnelName?: string | null }} event
 * @param {{ ok: boolean, status: number | null, ms: number, error?: string }} direct
 * @param {Record<string, any>} payload
 * @param {{ tunnelName: string, serverName: string, directHost: string }} ctx
 * @returns {string}
 */
export function formatAlertMessage(event, direct, payload, ctx = {}) {
  const { newStatus } = event;
  const tunnelName = ctx.tunnelName || event.tunnelName || "tunnel";
  const serverName = ctx.serverName || "server";
  const directHost = ctx.directHost || "direct-host";

  if (newStatus === "down" || newStatus === "inactive") {
    if (!direct.ok) {
      return [
        `🔴 <b>Пропал интернет дома</b> (или свет / ${escapeHtml(serverName)})`,
        "",
        `Туннель <code>${escapeHtml(tunnelName)}</code>: <b>${escapeHtml(newStatus)}</b>`,
        `Прямой IP (<code>${escapeHtml(directHost)}</code>): <b>не отвечает</b> (${escapeHtml(direct.error || "ошибка")})`,
      ].join("\n");
    }
    return [
      `🟠 <b>Упал туннель ${escapeHtml(tunnelName)}</b> (VPN / cloudflared)`,
      "",
      `Туннель <code>${escapeHtml(tunnelName)}</code>: <b>${escapeHtml(newStatus)}</b>`,
      `Прямой IP (<code>${escapeHtml(directHost)}</code>): <b>отвечает</b> (HTTP ${direct.status}, ${direct.ms} мс) — интернет дома жив`,
    ].join("\n");
  }

  if (newStatus === "healthy") {
    const directLine = direct.ok
      ? `отвечает (HTTP ${direct.status}, ${direct.ms} мс)`
      : `не отвечает (${escapeHtml(direct.error || "ошибка")})`;
    return [
      "🟢 <b>Связь с домом восстановилась</b>",
      "",
      `Туннель <code>${escapeHtml(tunnelName)}</code>: <b>healthy</b>`,
      `Прямой IP (<code>${escapeHtml(directHost)}</code>): <b>${directLine}</b>`,
    ].join("\n");
  }

  const rawSummary = typeof payload?.text === "string" && payload.text
    ? payload.text
    : JSON.stringify(payload?.data || {});
  return [
    `⚠️ <b>Событие туннеля ${escapeHtml(tunnelName)}</b>`,
    "",
    escapeHtml(rawSummary),
  ].join("\n");
}

/**
 * Send an HTML message to the configured Telegram group topic.
 * @param {Record<string, string | undefined>} env
 * @param {string} text
 * @returns {Promise<{ ok: true } | { ok: false, status: number }>}
 */
async function sendTelegram(env, text) {
  const res = await fetch(`https://api.telegram.org/bot${env.TELEGRAM_TOKEN}/sendMessage`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      chat_id: env.TELEGRAM_CHAT,
      message_thread_id: Number(env.TELEGRAM_TOPIC_ID),
      text,
      parse_mode: "HTML",
      disable_web_page_preview: true,
    }),
    signal: AbortSignal.timeout(10000),
  });
  await res.body?.cancel().catch(() => {});
  if (!res.ok) {
    console.error(JSON.stringify({ event: "telegram_error", status: res.status }));
    return { ok: false, status: res.status };
  }
  return { ok: true };
}

/**
 * Route and process authenticated POST requests.
 * @param {Request} request
 * @param {Record<string, string | undefined>} env
 * @param {ExecutionContext} [_ctx]
 * @returns {Promise<Response>}
 */
export async function handleRequest(request, env, _ctx) {
  if (request.method !== "POST") {
    return json({ error: "Method not allowed" }, 405, { Allow: "POST" });
  }

  if (!env.WEBHOOK_SECRET || !env.TELEGRAM_TOKEN || !env.TELEGRAM_CHAT || !env.DIRECT_CHECK_URL) {
    console.error(JSON.stringify({ event: "missing_config" }));
    return json({ error: "Worker misconfigured" }, 500);
  }

  const providedSecret = request.headers.get("cf-webhook-auth");
  if (!(await verifySecret(providedSecret, env.WEBHOOK_SECRET))) {
    return json({ error: "Unauthorized" }, 401);
  }

  const url = new URL(request.url);
  const directUrl = env.DIRECT_CHECK_URL;
  let directHost = directUrl;
  try {
    directHost = new URL(directUrl).host;
  } catch {
    // Fallback to raw URL string if unparseable
  }
  const serverName = env.SERVER_NAME || "server";
  const timeoutMs = Number(env.DIRECT_TIMEOUT_MS) || 5000;

  if (url.pathname === "/check") {
    const direct = await checkDirectUrl(directUrl, timeoutMs);
    return json({ direct });
  }

  if (url.pathname === "/test") {
    const direct = await checkDirectUrl(directUrl, timeoutMs);
    const directLine = direct.ok
      ? `отвечает (HTTP ${direct.status}, ${direct.ms} мс)`
      : `не отвечает (${escapeHtml(direct.error || "ошибка")})`;
    const text = [
      "🧪 <b>Тест внешнего оповещения (CF Worker)</b>",
      "",
      `Прямой IP (<code>${escapeHtml(directHost)}</code>): <b>${directLine}</b>`,
    ].join("\n");
    const tg = await sendTelegram(env, text);
    if (!tg.ok) {
      return json({ error: "Telegram API error", status: tg.status }, 502);
    }
    return json({ ok: true, direct });
  }

  if (url.pathname !== "/") {
    return json({ error: "Not found" }, 404);
  }

  const body = await readBoundedBody(request, MAX_BODY_BYTES);
  if (!body.ok) {
    return body.response;
  }

  let payload;
  try {
    payload = JSON.parse(body.text);
  } catch {
    return json({ error: "Invalid JSON" }, 400);
  }

  const textPreview = typeof payload?.text === "string" ? payload.text.slice(0, 120) : null;
  console.log(JSON.stringify({
    event: "webhook_received",
    alert_type: payload?.alert_type ?? null,
    tunnel_id: payload?.data?.tunnel_id ?? null,
    text_preview: textPreview,
  }));

  if (payload?.alert_type !== "tunnel_health_event") {
    return json({ ok: true, ignored: "not_tunnel_health_event" });
  }

  const parsed = parseTunnelEvent(payload);
  if (env.TUNNEL_ID && parsed.tunnelId && parsed.tunnelId !== env.TUNNEL_ID) {
    return json({ ok: true, ignored: "other_tunnel" });
  }

  if (parsed.newStatus === "degraded") {
    return json({ ok: true, ignored: "degraded" });
  }
  if (parsed.newStatus === "healthy" && parsed.prevStatus === "degraded") {
    return json({ ok: true, ignored: "degraded_recovery" });
  }

  const direct = await checkDirectUrl(directUrl, timeoutMs);
  const tunnelName = env.TUNNEL_NAME || parsed.tunnelName || "tunnel";
  const message = formatAlertMessage(parsed, direct, payload, {
    tunnelName,
    serverName,
    directHost,
  });
  const tg = await sendTelegram(env, message);
  if (!tg.ok) {
    return json({ error: "Telegram API error", status: tg.status }, 502);
  }

  return json({ ok: true, status: parsed.newStatus, direct });
}

export default {
  async fetch(request, env, ctx) {
    try {
      return await handleRequest(request, env, ctx);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      console.error(JSON.stringify({
        event: "unhandled_error",
        error: message,
        path: new URL(request.url).pathname,
      }));
      return json({ error: "Internal server error" }, 500);
    }
  },
};
