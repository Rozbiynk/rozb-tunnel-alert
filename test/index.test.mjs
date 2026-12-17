import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.js";

const BASE_ENV = {
  WEBHOOK_SECRET: "test-secret-value",
  TELEGRAM_TOKEN: "123456:TEST-TOKEN",
  TELEGRAM_CHAT: "-1000000000000",
  TELEGRAM_TOPIC_ID: "8",
  DIRECT_CHECK_URL: "https://status.example.com/",
  TUNNEL_ID: "00000000-0000-0000-0000-000000000001",
  TUNNEL_NAME: "my-tunnel",
  SERVER_NAME: "home-server",
  DIRECT_TIMEOUT_MS: "5000",
};

function makeRequest(path = "/", { method = "POST", secret = BASE_ENV.WEBHOOK_SECRET, body } = {}) {
  const headers = new Headers();
  if (secret !== null) {
    headers.set("cf-webhook-auth", secret);
  }
  if (body !== undefined) {
    headers.set("Content-Type", "application/json");
  }
  return new Request(`https://rozb-tunnel-alert.example.workers.dev${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

describe("rozb-tunnel-alert worker", () => {
  let originalFetch;
  let fetchCalls;

  beforeEach(() => {
    originalFetch = globalThis.fetch;
    fetchCalls = [];
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it("rejects non-POST with 405 and missing/wrong secret with 401", async () => {
    const getRes = await worker.fetch(makeRequest("/", { method: "GET" }), BASE_ENV, {});
    assert.equal(getRes.status, 405);
    assert.equal(getRes.headers.get("Allow"), "POST");

    const noAuthRes = await worker.fetch(makeRequest("/", { secret: null, body: {} }), BASE_ENV, {});
    assert.equal(noAuthRes.status, 401);

    const wrongAuthRes = await worker.fetch(makeRequest("/", { secret: "wrong", body: {} }), BASE_ENV, {});
    assert.equal(wrongAuthRes.status, 401);
  });

  it("ignores Cloudflare webhook verification POST without calling Telegram", async () => {
    globalThis.fetch = async (url) => {
      fetchCalls.push(String(url));
      return new Response("ok");
    };

    const res = await worker.fetch(
      makeRequest("/", {
        body: { text: "Hello World! This is a test message sent from https://cloudflare.com" },
      }),
      BASE_ENV,
      {},
    );

    assert.equal(res.status, 200);
    const json = await res.json();
    assert.equal(json.ignored, "not_tunnel_health_event");
    assert.equal(fetchCalls.length, 0);
  });

  it("sends home internet outage alert when tunnel is down and direct IP times out", async () => {
    globalThis.fetch = async (url, init) => {
      fetchCalls.push({ url: String(url), init });
      if (String(url) === BASE_ENV.DIRECT_CHECK_URL) {
        const err = new Error("The operation was aborted due to timeout");
        err.name = "TimeoutError";
        throw err;
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    const res = await worker.fetch(
      makeRequest("/", {
        body: {
          alert_type: "tunnel_health_event",
          text: "Tunnel my-tunnel status changed to down.",
          data: {
            tunnel_id: BASE_ENV.TUNNEL_ID,
            tunnel_name: "my-tunnel",
            new_status: "down",
          },
        },
      }),
      BASE_ENV,
      {},
    );

    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.status, "down");
    assert.equal(data.direct.ok, false);

    assert.equal(fetchCalls.length, 2);
    assert.equal(fetchCalls[0].url, BASE_ENV.DIRECT_CHECK_URL);
    assert.match(fetchCalls[1].url, /api\.telegram\.org\/bot.*\/sendMessage$/);

    const tgBody = JSON.parse(fetchCalls[1].init.body);
    assert.equal(tgBody.chat_id, BASE_ENV.TELEGRAM_CHAT);
    assert.equal(tgBody.message_thread_id, 8);
    assert.match(tgBody.text, /Пропал интернет дома/);
    assert.match(tgBody.text, /home-server/);
    assert.match(tgBody.text, /не отвечает/);
  });

  it("sends tunnel-only alert when TUNNEL_STATUS_TYPE_DOWN but direct IP responds 200", async () => {
    globalThis.fetch = async (url, init) => {
      fetchCalls.push({ url: String(url), init });
      if (String(url) === BASE_ENV.DIRECT_CHECK_URL) {
        return new Response(null, { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    const res = await worker.fetch(
      makeRequest("/", {
        body: {
          alert_type: "tunnel_health_event",
          data: {
            tunnel_id: BASE_ENV.TUNNEL_ID,
            tunnel_name: "my-tunnel",
            new_status: "TUNNEL_STATUS_TYPE_DOWN",
          },
        },
      }),
      BASE_ENV,
      {},
    );

    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.status, "down");
    assert.equal(data.direct.ok, true);
    assert.equal(data.direct.status, 200);

    const tgBody = JSON.parse(fetchCalls[1].init.body);
    assert.match(tgBody.text, /Упал туннель my-tunnel/);
    assert.match(tgBody.text, /интернет дома жив/);
  });

  it("ignores degraded and degraded -> healthy transitions", async () => {
    globalThis.fetch = async (url) => {
      fetchCalls.push(String(url));
      return new Response("ok");
    };

    const degRes = await worker.fetch(
      makeRequest("/", {
        body: {
          alert_type: "tunnel_health_event",
          data: {
            tunnel_id: BASE_ENV.TUNNEL_ID,
            new_status: "degraded",
          },
        },
      }),
      BASE_ENV,
      {},
    );
    assert.equal(degRes.status, 200);
    assert.equal((await degRes.json()).ignored, "degraded");

    const recRes = await worker.fetch(
      makeRequest("/", {
        body: {
          alert_type: "tunnel_health_event",
          text: "Your tunnel my-tunnel changed status from Degraded to Healthy.",
          data: {
            tunnel_id: BASE_ENV.TUNNEL_ID,
          },
        },
      }),
      BASE_ENV,
      {},
    );
    assert.equal(recRes.status, 200);
    assert.equal((await recRes.json()).ignored, "degraded_recovery");
    assert.equal(fetchCalls.length, 0);
  });

  it("sends recovery alert on down -> healthy", async () => {
    globalThis.fetch = async (url, init) => {
      fetchCalls.push({ url: String(url), init });
      if (String(url) === BASE_ENV.DIRECT_CHECK_URL) {
        return new Response(null, { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    const res = await worker.fetch(
      makeRequest("/", {
        body: {
          alert_type: "tunnel_health_event",
          text: "Your tunnel my-tunnel changed status from Down to Healthy.",
          data: {
            tunnel_id: BASE_ENV.TUNNEL_ID,
            tunnel_name: "my-tunnel",
            new_status: "healthy",
            previous_status: "down",
          },
        },
      }),
      BASE_ENV,
      {},
    );

    assert.equal(res.status, 200);
    const tgBody = JSON.parse(fetchCalls[1].init.body);
    assert.match(tgBody.text, /Связь с домом восстановилась/);
    assert.match(tgBody.text, /HTTP 200/);
  });

  it("ignores alerts from other tunnels", async () => {
    globalThis.fetch = async (url) => {
      fetchCalls.push(String(url));
      return new Response("ok");
    };

    const res = await worker.fetch(
      makeRequest("/", {
        body: {
          alert_type: "tunnel_health_event",
          data: {
            tunnel_id: "00000000-0000-0000-0000-000000000002",
            tunnel_name: "other-tunnel",
            new_status: "down",
          },
        },
      }),
      BASE_ENV,
      {},
    );

    assert.equal(res.status, 200);
    assert.equal((await res.json()).ignored, "other_tunnel");
    assert.equal(fetchCalls.length, 0);
  });

  it("POST /check probes direct URL without calling Telegram", async () => {
    globalThis.fetch = async (url, init) => {
      fetchCalls.push({ url: String(url), init });
      return new Response(null, { status: 200 });
    };

    const res = await worker.fetch(makeRequest("/check"), BASE_ENV, {});
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.direct.ok, true);
    assert.equal(data.direct.status, 200);
    assert.equal(fetchCalls.length, 1);
    assert.equal(fetchCalls[0].url, BASE_ENV.DIRECT_CHECK_URL);
    assert.equal(fetchCalls[0].init.method, "HEAD");
  });
});
