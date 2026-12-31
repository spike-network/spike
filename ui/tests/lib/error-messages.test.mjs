import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { rolldown } from "rolldown";
import { normalizeBaseUrl } from "../../lib/connection.ts";
import { translateError, translateErrorCode } from "../../lib/error-messages.ts";

const bundle = await rolldown({
  input: new URL("../../lib/spike-api.ts", import.meta.url).pathname,
  platform: "node",
});
const { output } = await bundle.generate({ format: "esm" });
await bundle.close();
const { apiFetch, SpikeClientError, routeExplainRequest, dnsQueryRequest } = await import(
  `data:text/javascript;base64,${Buffer.from(output[0].code).toString("base64")}`
);
const config = { baseUrl: "https://example.test", secret: "mock-secret" };

test("all documented stable codes have a Chinese fallback without arguments", async () => {
  const docs = await readFile(
    new URL("../../../docs/reference/error-codes.md", import.meta.url),
    "utf8",
  );
  const catalog = docs.split("## Catalog")[1];
  const codes = Array.from(catalog.matchAll(/^\| `([a-z_.]+)` \|/gmu), ([, code]) => code);
  assert.ok(codes.includes("net.timeout"));
  for (const code of codes) assert.match(translateErrorCode(code), /\p{Script=Han}/u, code);
  for (const code of ["constructor", "__proto__", "unknown.code", undefined]) {
    assert.equal(translateErrorCode(code), undefined);
    if (code) assert.equal(translateError(code), undefined);
  }
});

test("request errors preserve the English message and use the code and arguments for translation", async (t) => {
  const payload = {
    error: "mock-error",
    code: "profile.group_member_unavailable",
    args: { group: "Direct", member: "Refresh", unused: "mock-secret" },
  };
  t.mock.method(globalThis, "fetch", async () => Response.json(payload, { status: 400 }));
  await assert.rejects(apiFetch(config, "/spike/reload"), (error) => {
    assert.ok(error instanceof SpikeClientError);
    assert.equal(error.message, payload.error);
    assert.equal(error.status, 400);
    assert.equal(
      translateErrorCode(error.code, error.args),
      "策略组引用了不可用的策略（策略组：Direct，成员：Refresh）",
    );
    return true;
  });
  payload.code = "future.code";
  await assert.rejects(apiFetch(config, "/spike/reload"), (error) => {
    assert.equal(translateErrorCode(error.code, error.args) ?? error.message, payload.error);
    return true;
  });
});

test("arguments stay bounded, plain and specific to the selected error code", () => {
  assert.equal(
    translateErrorCode("profile.include_cycle", { line: "12" }),
    "文件存在循环引用（行号：12）",
  );
  for (const arg of [
    "token=mock-secret",
    "https://example.test/mock-secret",
    "x".repeat(129),
    {},
    12,
  ]) {
    assert.equal(translateErrorCode("profile.proxy_invalid", { proxy: arg }), "代理配置无效");
  }
  assert.equal(
    translateErrorCode("provider_refresh.incomplete", { count: "mock-secret" }),
    "部分外部资源未更新",
  );
});

test("connection, timeout, HTTP and refresh tracking errors have local messages", async (t) => {
  let mock;
  t.mock.method(globalThis, "fetch", async () => {
    if (mock instanceof Error) throw mock;
    return mock;
  });
  for (const [failure, expected] of [
    [new Error("mock-secret"), /CORS/u],
    [new DOMException("mock-secret", "TimeoutError"), /超时/u],
    [new Response("mock-secret", { status: 401 }), /密钥/u],
    [new Response("mock-secret", { status: 502 }), /控制 API 返回 HTTP 502/u],
  ]) {
    mock = failure;
    await assert.rejects(apiFetch(config, "/spike/status"), (error) => {
      const translated = translateError(error.message);
      assert.match(translated, expected);
      assert.doesNotMatch(translated, /mock-secret/u);
      return true;
    });
  }
  for (const text of [
    "spike rejected the connection secret (HTTP 401)",
    "Core restarted before the refresh outcome was known. Check provider status.",
    "Core returned a refresh task without process identity.",
  ])
    assert.match(translateError(text), /\p{Script=Han}/u);
});

test("API URL and diagnostic errors identify the field without echoing invalid values", () => {
  const route = { host: "example.test", protocol: "TCP", port: 443 };
  for (const [action, expected] of [
    [() => normalizeBaseUrl("mock-secret"), /有效的 API 地址/u],
    [() => normalizeBaseUrl("https://example.test/?token=mock-secret"), /查询参数/u],
    [() => routeExplainRequest({ ...route, source_ip: "mock-secret" }), /来源 IP.*IPv6/u],
    [() => routeExplainRequest({ ...route, destination_ip: "mock-secret" }), /目标 IP.*IPv6/u],
    [() => routeExplainRequest({ ...route, in_port: 65536 }), /入站端口.*65535/u],
    [() => routeExplainRequest({ ...route, source_port: 0 }), /来源端口.*65535/u],
    [() => routeExplainRequest({ ...route, protocol: "" }), /协议.*16/u],
    [() => dnsQueryRequest({ name: "example.test/mock-secret" }), /域名.*无效字符/u],
    [() => dnsQueryRequest({ name: "example.test", qtype: "mock-secret" }), /记录类型.*AAAA/u],
  ]) {
    assert.throws(action, (error) => {
      const translated = translateError(error.message);
      assert.match(translated, expected);
      assert.doesNotMatch(translated, /mock-secret/u);
      return true;
    });
  }
});
