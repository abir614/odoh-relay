import test from "node:test";
import assert from "node:assert/strict";
import { POST } from "../api/relay.js";

const TYPE = "application/oblivious-dns-message";

const call = ({ host = "target.example", path = "/dns-query", type = TYPE, body = "q" } = {}) =>
  POST(new Request(`https://relay.example/api/relay?targethost=${host}&targetpath=${encodeURIComponent(path)}`,
    { method: "POST", headers: { "content-type": type }, body }));

const target = (status, type = TYPE, body = "a") => {
  globalThis.fetch = async () => new Response(body, { status, headers: { "content-type": type } });
};

test("relays an answer", async () => {
  target(200);
  const r = await call();
  assert.equal(r.status, 200);
  assert.equal(await r.text(), "a");
});

test("rejects bad requests", async () => {
  target(200);
  for (const host of ["127.0.0.1", "localhost", "router.lan", "a.example:8443", "relay.example"])
    assert.equal((await call({ host })).status, 403, host);
  assert.equal((await call({ host: "Any.Other.Example" })).status, 200);
  assert.equal((await call({ path: "/admin" })).status, 403);
  assert.equal((await call({ type: "text/plain" })).status, 415);
  assert.equal((await call({ body: "" })).status, 400);
  assert.equal((await call({ body: "x".repeat(8193) })).status, 413);
});

test("filters target responses", async () => {
  target(200, "text/html");
  assert.equal((await call()).status, 502);
  target(401);
  assert.equal((await call()).status, 401);
  target(500);
  assert.equal((await call()).status, 502);
  target(200, TYPE, "x".repeat(70001));
  assert.equal((await call()).status, 502);
});

test("reports a timeout", async () => {
  globalThis.fetch = async () => { throw new DOMException("t", "TimeoutError"); };
  assert.equal((await call()).status, 504);
});
