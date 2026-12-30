const TYPE = "application/oblivious-dns-message";
const MAX_QUERY = 8192;
const MAX_ANSWER = 70000;
const TIMEOUT_MS = 4000;
// Any public hostname. No IP addresses, ports or local names.
const HOST = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9-]{2,59})$/;
const LOCAL = /\.(local|localhost|internal|lan|home|arpa)$/;

const reply = (status, body = null) =>
  new Response(body, {
    status,
    headers: {
      "content-type": TYPE,
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    },
  });

// Read a body, stopping as soon as it exceeds the limit. Returns null if too large.
async function readLimited(message, limit) {
  if (Number(message.headers.get("content-length") || 0) > limit) return null;
  const chunks = [];
  let size = 0;
  for await (const chunk of message.body ?? []) {
    size += chunk.byteLength;
    if (size > limit) return null;
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

export async function POST(request) {
  const url = new URL(request.url);
  const host = (url.searchParams.get("targethost") || "").toLowerCase();
  const path = url.searchParams.get("targetpath") || "";

  if (request.headers.get("content-type") !== TYPE) return reply(415);
  if (!HOST.test(host) || LOCAL.test(host) || host === url.hostname || !/^\/dns-query(\/[A-Za-z0-9._~-]+)?$/.test(path)) return reply(403);

  let query;
  try {
    query = await readLimited(request, MAX_QUERY);
  } catch {
    return reply(400);
  }
  if (query === null) return reply(413);
  if (query.length === 0) return reply(400);

  try {
    const r = await fetch(`https://${host}${path}`, {
      method: "POST",
      headers: { "content-type": TYPE, accept: TYPE },
      body: query,
      redirect: "manual",
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    // 401 tells the client to fetch the target's new key.
    if (r.status === 200 && r.headers.get("content-type") === TYPE) {
      const answer = await readLimited(r, MAX_ANSWER);
      return answer?.length ? reply(200, answer) : reply(502);
    }
    await r.body?.cancel();
    return reply(r.status === 401 ? 401 : 502);
  } catch (error) {
    return reply(error?.name === "TimeoutError" ? 504 : 502);
  }
}
