const TYPE = "application/oblivious-dns-message";

const reply = (status, body = null) =>
  new Response(body, { status, headers: { "content-type": TYPE, "cache-control": "no-store" } });

export async function POST(request) {
  const targets = (process.env.TARGETS || "").split(",").map(s => s.trim()).filter(Boolean);
  const url = new URL(request.url);
  const host = url.searchParams.get("targethost");
  const path = url.searchParams.get("targetpath");

  if (request.headers.get("content-type") !== TYPE) return reply(400);
  if (!targets.includes(host) || !path?.startsWith("/")) return reply(403);

  try {
    const body = await request.arrayBuffer();
    if (body.byteLength > 8192) return reply(413);
    const r = await fetch(`https://${host}${path}`, {
      method: "POST",
      headers: { "content-type": TYPE, accept: TYPE },
      body,
      redirect: "manual",
      signal: AbortSignal.timeout(5000),
    });
    if (r.status === 401) return reply(401);
    if (r.status !== 200) return reply(502);
    return reply(200, r.body);
  } catch {
    return reply(502);
  }
}
