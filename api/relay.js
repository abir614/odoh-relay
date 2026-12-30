// Universal ODoH relay by Abir
import dns from "node:dns";
import net from "node:net";
import { domainToASCII } from "node:url";
import { Agent, fetch } from "undici";

const TYPE = "application/oblivious-dns-message";

const MAX_QUERY = 8 * 1024;
const MAX_ANSWER = 70 * 1024;
const UPSTREAM_TIMEOUT_MS = 4000;
const MAX_ORIGINS = 128;
const MAX_TRACKED_IPS = 10000;

// --------------------------------------------------
// Configuration
// --------------------------------------------------

function positiveInt(name, fallback, maximum = Number.MAX_SAFE_INTEGER) {
  const raw = process.env[name];

  if (raw === undefined || raw.trim() === "") {
    return fallback;
  }

  const value = Number(raw);

  if (
    !Number.isSafeInteger(value) ||
    value < 1 ||
    value > maximum
  ) {
    throw new Error(
      `${name} must be an integer between 1 and ${maximum}`
    );
  }

  return value;
}

const MAX_ACTIVE_REQUESTS = positiveInt(
  "MAX_ACTIVE_REQUESTS",
  64,
  10000
);

const RATE_PER_SEC = positiveInt(
  "RATE_LIMIT_PER_SEC",
  50,
  100000
);

const RATE_BURST = positiveInt(
  "RATE_LIMIT_BURST",
  200,
  100000
);

const TRUSTED_CLIENT_IP_HEADER = (
  process.env.RELAY_CLIENT_IP_HEADER || "x-real-ip"
).trim().toLowerCase();

if (
  TRUSTED_CLIENT_IP_HEADER &&
  !/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(TRUSTED_CLIENT_IP_HEADER)
) {
  throw new Error("Invalid RELAY_CLIENT_IP_HEADER");
}

// --------------------------------------------------
// Hostname validation
// --------------------------------------------------

const LOCAL_SUFFIXES = [
  "localhost",
  "local",
  "internal",
  "lan",
  "home",
  "test",
  "invalid",
  "example",
  "arpa",
];

function normalizeHostname(input) {
  if (
    typeof input !== "string" ||
    !input ||
    input.length > 1024
  ) {
    throw new Error("Invalid hostname");
  }

  const hostname = domainToASCII(input.trim()).toLowerCase();

  if (
    !hostname ||
    hostname.length > 253 ||
    hostname.endsWith(".") ||
    net.isIP(hostname)
  ) {
    throw new Error("Invalid hostname");
  }

  // Reject alternative numeric IP representations.
  // Examples: 127.1, 0x7f000001, 0177.0.0.1.
  let parsedHost;

  try {
    parsedHost = new URL(`https://${hostname}/`)
      .hostname.toLowerCase();
  } catch {
    throw new Error("Invalid hostname");
  }

  if (
    parsedHost !== hostname ||
    net.isIP(parsedHost)
  ) {
    throw new Error("IP literals are not allowed");
  }

  const labels = hostname.split(".");

  if (
    labels.length < 2 ||
    labels.some((label) =>
      label.length < 1 ||
      label.length > 63 ||
      !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
    )
  ) {
    throw new Error("Invalid hostname format");
  }

  if (
    LOCAL_SUFFIXES.some(
      (suffix) =>
        hostname === suffix ||
        hostname.endsWith(`.${suffix}`)
    )
  ) {
    throw new Error("Local hostname is not allowed");
  }

  return hostname;
}

function parseHostSet(name) {
  const result = new Set();

  for (const item of (process.env[name] || "").split(",")) {
    if (!item.trim()) continue;

    try {
      result.add(normalizeHostname(item));
    } catch {
      throw new Error(
        `Invalid hostname in ${name}: ${item.trim()}`
      );
    }
  }

  return result;
}

const SELF_HOSTS = parseHostSet("RELAY_SELF_HOSTS");

// --------------------------------------------------
// Destination IP protection
// --------------------------------------------------

const ipv4Blocked = new net.BlockList();

const IPV4_BLOCKED_RANGES = [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.88.99.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],

  // Azure platform virtual IP.
  ["168.63.129.16", 32],
];

for (const [address, prefix] of IPV4_BLOCKED_RANGES) {
  ipv4Blocked.addSubnet(address, prefix, "ipv4");
}

// IPv6: permit global-unicast space only.
const ipv6Global = new net.BlockList();
ipv6Global.addSubnet("2000::", 3, "ipv6");

const ipv6Blocked = new net.BlockList();

const IPV6_BLOCKED_RANGES = [
  ["2001::", 23],
  ["2001:db8::", 32],
  ["2002::", 16],
  ["3fff::", 20],
];

for (const [address, prefix] of IPV6_BLOCKED_RANGES) {
  ipv6Blocked.addSubnet(address, prefix, "ipv6");
}

// Optional operator-defined blocked networks.
// Useful for preventing access to your own public infrastructure.
const operatorBlocked = new net.BlockList();

function parseBlockedCidrs(raw) {
  for (
    const entry of (raw || "")
      .split(",")
      .map((value) => value.trim())
      .filter(Boolean)
  ) {
    const match = /^(.+)\/(\d{1,3})$/.exec(entry);

    if (!match) {
      throw new Error(
        `Invalid RELAY_BLOCKED_CIDRS entry: ${entry}`
      );
    }

    const address = match[1];
    const family = net.isIP(address);
    const prefix = Number(match[2]);

    if (
      !family ||
      prefix < 0 ||
      prefix > (family === 4 ? 32 : 128)
    ) {
      throw new Error(
        `Invalid RELAY_BLOCKED_CIDRS entry: ${entry}`
      );
    }

    operatorBlocked.addSubnet(
      address,
      prefix,
      family === 4 ? "ipv4" : "ipv6"
    );
  }
}

parseBlockedCidrs(process.env.RELAY_BLOCKED_CIDRS);

function isPublicIP(address) {
  const family = net.isIP(address);

  if (family === 4) {
    // Globally reachable anycast exceptions inside 192.0.0.0/24.
    if (
      address === "192.0.0.9" ||
      address === "192.0.0.10"
    ) {
      return !operatorBlocked.check(address, "ipv4");
    }

    return (
      !ipv4Blocked.check(address, "ipv4") &&
      !operatorBlocked.check(address, "ipv4")
    );
  }

  if (family === 6) {
    return (
      ipv6Global.check(address, "ipv6") &&
      !ipv6Blocked.check(address, "ipv6") &&
      !operatorBlocked.check(address, "ipv6")
    );
  }

  return false;
}

// --------------------------------------------------
// DNS lookup with SSRF protection
// --------------------------------------------------

function safeLookup(hostname, options, callback) {
  const opts =
    typeof options === "number"
      ? { family: options }
      : options || {};

  dns.lookup(
    hostname,
    {
      ...opts,
      all: true,
      verbatim: true,
    },
    (error, addresses) => {
      if (error) {
        return callback(error);
      }

      if (
        !Array.isArray(addresses) ||
        addresses.length === 0
      ) {
        return callback(
          new Error("DNS returned no addresses")
        );
      }

      // Reject mixed public/private DNS answers entirely.
      if (
        addresses.some(
          (item) => !isPublicIP(item.address)
        )
      ) {
        const blocked = new Error(
          "Destination resolved to a disallowed IP"
        );

        blocked.code = "ERR_BLOCKED_ADDRESS";

        return callback(blocked);
      }

      if (opts.all) {
        return callback(null, addresses);
      }

      return callback(
        null,
        addresses[0].address,
        addresses[0].family
      );
    }
  );
}

// --------------------------------------------------
// Undici connection management
// Requires Undici 7.16+
// --------------------------------------------------

const dispatcher = new Agent({
  connections: 1,
  pipelining: 1,

  // Prevent unlimited origin-pool creation.
  maxOrigins: MAX_ORIGINS,

  keepAliveTimeout: 5000,
  keepAliveMaxTimeout: 15000,

  headersTimeout: UPSTREAM_TIMEOUT_MS,
  bodyTimeout: UPSTREAM_TIMEOUT_MS,

  connect: {
    timeout: UPSTREAM_TIMEOUT_MS,
    lookup: safeLookup,
  },
});

// --------------------------------------------------
// Client IP normalization
// --------------------------------------------------

function cleanIP(raw) {
  if (typeof raw !== "string") {
    return null;
  }

  let ip = raw.trim();

  if (ip.startsWith("[") && ip.includes("]")) {
    ip = ip.slice(1, ip.indexOf("]"));
  }

  ip = ip.split("%")[0];

  // Normalize dotted IPv4-mapped IPv6 addresses.
  if (ip.toLowerCase().startsWith("::ffff:")) {
    const mapped = ip.slice(7);

    if (net.isIPv4(mapped)) {
      ip = mapped;
    }
  }

  return net.isIP(ip) ? ip : null;
}

function rateKey(raw) {
  const ip = cleanIP(raw);

  if (!ip) return "unknown";

  if (net.isIPv4(ip)) {
    return `4:${ip}`;
  }

  const canonical = new URL(`http://[${ip}]/`)
    .hostname.slice(1, -1);

  const [leftText, rightText] = canonical.split("::");

  const left = leftText
    ? leftText.split(":")
    : [];

  const right =
    rightText === undefined || rightText === ""
      ? []
      : rightText.split(":");

  const zeros =
    rightText === undefined
      ? []
      : Array(8 - left.length - right.length).fill("0");

  const words = [...left, ...zeros, ...right];

  // Normalize IPv4-mapped IPv6 into the IPv4 bucket.
  if (
    words.length === 8 &&
    words.slice(0, 5).every(
      (word) => parseInt(word || "0", 16) === 0
    ) &&
    parseInt(words[5], 16) === 0xffff
  ) {
    const a = parseInt(words[6], 16);
    const b = parseInt(words[7], 16);

    return `4:${a >> 8}.${a & 255}.${b >> 8}.${b & 255}`;
  }

  // Group IPv6 clients by /64.
  return `6:${words.slice(0, 4).join(":")}::/64`;
}

function getClientKey(req) {
  if (TRUSTED_CLIENT_IP_HEADER) {
    const headerValue =
      req.headers[TRUSTED_CLIENT_IP_HEADER];

    // Trust only a single IP supplied by a trusted proxy.
    if (
      typeof headerValue === "string" &&
      !headerValue.includes(",")
    ) {
      const key = rateKey(headerValue);

      if (key !== "unknown") {
        return key;
      }
    }
  }

  // Vercel supplies x-real-ip from its trusted ingress. The socket address
  // may identify an internal proxy rather than the original visitor.
  const vercelIP = req.headers["x-real-ip"];
  const vercelKey = typeof vercelIP === "string" ? rateKey(vercelIP) : "unknown";

  if (vercelKey !== "unknown") return vercelKey;

  return rateKey(req.socket?.remoteAddress);
}

// --------------------------------------------------
// Token bucket rate limiter
// --------------------------------------------------

const buckets = new Map();

let warnedUnknownIP = false;

function takeToken(key, now = performance.now()) {
  const previous = buckets.get(key);

  const tokens = previous
    ? Math.min(
        RATE_BURST,
        previous.tokens +
          ((now - previous.at) / 1000) * RATE_PER_SEC
      )
    : RATE_BURST;

  const allowed = tokens >= 1;

  buckets.delete(key);

  buckets.set(key, {
    tokens: allowed ? tokens - 1 : tokens,
    at: now,
  });

  // Bound memory usage.
  if (buckets.size > MAX_TRACKED_IPS) {
    buckets.delete(buckets.keys().next().value);
  }

  return allowed;
}

// --------------------------------------------------
// Target path validation
// --------------------------------------------------

function validateTargetPath(path) {
  if (
    typeof path !== "string" ||
    path.length > 512 ||
    !/^\/dns-query(?:\/[A-Za-z0-9_-]{1,128})?$/.test(path)
  ) {
    throw new Error("Invalid target path");
  }

  return path;
}

// --------------------------------------------------
// Target extraction
//
// Supported:
// /<hostname>/dns-query
// /<hostname>/dns-query/<suffix>
//
// OR:
// /?targethost=example.com&targetpath=/dns-query
// --------------------------------------------------

function extractTarget(rawRequestTarget) {
  if (
    typeof rawRequestTarget !== "string" ||
    rawRequestTarget.length > 2048 ||
    !rawRequestTarget.startsWith("/") ||
    rawRequestTarget.startsWith("//")
  ) {
    throw new Error("Invalid request target");
  }

  const queryIndex = rawRequestTarget.indexOf("?");

  const rawPath =
    queryIndex === -1
      ? rawRequestTarget
      : rawRequestTarget.slice(0, queryIndex);

  const rawQuery =
    queryIndex === -1
      ? ""
      : rawRequestTarget.slice(queryIndex + 1);

  const params = new URLSearchParams(rawQuery);

  const hostValues = params.getAll("targethost");
  const pathValues = params.getAll("targetpath");

  let host;
  let path;

  if (hostValues.length || pathValues.length) {
    if (
      hostValues.length !== 1 ||
      pathValues.length !== 1
    ) {
      throw new Error("Invalid target parameters");
    }

    [host] = hostValues;
    [path] = pathValues;
  } else {
    const segments = rawPath.split("/");

    if (segments.length < 3 || !segments[1]) {
      throw new Error("Missing target");
    }

    host = decodeURIComponent(segments[1]);
    path = `/${segments.slice(2).join("/")}`;
  }

  return {
    host: normalizeHostname(host),
    path: validateTargetPath(path),
  };
}

// --------------------------------------------------
// Incoming Host header normalization
// --------------------------------------------------

function requestHost(req) {
  const value = req.headers.host;

  if (typeof value !== "string") {
    return null;
  }

  try {
    const parsed = new URL(`http://${value}`);

    const hostname = parsed.hostname
      .replace(/^\[|\]$/g, "")
      .replace(/\.$/, "")
      .toLowerCase();

    return net.isIP(hostname)
      ? hostname
      : domainToASCII(hostname).toLowerCase();
  } catch {
    return null;
  }
}

// --------------------------------------------------
// Bounded incoming request body reader
// --------------------------------------------------

function readIncomingBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;

    const cleanup = () => {
      req.off("data", onData);
      req.off("end", onEnd);
      req.off("aborted", onAborted);
      req.off("error", onError);
      req.off("close", onClose);
    };

    const finish = (error, value) => {
      if (settled) return;

      settled = true;
      cleanup();

      if (error) reject(error);
      else resolve(value);
    };

    const onData = (chunk) => {
      total += chunk.length;

      if (total > maxBytes) {
        finish(
          Object.assign(
            new Error("Payload too large"),
            { code: "ERR_BODY_TOO_LARGE" }
          )
        );

        req.resume();
        return;
      }

      chunks.push(chunk);
    };

    const onEnd = () => {
      finish(null, Buffer.concat(chunks, total));
    };

    const onAborted = () => {
      finish(new Error("Client aborted upload"));
    };

    const onError = (error) => {
      finish(error);
    };

    const onClose = () => {
      if (!req.complete) {
        finish(
          new Error("Client disconnected during upload")
        );
      }
    };

    req.on("data", onData);
    req.once("end", onEnd);
    req.once("aborted", onAborted);
    req.once("error", onError);
    req.once("close", onClose);
  });
}

// --------------------------------------------------
// Bounded upstream response body reader
// --------------------------------------------------

async function readWebBody(response, maxBytes) {
  const length = response.headers.get("content-length");

  if (length !== null) {
    if (!/^\d+$/.test(length)) {
      throw new Error("Invalid upstream Content-Length");
    }

    if (Number(length) > maxBytes) {
      throw new Error("Upstream response too large");
    }
  }

  if (!response.body) {
    return Buffer.alloc(0);
  }

  const reader = response.body.getReader();

  const chunks = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();

      if (done) break;

      total += value.byteLength;

      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new Error("Upstream response too large");
      }

      chunks.push(Buffer.from(value));
    }
  } finally {
    reader.releaseLock();
  }

  return Buffer.concat(chunks, total);
}

// --------------------------------------------------
// Response helpers
// --------------------------------------------------

function sendText(res, status, message, extraHeaders = {}) {
  if (res.destroyed || res.writableEnded) return;

  const body = Buffer.from(message, "utf8");

  res.writeHead(status, {
    "content-type": "text/plain; charset=utf-8",
    "content-length": String(body.length),
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    ...extraHeaders,
  });

  res.end(body);
}

function sendBuffer(
  res,
  status,
  body,
  contentType,
  extraHeaders = {}
) {
  if (res.destroyed || res.writableEnded) return;

  const headers = {
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    ...extraHeaders,
  };

  if (contentType) {
    headers["content-type"] = contentType;
  }

  if (status !== 204 && status !== 304) {
    headers["content-length"] = String(body.length);
  }

  res.writeHead(status, headers);

  res.end(
    status === 204 || status === 304
      ? undefined
      : body
  );
}

function mediaType(value) {
  return typeof value === "string"
    ? value.split(";", 1)[0].trim().toLowerCase()
    : "";
}

function findErrorCode(error) {
  let current = error;

  for (
    let i = 0;
    i < 8 && current;
    i++, current = current.cause
  ) {
    if (current.code) return current.code;

    if (current.name === "TimeoutError") {
      return "TIMEOUT";
    }
  }

  return null;
}

// --------------------------------------------------
// Main relay handler
// --------------------------------------------------

let activeRequests = 0;

async function handleRequest(req, res) {
  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      allow: "POST, OPTIONS",
      "cache-control": "no-store",
    });

    res.end();
    return;
  }

  if (req.method !== "POST") {
    sendText(res, 405, "Method not allowed", {
      allow: "POST, OPTIONS",
    });

    return;
  }

  // Client identification.
  const clientKey = getClientKey(req);

  if (clientKey === "unknown" && !warnedUnknownIP) {
    warnedUnknownIP = true;

    console.warn(
      "Client IP unavailable; unknown clients share one rate-limit bucket."
    );
  }

  // Rate limiting.
  if (!takeToken(clientKey)) {
    sendText(res, 429, "Too many requests", {
      "retry-after": "1",
    });

    return;
  }

  // Global process-level concurrency limit.
  if (activeRequests >= MAX_ACTIVE_REQUESTS) {
    sendText(res, 503, "Relay busy", {
      "retry-after": "1",
    });

    return;
  }

  activeRequests++;

  const clientAbort = new AbortController();

  const onResponseClose = () => {
    if (!res.writableEnded) {
      clientAbort.abort(
        new Error("Client disconnected")
      );
    }
  };

  res.once("close", onResponseClose);

  req.once("aborted", () => {
    clientAbort.abort(
      new Error("Client aborted")
    );
  });

  try {
    // Request content type.
    if (mediaType(req.headers["content-type"]) !== TYPE) {
      sendText(res, 415, "Unsupported content type");
      return;
    }

    // Validate declared request size.
    const contentLength = req.headers["content-length"];

    if (contentLength !== undefined) {
      if (!/^\d+$/.test(contentLength)) {
        sendText(res, 400, "Invalid Content-Length", {
          connection: "close",
        });

        req.resume();
        return;
      }

      if (Number(contentLength) > MAX_QUERY) {
        sendText(res, 413, "Request payload too large", {
          connection: "close",
        });

        req.resume();
        return;
      }
    }

    // Extract and validate target.
    let target;

    try {
      target = extractTarget(req.url);
    } catch {
      sendText(res, 400, "Invalid target");
      return;
    }

    const { host, path } = target;

    // Prevent obvious self-targeting.
    const incomingHost = requestHost(req);

    if (
      SELF_HOSTS.has(host) ||
      (incomingHost && incomingHost === host)
    ) {
      sendText(res, 403, "Relay self-targeting is not allowed");
      return;
    }

    // Read bounded request body.
    let body;

    try {
      body = await readIncomingBody(req, MAX_QUERY);
    } catch (error) {
      if (error.code === "ERR_BODY_TOO_LARGE") {
        sendText(res, 413, "Request payload too large", {
          connection: "close",
        });
      } else if (
        !res.destroyed &&
        !clientAbort.signal.aborted
      ) {
        sendText(res, 400, "Invalid or interrupted request body", {
          connection: "close",
        });
      }

      return;
    }

    if (body.length === 0) {
      sendText(res, 400, "Empty request body");
      return;
    }

    // Upstream timeout and client-disconnect cancellation.
    const signal = AbortSignal.any([
      clientAbort.signal,
      AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    ]);

    let upstream;

    try {
      upstream = await fetch(
        `https://${host}${path}`,
        {
          method: "POST",
          dispatcher,
          redirect: "manual",
          signal,

          headers: {
            "content-type": TYPE,
            accept: TYPE,
          },

          body,
        }
      );
    } catch (error) {
      if (
        clientAbort.signal.aborted ||
        res.destroyed
      ) {
        return;
      }

      const code = findErrorCode(error);

      if (code === "ERR_BLOCKED_ADDRESS") {
        sendText(res, 403, "Destination IP is not allowed");
      } else if (
        signal.aborted ||
        code === "TIMEOUT" ||
        /TIMEOUT$/.test(String(code || ""))
      ) {
        sendText(res, 504, "Upstream timeout");
      } else if (
        code === "MaxOriginsReachedError" ||
        /MaxOriginsReached/.test(error?.name || "")
      ) {
        sendText(res, 503, "Upstream connection capacity reached", {
          "retry-after": "1",
        });
      } else {
        sendText(res, 502, "Upstream connection failed");
      }

      return;
    }

    // Never follow target redirects.
    if (
      upstream.status >= 300 &&
      upstream.status < 400
    ) {
      await upstream.body?.cancel().catch(() => {});

      sendText(res, 502, "Upstream redirects are not allowed");
      return;
    }

    const upstreamType = mediaType(
      upstream.headers.get("content-type")
    );

    // Successful ODoH responses must use the ODoH media type.
    if (
      upstream.status >= 200 &&
      upstream.status < 300 &&
      upstreamType !== TYPE
    ) {
      await upstream.body?.cancel().catch(() => {});

      sendText(res, 502, "Invalid upstream content type");
      return;
    }

    // Read bounded upstream body.
    let answer;

    try {
      answer = await readWebBody(upstream, MAX_ANSWER);
    } catch {
      if (
        clientAbort.signal.aborted ||
        res.destroyed
      ) {
        return;
      }

      if (signal.aborted) {
        sendText(res, 504, "Upstream timeout");
      } else {
        sendText(res, 502, "Invalid or oversized upstream response");
      }

      return;
    }

    // An ODoH success response must contain an encrypted message.
    if (
      upstream.status >= 200 &&
      upstream.status < 300 &&
      answer.length === 0
    ) {
      sendText(res, 502, "Empty upstream response");
      return;
    }

    // Preserve target status and bounded response body.
    const responseType =
      upstreamType ||
      (
        upstream.status >= 200 &&
        upstream.status < 300
          ? TYPE
          : "text/plain; charset=utf-8"
      );

    sendBuffer(
      res,
      upstream.status,
      answer,
      responseType,
      {
        "proxy-status":
          `odoh-relay; received-status=${upstream.status}`,
      }
    );
  } finally {
    res.off("close", onResponseClose);
    activeRequests--;
  }
}

// --------------------------------------------------
// Vercel Node.js Function entry point
//
// File location: /api/relay.js
// --------------------------------------------------

export default function handler(req, res) {
  handleRequest(req, res).catch((error) => {
    console.error("Unhandled relay error:", error);

    if (!res.headersSent && !res.destroyed && !res.writableEnded) {
      sendText(res, 500, "Internal relay error");
    } else if (!res.destroyed && !res.writableEnded) {
      res.destroy();
    }
  });
}
