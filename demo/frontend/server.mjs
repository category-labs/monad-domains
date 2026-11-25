// Production server for the demo page: serves the Vite build and proxies /rpc, /rpc/domain
// and /api to the node and the operator service, so the browser only talks to this origin.
import { createReadStream, existsSync, statSync } from "node:fs";
import { createServer } from "node:http";
import { extname, join, normalize, resolve } from "node:path";
import { proxyTargets } from "./proxy.mjs";

const PORT = Number(process.env.PORT ?? 4173);
const DIST = resolve("dist");
const { rpc, domainRpc, operator } = proxyTargets(process.env);

const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".json": "application/json",
  ".woff2": "font/woff2",
};

function upstreamFor(url) {
  if (url.pathname === "/rpc/domain" || url.pathname.startsWith("/rpc/domain/")) {
    return `${domainRpc}${url.pathname.slice("/rpc/domain".length)}${url.search}`;
  }
  if (url.pathname === "/rpc" || url.pathname.startsWith("/rpc/")) {
    return `${rpc}${url.pathname.slice("/rpc".length)}${url.search}`;
  }
  if (url.pathname.startsWith("/api")) return `${operator}${url.pathname}${url.search}`;
  return null;
}

async function proxy(req, res, target) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const headers = { "content-type": req.headers["content-type"] ?? "application/json", accept: "application/json" };
  const forwarded = req.headers["x-forwarded-for"] ?? req.socket.remoteAddress;
  if (forwarded) headers["x-forwarded-for"] = String(forwarded);
  try {
    const upstream = await fetch(target, {
      method: req.method,
      headers,
      body: req.method === "GET" || req.method === "HEAD" ? undefined : Buffer.concat(chunks),
      signal: AbortSignal.timeout(60_000),
    });
    const body = Buffer.from(await upstream.arrayBuffer());
    res.writeHead(upstream.status, {
      "content-type": upstream.headers.get("content-type") ?? "application/json",
      "cache-control": "no-store",
    });
    res.end(body);
  } catch (error) {
    res.writeHead(502, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: `upstream unreachable: ${error instanceof Error ? error.message : String(error)}` }));
  }
}

function serveStatic(req, res, url) {
  let path = normalize(join(DIST, decodeURIComponent(url.pathname)));
  if (!path.startsWith(DIST)) {
    res.writeHead(403).end();
    return;
  }
  if (url.pathname === "/demo" || url.pathname === "/simple") {
    res.writeHead(301, { location: `${url.pathname}/${url.search}` }).end();
    return;
  }
  if (!existsSync(path) || statSync(path).isDirectory()) {
    // Each page falls back to its own index.html: / and /demo/... to the two-wallet demo,
    // /simple/... to the single-account walkthrough.
    path = url.pathname.startsWith("/demo/")
      ? join(DIST, "demo", "index.html")
      : url.pathname.startsWith("/simple/")
        ? join(DIST, "simple", "index.html")
        : join(DIST, "index.html");
  }
  const type = TYPES[extname(path)] ?? "application/octet-stream";
  const immutable = url.pathname.startsWith("/assets/");
  res.writeHead(200, { "content-type": type, "cache-control": immutable ? "public, max-age=31536000, immutable" : "no-cache" });
  createReadStream(path).pipe(res);
}

createServer((req, res) => {
  const url = new URL(req.url ?? "/", "http://localhost");
  if (url.pathname === "/healthz") {
    res.writeHead(200, { "content-type": "text/plain" }).end("ok");
    return;
  }
  const target = upstreamFor(url);
  if (target) return void proxy(req, res, target);
  if (req.method !== "GET" && req.method !== "HEAD") {
    res.writeHead(405).end();
    return;
  }
  serveStatic(req, res, url);
}).listen(PORT, () => {
  // No host: dual-stack (`::`), reachable over IPv4 and IPv6.
  console.log(`demo frontend on :${PORT} (rpc -> ${rpc}, domains -> ${domainRpc}, api -> ${operator})`);
});
