import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { serve } from "@hono/node-server";
import { createMcpHonoApp } from "@modelcontextprotocol/hono";
import { resolve } from "node:path";
import { createMcpHandler, McpServer } from "@modelcontextprotocol/server";
import * as z from "zod/v4";

const serverName = "mcp-assurance-typescript-compatibility-fixture";
const serverVersion = "1.0.0";

function buildServer() {
  const server = new McpServer({ name: serverName, version: serverVersion });
  server.registerTool(
    "status",
    {
      description: "Read-only compatibility fixture",
      inputSchema: z.object({}),
    },
    async () => ({ content: [{ type: "text", text: "ok" }] }),
  );
  return server;
}

const handler = createMcpHandler(buildServer);
const protocolVersion = "2026-07-28";
const requestMeta = {
  "io.modelcontextprotocol/protocolVersion": protocolVersion,
  "io.modelcontextprotocol/clientInfo": {
    name: "MCP Assurance",
    version: "0.1.0",
  },
  "io.modelcontextprotocol/clientCapabilities": {},
};

async function post(method, id) {
  const response = await handler.fetch(
    new Request("http://localhost/mcp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        "MCP-Protocol-Version": protocolVersion,
        "Mcp-Method": method,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id,
        method,
        params: { _meta: requestMeta },
      }),
    }),
  );

  assert.equal(response.status, 200, `${method} returned HTTP ${response.status}`);
  assert.ok((response.headers.get("content-type") ?? "").includes("application/json"));
  assert.equal(response.headers.get("mcp-session-id"), null);
  const message = await response.json();
  assert.equal(message.jsonrpc, "2.0");
  assert.equal(message.id, id);
  assert.equal(message.error, undefined);
  return message.result;
}

const discovery = await post("server/discover", 1);
assert.ok(discovery.supportedVersions.includes(protocolVersion));
assert.equal(typeof discovery.capabilities, "object");
assert.equal(typeof discovery.capabilities.tools, "object");
assert.equal(discovery.resultType, "complete");
assert.equal(typeof discovery.ttlMs, "number");
assert.ok(discovery.ttlMs >= 0);
assert.ok(["public", "private"].includes(discovery.cacheScope));
assert.deepEqual(discovery._meta["io.modelcontextprotocol/serverInfo"], {
  name: serverName,
  version: serverVersion,
});

const app = createMcpHonoApp();
app.all("/mcp", async (context) => {
  process.stderr.write(`TS fixture received ${context.req.method} ${context.req.url} host=${context.req.header("host")}\\n`);
  const response = await handler.fetch(context.req.raw);
  process.stderr.write(`TS fixture responded ${response.status} ${response.headers.get("content-type")}\\n`);
  return response;
});
const httpServer = serve({ fetch: app.fetch, port: 0, hostname: "127.0.0.1" });

await new Promise((resolveListen) => httpServer.listen(0, "127.0.0.1", resolveListen));
try {
  const port = httpServer.address().port;
  process.stderr.write(`TS fixture listening on ${JSON.stringify(httpServer.address())}\\n`);
  const repositoryRoot = resolve(process.cwd(), "../../..");
  const probe = spawnSync(
    "uv",
    [
      "run",
      "--no-sync",
      "python",
      "tests/sdk-compat/probe_against_local_server.py",
      String(port),
      serverName,
      "/mcp",
    ],
    { cwd: repositoryRoot, encoding: "utf8" },
  );
  if (probe.error || probe.status !== 0) {
    throw new Error(`Python live probe failed: ${probe.stdout ?? ""} ${probe.stderr ?? ""}`, {
      cause: probe.error,
    });
  }
  process.stdout.write(probe.stdout);
} finally {
  await new Promise((resolveClose, rejectClose) =>
    httpServer.close((error) => (error ? rejectClose(error) : resolveClose())),
  );
}

const listing = await post("tools/list", 2);
assert.equal(listing.resultType, "complete");
assert.equal(typeof listing.ttlMs, "number");
assert.ok(listing.ttlMs >= 0);
assert.ok(["public", "private"].includes(listing.cacheScope));
assert.deepEqual(
  listing.tools.map((tool) => tool.name),
  ["status"],
);
assert.equal(typeof listing.tools[0].inputSchema, "object");

process.stdout.write(
  "TypeScript MCP SDK 2.5.0 stateless server/discover + tools/list compatibility: PASS\\n",
);
