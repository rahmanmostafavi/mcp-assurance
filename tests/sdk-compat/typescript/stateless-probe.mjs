import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn } from "node:child_process";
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

// Exercise MCP Assurance's production HTTP probe against the real TypeScript SDK
// handler over a loopback HTTP bridge. The probe's DNS/HTTPS authorization layer is
// replaced only by the existing test adapter; request construction and response
// validation remain production code.
const httpServer = createServer(async (incoming, outgoing) => {
  try {
    const chunks = [];
    for await (const chunk of incoming) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    const request = new Request(new URL(incoming.url ?? "/", "http://127.0.0.1"), {
      method: incoming.method,
      headers: incoming.headers,
      body: body.length ? body : undefined,
    });
    const response = await handler.fetch(request);
    outgoing.writeHead(response.status, Object.fromEntries(response.headers.entries()));
    outgoing.end(Buffer.from(await response.arrayBuffer()));
  } catch (error) {
    outgoing.writeHead(500, { "content-type": "text/plain" });
    outgoing.end(String(error));
  }
});

await new Promise((resolve, reject) => {
  httpServer.once("error", reject);
  httpServer.listen(0, "127.0.0.1", resolve);
});

try {
  const address = httpServer.address();
  assert.ok(address && typeof address === "object");
  const probe = spawn("uv", [
    "run",
    "python",
    "../probe_against_local_server.py",
    String(address.port),
    serverName,
    "/mcp",
  ]);
  let stdout = "";
  let stderr = "";
  probe.stdout.setEncoding("utf8").on("data", (chunk) => (stdout += chunk));
  probe.stderr.setEncoding("utf8").on("data", (chunk) => (stderr += chunk));
  const exitCode = await new Promise((resolve, reject) => {
    probe.once("error", reject);
    probe.once("close", resolve);
  });
  assert.equal(
    exitCode,
    0,
    `Python read-only probe failed.\\nstdout:\\n${stdout}\\nstderr:\\n${stderr}`,
  );
  process.stdout.write(stdout);
} finally {
  await new Promise((resolve, reject) => {
    httpServer.close((error) => (error ? reject(error) : resolve()));
  });
}

process.stdout.write(
  "TypeScript MCP SDK 2.5.0 stateless server/discover + tools/list compatibility: PASS\n",
);
