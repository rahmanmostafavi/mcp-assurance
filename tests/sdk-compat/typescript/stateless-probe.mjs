import assert from "node:assert/strict";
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

process.stdout.write(
  "TypeScript MCP SDK 2.5.0 stateless server/discover + tools/list compatibility: PASS\\n",
);
