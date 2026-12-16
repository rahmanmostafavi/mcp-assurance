package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const protocolVersion = "2026-07-28"

type requestEnvelope struct {
	JSONRPC string         `json:"jsonrpc"`
	ID      int            `json:"id"`
	Method  string         `json:"method"`
	Params  map[string]any `json:"params"`
}

type responseEnvelope struct {
	JSONRPC string         `json:"jsonrpc"`
	ID      int            `json:"id"`
	Result  map[string]any `json:"result"`
	Error   map[string]any `json:"error"`
}

func main() {
	var toolCalls atomic.Int32
	server := mcp.NewServer(
		&mcp.Implementation{
			Name:    "mcp-assurance-go-compatibility-fixture",
			Version: "1.0.0",
		},
		nil,
	)
	mcp.AddTool(server, &mcp.Tool{Name: "status"}, func(
		context.Context,
		*mcp.CallToolRequest,
		struct{},
	) (*mcp.CallToolResult, any, error) {
		toolCalls.Add(1)
		return &mcp.CallToolResult{}, nil, nil
	})

	handler := mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true},
	)
	var observed []requestEnvelope
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "could not read request", http.StatusBadRequest)
			return
		}
		var request requestEnvelope
		if err := json.Unmarshal(body, &request); err != nil {
			http.Error(w, "invalid JSON request", http.StatusBadRequest)
			return
		}
		observed = append(observed, request)
		r.Body = io.NopCloser(bytes.NewReader(body))
		handler.ServeHTTP(w, r)
	})
	httpServer := httptest.NewServer(wrapped)
	defer httpServer.Close()

	meta := map[string]any{
		"io.modelcontextprotocol/protocolVersion": protocolVersion,
		"io.modelcontextprotocol/clientInfo": map[string]any{
			"name": "MCP Assurance",
			"version": "0.1.0",
		},
		"io.modelcontextprotocol/clientCapabilities": map[string]any{},
	}

	post := func(method string, id int) responseEnvelope {
		body, err := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id": id,
			"method": method,
			"params": map[string]any{"_meta": meta},
		})
		must(err)
		request, err := http.NewRequest(http.MethodPost, httpServer.URL, bytes.NewReader(body))
		must(err)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Accept", "application/json, text/event-stream")
		request.Header.Set("MCP-Protocol-Version", protocolVersion)
		request.Header.Set("Mcp-Method", method)
		response, err := httpServer.Client().Do(request)
		must(err)
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			raw, _ := io.ReadAll(response.Body)
			panic(fmt.Sprintf("%s returned HTTP %d: %s", method, response.StatusCode, raw))
		}
		if response.Header.Get("Mcp-Session-Id") != "" {
			panic("stateless response unexpectedly assigned a session ID")
		}
		var message responseEnvelope
		must(json.NewDecoder(response.Body).Decode(&message))
		if message.JSONRPC != "2.0" || message.ID != id || message.Error != nil {
			panic(fmt.Sprintf("%s returned an invalid JSON-RPC response: %#v", method, message))
		}
		return message
	}

	discovery := post("server/discover", 1).Result
	versions, ok := discovery["supportedVersions"].([]any)
	if !ok || !contains(versions, protocolVersion) {
		panic("server/discover did not advertise 2026-07-28")
	}
	capabilities, ok := discovery["capabilities"].(map[string]any)
	if !ok {
		panic("server/discover omitted capabilities")
	}
	if _, ok := capabilities["tools"].(map[string]any); !ok {
		panic("server/discover omitted the tools capability")
	}
	if discovery["resultType"] != "complete" || !validCacheHints(discovery) {
		panic("server/discover returned invalid result or cache metadata")
	}
	serverMeta, ok := discovery["_meta"].(map[string]any)
	if !ok {
		panic("server/discover omitted response metadata")
	}
	serverInfo, ok := serverMeta["io.modelcontextprotocol/serverInfo"].(map[string]any)
	if !ok || serverInfo["name"] != "mcp-assurance-go-compatibility-fixture" || serverInfo["version"] != "1.0.0" {
		panic("server/discover returned invalid server identity metadata")
	}

	listing := post("tools/list", 2).Result
	if listing["resultType"] != "complete" || !validCacheHints(listing) {
		panic("tools/list returned invalid result or cache metadata")
	}
	tools, ok := listing["tools"].([]any)
	if !ok || len(tools) != 1 {
		panic("tools/list did not return exactly one tool")
	}
	tool, ok := tools[0].(map[string]any)
	if !ok || tool["name"] != "status" {
		panic("tools/list returned an unexpected tool descriptor")
	}
	if len(observed) != 2 || observed[0].Method != "server/discover" || observed[1].Method != "tools/list" {
		panic("unexpected methods were sent to the Go SDK server")
	}
	if toolCalls.Load() != 0 {
		panic("read-only compatibility probe invoked a tool")
	}
	serverURL, err := url.Parse(httpServer.URL)
	must(err)
	port, err := strconv.Atoi(serverURL.Port())
	must(err)
	repositoryRoot, err := filepath.Abs("../../..")
	must(err)
	probe := exec.Command(
		"uv",
		"run",
		"--no-sync",
		"python",
		"tests/sdk-compat/probe_against_local_server.py",
		strconv.Itoa(port),
		"mcp-assurance-go-compatibility-fixture",
		"/",
	)
	probe.Dir = repositoryRoot
	output, err := probe.CombinedOutput()
	if err != nil {
		panic(fmt.Sprintf("Python live probe failed: %v: %s", err, output))
	}
	fmt.Print(string(output))
	if toolCalls.Load() != 0 {
		panic("Python read-only probe invoked a Go SDK tool")
	}
	fmt.Println("Go MCP SDK 1.9.1 stateless server/discover + tools/list compatibility: PASS")
}

func validCacheHints(result map[string]any) bool {
	ttl, ok := result["ttlMs"].(float64)
	if !ok || ttl < 0 {
		return false
	}
	scope, ok := result["cacheScope"].(string)
	return ok && (scope == "public" || scope == "private")
}

func contains(values []any, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
