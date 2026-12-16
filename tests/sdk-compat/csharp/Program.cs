using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using ModelContextProtocol.AspNetCore;
using ModelContextProtocol.Server;
using System.Diagnostics;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

const string protocolVersion = "2026-07-28";
const string serverName = "mcp-assurance-csharp-compatibility-fixture";
const string serverVersion = "1.0.0";

var builder = WebApplication.CreateBuilder();
builder.WebHost.UseUrls("http://127.0.0.1:0");
builder.Services.AddMcpServer(options =>
{
    options.ServerInfo = new ModelContextProtocol.Protocol.Implementation
    {
        Name = serverName,
        Version = serverVersion,
    };
})
.WithHttpTransport(options => options.SessionMode = HttpServerSessionMode.Stateless)
.WithTools<StatusTools>();

await using var app = builder.Build();
app.MapMcp();
await app.StartAsync();

try
{
    var server = app.Services.GetRequiredService<IServer>();
    var addresses = server.Features.Get<IServerAddressesFeature>()?.Addresses
        ?? throw new InvalidOperationException("Kestrel did not publish its listening address.");
    var address = addresses.Single(value => value.StartsWith("http://127.0.0.1:", StringComparison.Ordinal));
    var port = new Uri(address).Port;
    var repositoryRoot = Path.GetFullPath(Path.Combine(Environment.CurrentDirectory, "../../.."));
    var probe = new ProcessStartInfo("uv")
    {
        WorkingDirectory = repositoryRoot,
        RedirectStandardOutput = true,
        RedirectStandardError = true,
        UseShellExecute = false,
    };
    probe.ArgumentList.Add("run");
    probe.ArgumentList.Add("--no-sync");
    probe.ArgumentList.Add("python");
    probe.ArgumentList.Add("tests/sdk-compat/probe_against_local_server.py");
    probe.ArgumentList.Add(port.ToString(System.Globalization.CultureInfo.InvariantCulture));
    probe.ArgumentList.Add(serverName);
    probe.ArgumentList.Add("/");
    using (var process = Process.Start(probe)
        ?? throw new InvalidOperationException("Could not start the Python compatibility probe."))
    {
        var stdoutTask = process.StandardOutput.ReadToEndAsync();
        var stderrTask = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        var stdout = await stdoutTask;
        var stderr = await stderrTask;
        if (process.ExitCode != 0)
        {
            throw new InvalidOperationException(
                $"Python probe failed with exit code {process.ExitCode}: {stdout} {stderr}");
        }
        Console.Write(stdout);
    }

    using var client = new HttpClient();

    var metadata = new Dictionary<string, object?>
    {
        ["io.modelcontextprotocol/protocolVersion"] = protocolVersion,
        ["io.modelcontextprotocol/clientInfo"] = new Dictionary<string, string>
        {
            ["name"] = "MCP Assurance",
            ["version"] = "0.1.0",
        },
        ["io.modelcontextprotocol/clientCapabilities"] = new Dictionary<string, object>(),
    };

    async Task<JsonElement> PostAsync(string method, int id)
    {
        var parameters = new Dictionary<string, object?> { ["_meta"] = metadata };
        var body = JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["jsonrpc"] = "2.0",
            ["id"] = id,
            ["method"] = method,
            ["params"] = parameters,
        });
        using var request = new HttpRequestMessage(HttpMethod.Post, address)
        {
            Content = new StringContent(body, Encoding.UTF8, "application/json"),
        };
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
        request.Headers.TryAddWithoutValidation("MCP-Protocol-Version", protocolVersion);
        request.Headers.TryAddWithoutValidation("Mcp-Method", method);

        using var response = await client.SendAsync(request);
        if (response.StatusCode != System.Net.HttpStatusCode.OK)
        {
            throw new InvalidOperationException(
                $"{method} returned HTTP {(int)response.StatusCode}: {await response.Content.ReadAsStringAsync()}");
        }
        if (response.Headers.Contains("Mcp-Session-Id"))
        {
            throw new InvalidOperationException("Stateless response unexpectedly assigned a session ID.");
        }

        var responseBody = await response.Content.ReadAsStringAsync();
        var contentType = response.Content.Headers.ContentType?.MediaType;
        string jsonBody;
        if (contentType == "text/event-stream")
        {
            var dataLines = responseBody.Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .Where(line => line.StartsWith("data:", StringComparison.Ordinal))
                .Select(line => line["data:".Length..].TrimStart())
                .ToArray();
            if (dataLines.Length != 1)
            {
                throw new InvalidOperationException(
                    $"{method} SSE response did not contain exactly one data event: {responseBody}");
            }
            jsonBody = dataLines[0];
        }
        else if (contentType == "application/json")
        {
            jsonBody = responseBody;
        }
        else
        {
            throw new InvalidOperationException(
                $"{method} returned unsupported content type: {contentType ?? "(missing)"}");
        }
        using var document = JsonDocument.Parse(jsonBody);
        var root = document.RootElement;
        if (root.GetProperty("jsonrpc").GetString() != "2.0" ||
            root.GetProperty("id").GetInt32() != id ||
            root.TryGetProperty("error", out _))
        {
            throw new InvalidOperationException($"{method} returned an invalid JSON-RPC response.");
        }
        return root.GetProperty("result").Clone();
    }

    var discovery = await PostAsync("server/discover", 1);
    var versions = discovery.GetProperty("supportedVersions").EnumerateArray()
        .Select(value => value.GetString()).ToArray();
    if (!versions.Contains(protocolVersion))
    {
        throw new InvalidOperationException("server/discover did not advertise 2026-07-28.");
    }
    if (!discovery.GetProperty("capabilities").TryGetProperty("tools", out _))
    {
        throw new InvalidOperationException("server/discover omitted the tools capability.");
    }
    ValidateResultMetadata(discovery);
    var serverInfo = discovery.GetProperty("_meta")
        .GetProperty("io.modelcontextprotocol/serverInfo");
    if (serverInfo.GetProperty("name").GetString() != serverName ||
        serverInfo.GetProperty("version").GetString() != serverVersion)
    {
        throw new InvalidOperationException("server/discover returned incorrect server identity.");
    }

    var listing = await PostAsync("tools/list", 2);
    ValidateResultMetadata(listing);
    var tools = listing.GetProperty("tools");
    if (tools.GetArrayLength() != 1 ||
        tools[0].GetProperty("name").GetString() != "status" ||
        !tools[0].TryGetProperty("inputSchema", out _))
    {
        throw new InvalidOperationException("tools/list returned an unexpected tool descriptor.");
    }
    if (StatusTools.CallCount != 0)
    {
        throw new InvalidOperationException("The read-only probe invoked a tool.");
    }

    Console.WriteLine("C# MCP SDK 2.4.1 stateless server/discover + tools/list compatibility: PASS");
}
finally
{
    await app.StopAsync();
}

static void ValidateResultMetadata(JsonElement result)
{
    if (result.GetProperty("resultType").GetString() != "complete")
    {
        throw new InvalidOperationException("Result omitted the complete resultType.");
    }
    if (result.GetProperty("ttlMs").GetInt64() < 0)
    {
        throw new InvalidOperationException("Result contained a negative ttlMs.");
    }
    var cacheScope = result.GetProperty("cacheScope").GetString();
    if (cacheScope is not ("public" or "private"))
    {
        throw new InvalidOperationException("Result contained an invalid cacheScope.");
    }
}

[McpServerToolType]
public sealed class StatusTools
{
    public static int CallCount;

    [McpServerTool(Name = "status", ReadOnly = true, Destructive = false)]
    public static string Status()
    {
        Interlocked.Increment(ref CallCount);
        return "ok";
    }
}
