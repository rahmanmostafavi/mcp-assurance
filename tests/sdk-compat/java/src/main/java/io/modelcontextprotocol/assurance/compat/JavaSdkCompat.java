package io.modelcontextprotocol.assurance.compat;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import io.modelcontextprotocol.modern.McpSchema.CallToolResult;
import io.modelcontextprotocol.modern.McpSchema.Implementation;
import io.modelcontextprotocol.modern.McpSchema.TextContent;
import io.modelcontextprotocol.modern.McpSchema.Tool;
import io.modelcontextprotocol.modern.server.McpServer;
import io.modelcontextprotocol.modern.server.McpSyncResponse;
import io.modelcontextprotocol.modern.server.feature.McpSyncTool;
import io.modelcontextprotocol.modern.server.feature.McpSyncToolRepository;
import io.modelcontextprotocol.modern.server.feature.ToolsFeature;
import io.modelcontextprotocol.modern.server.feature.ToolsPage;
import io.modelcontextprotocol.modern.server.transport.HttpServletMcpTransport;
import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.startup.Tomcat;

public final class JavaSdkCompat {

    private static final String SERVER_NAME = "mcp-assurance-java-compatibility-fixture";
    private static final AtomicInteger TOOL_CALLS = new AtomicInteger();

    private JavaSdkCompat() {
    }

    public static void main(String[] args) throws Exception {
        McpSyncToolRepository repository = new StatusTools();
        McpServer server = McpServer.builder()
                .serverInfo(Implementation.builder(SERVER_NAME, "1.0.0").build())
                .feature(ToolsFeature.ofSync(repository))
                .build();

        HttpServletMcpTransport transport = HttpServletMcpTransport.builder(server)
                .endpoint("/mcp")
                .build();

        Tomcat tomcat = new Tomcat();
        tomcat.setBaseDir(System.getProperty("java.io.tmpdir"));
        tomcat.setPort(0);
        Connector connector = tomcat.getConnector();
        connector.setProperty("address", "127.0.0.1");

        Context context = tomcat.addContext("", System.getProperty("java.io.tmpdir"));
        Wrapper servlet = context.createWrapper();
        servlet.setName("mcpServlet");
        servlet.setServlet(transport);
        servlet.setLoadOnStartup(1);
        servlet.setAsyncSupported(true);
        context.addChild(servlet);
        context.addServletMappingDecoded("/*", "mcpServlet");

        try {
            tomcat.start();
            int port = connector.getLocalPort();
            if (port <= 0) {
                throw new IllegalStateException("Embedded Tomcat did not bind a local port.");
            }

            Path repositoryRoot = Path.of("../../..").toAbsolutePath().normalize();
            Process probe = new ProcessBuilder(
                    "uv",
                    "run",
                    "--no-sync",
                    "python",
                    "tests/sdk-compat/probe_against_local_server.py",
                    Integer.toString(port),
                    SERVER_NAME,
                    "/mcp")
                    .directory(repositoryRoot.toFile())
                    .redirectErrorStream(true)
                    .start();

            if (!probe.waitFor(20, TimeUnit.SECONDS)) {
                probe.destroyForcibly();
                throw new IllegalStateException("Python read-only probe exceeded its 20-second limit.");
            }
            String output = new String(probe.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            if (probe.exitValue() != 0) {
                throw new IllegalStateException("Python read-only probe failed:\n" + output);
            }
            System.out.print(output);

            if (TOOL_CALLS.get() != 0) {
                throw new IllegalStateException("The read-only compatibility probe invoked a tool.");
            }
            System.out.println("Java MCP SDK 2.2.0 stateless server/discover + tools/list compatibility: PASS");
        }
        finally {
            transport.closeGracefully();
            tomcat.stop();
            tomcat.destroy();
        }
    }

    private static final class StatusTools implements McpSyncToolRepository {

        private final McpSyncTool status = McpSyncTool.of(
                Tool.builder("status", Map.of(
                        "type", "object",
                        "properties", Map.of()))
                        .description("Read-only MCP SDK compatibility fixture")
                        .build(),
                (context, request) -> {
                    TOOL_CALLS.incrementAndGet();
                    return McpSyncResponse.result(CallToolResult.builder()
                            .addContent(TextContent.builder("ok").build())
                            .build());
                });

        @Override
        public ToolsPage list(io.modelcontextprotocol.modern.server.McpRequestContext context, String cursor) {
            return ToolsPage.of(List.of(status.definition()));
        }

        @Override
        public McpSyncTool find(io.modelcontextprotocol.modern.server.McpRequestContext context, String name) {
            return "status".equals(name) ? status : null;
        }
    }
}
