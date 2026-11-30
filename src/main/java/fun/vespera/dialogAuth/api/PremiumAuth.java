package fun.vespera.dialogAuth.api;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import fun.vespera.dialogAuth.DatabaseManager;
import fun.vespera.dialogAuth.DialogAuth;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HashMap;
import java.util.Map;
import java.util.logging.Level;

public class PremiumAuth {
    private final DialogAuth plugin;
    private HttpServer server;
    private volatile String token;

    public PremiumAuth(DialogAuth plugin, String token) {
        this.plugin = plugin;
        this.token = token == null ? "" : token;
    }

    public void setToken(String token) {
        this.token = token == null ? "" : token;
    }

    // constant-time API token check
    private boolean isAuthorized(HttpExchange exchange) {
        String authHeader = exchange.getRequestHeaders().getFirst("Authorization");
        String expected = "Bearer " + this.token;
        if (authHeader == null || this.token.isEmpty()) {
            return false;
        }
        return MessageDigest.isEqual(
                authHeader.getBytes(StandardCharsets.UTF_8),
                expected.getBytes(StandardCharsets.UTF_8)
        );
    }

    private void sendResponse(HttpExchange exchange, int statusCode, String response) throws IOException {
        byte[] bytes = response.getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(statusCode, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    private Map<String, String> parseParams(String raw) {
        Map<String, String> map = new HashMap<>();
        if (raw == null || raw.isEmpty()) {
            return map;
        }
        for (String pair : raw.split("&")) {
            int idx = pair.indexOf('=');
            if (idx > 0) {
                String key = URLDecoder.decode(pair.substring(0, idx), StandardCharsets.UTF_8);
                String val = URLDecoder.decode(pair.substring(idx + 1), StandardCharsets.UTF_8);
                map.put(key, val);
            }
        }
        return map;
    }

    public void start(String hostname, int port) {
        try {
            server = HttpServer.create(new InetSocketAddress(hostname, port), 0);

            // getting premium status
            server.createContext("/api/isPremium", exchange -> {
                if (!isAuthorized(exchange)) {
                    sendResponse(exchange, 401, "unauthorized");
                    return;
                }

                Map<String, String> params = parseParams(exchange.getRequestURI().getRawQuery());
                String username = params.get("username");
                String ip = params.get("ip");

                if (username == null || username.isEmpty()) {
                    sendResponse(exchange, 400, "bad_request");
                    return;
                }

                try {
                    DatabaseManager.PlayerData data = plugin.getDb().getPlayerData(username).join();
                    if (ip != null && !ip.isEmpty()) {
                        plugin.addPendingIp(username, ip);
                    }
                    if (data != null && data.isPremium()) {
                        exchange.getResponseHeaders().set("X-Canonical-Username", data.username());
                        sendResponse(exchange, 200, "true");
                    } else {
                        sendResponse(exchange, 200, "false");
                    }
                } catch (Exception e) {
                    plugin.getLogger().log(Level.SEVERE, "API /isPremium failed for " + username, e);
                    sendResponse(exchange, 500, "internal_error");
                }
            });

            // updating premium status
            server.createContext("/api/setPremium", exchange -> {
                if (!isAuthorized(exchange)) {
                    sendResponse(exchange, 401, "unauthorized");
                    return;
                }

                if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                    sendResponse(exchange, 405, "method_not_allowed");
                    return;
                }

                String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                Map<String, String> params = parseParams(body);
                String username = params.get("username");
                String statusStr = params.get("status");

                if (username == null || username.isEmpty() || statusStr == null) {
                    sendResponse(exchange, 400, "error");
                    return;
                }

                boolean status = Boolean.parseBoolean(statusStr);
                try {
                    DatabaseManager.PlayerData data = plugin.getDb().getPlayerData(username).join();
                    if (data != null) {
                        DatabaseManager.PlayerData newData = new DatabaseManager.PlayerData(
                                data.uuid(), data.username(), data.passwordHash(),
                                data.lastIp(), data.lastLogin(), status
                        );
                        plugin.getDb().savePlayer(newData).join();
                        sendResponse(exchange, 200, "success");
                    } else {
                        sendResponse(exchange, 404, "player_not_found");
                    }
                } catch (Exception e) {
                    plugin.getLogger().log(Level.SEVERE, "API /setPremium failed for " + username, e);
                    sendResponse(exchange, 500, "internal_error");
                }
            });

            server.setExecutor(plugin.getHttpExecutor());
            server.start();
            plugin.getLogger().info("API enabled on port: " + port);

        } catch (IOException e) {
            plugin.getLogger().severe("An error occurred while attempting to enable API on port: " + port);
            e.printStackTrace();
        }
    }

    public void stop() {
        if (server != null) {
            server.stop(0);
        }
    }
}
