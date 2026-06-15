import java.io.*;
import java.net.*;
import java.util.*;
import java.nio.charset.StandardCharsets;

public class SimpleHttpServer {
    private static UserManager userManager = new UserManager();
    private static ServerSocket serverSocket;

    public static void main(String[] args) throws IOException {
        serverSocket = new ServerSocket(8080);
        System.out.println("✅ Secure Login Server running on http://localhost:8080");
        System.out.println("⚡ All security features active (AES encryption + email alerts)!");
        System.out.println("📡 Waiting for connections...");
        System.out.println("Press Ctrl+C to stop the server\n");

        while (true) {
            try {
                Socket clientSocket = serverSocket.accept();
                new Thread(new ClientHandler(clientSocket)).start();
            } catch (IOException e) {
                System.err.println("Connection error: " + e.getMessage());
            }
        }
    }

    static class ClientHandler implements Runnable {
        private Socket socket;

        ClientHandler(Socket socket) {
            this.socket = socket;
        }

        @Override
        public void run() {
            try {
                BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream()));
                OutputStream output = socket.getOutputStream();

                String requestLine = reader.readLine();
                if (requestLine == null) {
                    socket.close();
                    return;
                }

                System.out.println("[REQUEST] " + requestLine);

                String[] requestParts = requestLine.split(" ");
                String method = requestParts[0];
                String path = requestParts[1];

                // Read headers
                String line;
                int contentLength = 0;
                while (!(line = reader.readLine()).isEmpty()) {
                    if (line.startsWith("Content-Length:")) {
                        contentLength = Integer.parseInt(line.substring(16).trim());
                    }
                }

                // Read body
                String body = "";
                if (contentLength > 0) {
                    char[] bodyChars = new char[contentLength];
                    reader.read(bodyChars, 0, contentLength);
                    body = new String(bodyChars);
                    System.out.println("[BODY] " + body);
                }

                String ipAddress = socket.getInetAddress().getHostAddress();

                String response = "";
                int statusCode = 200;

                // CORS headers
                String corsHeaders = "Access-Control-Allow-Origin: *\r\n" +
                        "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n" +
                        "Access-Control-Allow-Headers: Content-Type\r\n" +
                        "Content-Type: application/json\r\n";

                // Handle OPTIONS preflight
                if (method.equals("OPTIONS")) {
                    sendResponse(output, 204, corsHeaders, "");
                    socket.close();
                    return;
                }

                // Handle favicon.ico and root path
                if (path.equals("/favicon.ico")) {
                    sendResponse(output, 404, corsHeaders, "{\"error\":\"Not found\"}");
                    socket.close();
                    return;
                }

                if (path.equals("/") || path.equals("")) {
                    sendResponse(output, 200, "Content-Type: text/html\r\nAccess-Control-Allow-Origin: *\r\n",
                            "<h1>Secure Login Server Running</h1><p>Use /api/register or /api/login endpoints</p>");
                    socket.close();
                    return;
                }

                // API endpoints
                if (path.equals("/api/register") && method.equals("POST")) {
                    response = handleRegister(body, ipAddress);
                    System.out.println("[RESPONSE] Register: " + response);
                } else if (path.equals("/api/login") && method.equals("POST")) {
                    response = handleLogin(body, ipAddress);
                    System.out.println("[RESPONSE] Login: " + response);
                } else {
                    response = "{\"error\":\"Endpoint not found. Use /api/register or /api/login\"}";
                    statusCode = 404;
                }

                sendResponse(output, statusCode, corsHeaders, response);
                socket.close();

            } catch (Exception e) {
                System.err.println("Error handling request: " + e.getMessage());
            }
        }

        private String handleRegister(String body, String ip) {
            try {
                String username = extractJsonValue(body, "username");
                String password = extractJsonValue(body, "password");
                String email = extractJsonValue(body, "email"); // NEW

                System.out.println("[REGISTER] Username: " + username + ", Email: " + email + ", IP: " + ip);

                if (username == null || username.isEmpty() || password == null || password.isEmpty() || email == null
                        || email.isEmpty()) {
                    return "{\"success\":false,\"message\":\"Username, email and password required\"}";
                }

                boolean success = userManager.register(username, password, email, ip);

                if (success) {
                    return "{\"success\":true,\"message\":\"Registration successful! Please login.\"}";
                } else {
                    return "{\"success\":false,\"message\":\"Registration failed. Use strong password (8+ chars, uppercase, lowercase, number, special character)\"}";
                }
            } catch (Exception e) {
                return "{\"success\":false,\"message\":\"Invalid request: " + e.getMessage() + "\"}";
            }
        }

        private String handleLogin(String body, String ip) {
            try {
                String username = extractJsonValue(body, "username");
                String password = extractJsonValue(body, "password");

                System.out.println("[LOGIN] Username: " + username + ", IP: " + ip);

                if (username == null || username.isEmpty() || password == null || password.isEmpty()) {
                    return "{\"success\":false,\"message\":\"Username and password required\",\"requireCaptcha\":false}";
                }

                UserManager.LoginResult result = userManager.login(username, password, ip);

                StringBuilder json = new StringBuilder();
                json.append("{");
                json.append("\"success\":").append(result.success).append(",");
                json.append("\"message\":\"").append(escapeJson(result.message)).append("\",");
                json.append("\"requireCaptcha\":").append(result.requireCaptcha);

                if (result.success && result.token != null) {
                    json.append(",\"token\":\"").append(escapeJson(result.token)).append("\"");
                    json.append(",\"lastLogin\":\"")
                            .append(escapeJson(result.lastLogin != null ? result.lastLogin : "First time login"))
                            .append("\"");
                }
                json.append("}");
                return json.toString();
            } catch (Exception e) {
                return "{\"success\":false,\"message\":\"Login error: " + e.getMessage()
                        + "\",\"requireCaptcha\":false}";
            }
        }

        private String extractJsonValue(String json, String key) {
            if (json == null || json.isEmpty())
                return "";

            String searchKey = "\"" + key + "\":";
            int keyIndex = json.indexOf(searchKey);
            if (keyIndex == -1)
                return "";

            int afterColon = keyIndex + searchKey.length();
            while (afterColon < json.length() && json.charAt(afterColon) == ' ') {
                afterColon++;
            }

            if (afterColon < json.length() && json.charAt(afterColon) == '\"') {
                int startQuote = afterColon;
                int endQuote = json.indexOf("\"", startQuote + 1);
                if (endQuote == -1)
                    return "";
                return json.substring(startQuote + 1, endQuote);
            } else {
                int commaIndex = json.indexOf(",", afterColon);
                int endIndex = commaIndex != -1 ? commaIndex : json.indexOf("}", afterColon);
                if (endIndex == -1)
                    endIndex = json.length();
                return json.substring(afterColon, endIndex).trim();
            }
        }

        private String escapeJson(String str) {
            if (str == null)
                return "";
            return str.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r");
        }

        private void sendResponse(OutputStream output, int statusCode, String headers, String response)
                throws IOException {
            String statusText;
            switch (statusCode) {
                case 200:
                    statusText = "OK";
                    break;
                case 201:
                    statusText = "Created";
                    break;
                case 204:
                    statusText = "No Content";
                    break;
                case 400:
                    statusText = "Bad Request";
                    break;
                case 404:
                    statusText = "Not Found";
                    break;
                default:
                    statusText = "OK";
            }

            String fullResponse = "HTTP/1.1 " + statusCode + " " + statusText + "\r\n" +
                    headers +
                    "Content-Length: " + response.getBytes(StandardCharsets.UTF_8).length + "\r\n" +
                    "Connection: close\r\n\r\n" +
                    response;

            output.write(fullResponse.getBytes(StandardCharsets.UTF_8));
            output.flush();
        }
    }
}