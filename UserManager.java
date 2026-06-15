import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.io.*;

public class UserManager {

    private static class UserData {
        String encryptedPassword; // AES encrypted
        String email;
        long lastLoginTime;
        String lastLoginIP;
        List<String> passwordHistory = new ArrayList<>();
        Map<String, Long> activeSessions = new ConcurrentHashMap<>();
    }

    private final Map<String, UserData> users = new ConcurrentHashMap<>();
    private final Map<String, Integer> failedAttempts = new ConcurrentHashMap<>();
    private final Map<String, Long> lockTime = new ConcurrentHashMap<>();
    private final Map<String, Integer> lockLevel = new ConcurrentHashMap<>();
    private final Map<String, Integer> ipAttempts = new ConcurrentHashMap<>();
    private final Map<String, Long> ipLockTime = new ConcurrentHashMap<>();

    private final long[] LOCK_DURATIONS = { 0, 30000, 300000, 3600000, 86400000 };
    private final int[] LOCK_THRESHOLDS = { 3, 5, 7, 9, 11 };
    private final int MAX_IP_ATTEMPTS = 10;
    private final long IP_WINDOW_MS = 300000;

    private final AuditLogger auditLogger = new AuditLogger();

    // Register with email
    public boolean register(String username, String password, String email, String ipAddress) {
        if (users.containsKey(username)) {
            auditLogger.log(username, ipAddress, "REGISTER_FAIL", "User exists");
            return false;
        }

        if (!SecurityUtil.isStrongPassword(password)) {
            auditLogger.log(username, ipAddress, "REGISTER_FAIL", "Weak password");
            return false;
        }

        try {
            UserData userData = new UserData();
            userData.encryptedPassword = SecurityUtil.encryptPassword(password);
            userData.email = email;
            users.put(username, userData);
            auditLogger.log(username, ipAddress, "REGISTER_SUCCESS", "Account created with email " + email);
            return true;
        } catch (Exception e) {
            auditLogger.log(username, ipAddress, "REGISTER_FAIL", "Encryption error: " + e.getMessage());
            return false;
        }
    }

    // Simulate sending email warning on wrong password
    private void sendWrongPasswordEmail(String email, String username, String ipAddress) {
        String warningMsg = String.format(
                "[SECURITY WARNING] User '%s' entered an incorrect password from IP %s at %s",
                username, ipAddress, new Date());

        // Console output (simulate email)
        System.out.println("📧 EMAIL SENT TO: " + email);
        System.out.println("   Subject: Failed Login Attempt Warning");
        System.out.println("   Body: " + warningMsg);

        // Also write to an email log file
        try (FileWriter fw = new FileWriter("email_alerts.log", true);
                PrintWriter pw = new PrintWriter(fw)) {
            pw.println(warningMsg);
        } catch (IOException e) {
            System.err.println("Failed to log email warning: " + e.getMessage());
        }

        auditLogger.log(username, ipAddress, "EMAIL_WARNING", "Wrong password notification sent to " + email);
    }

    public LoginResult login(String username, String password, String ipAddress) {
        // IP rate limiting
        String ipKey = "ip:" + ipAddress;
        int ipAttemptCount = ipAttempts.getOrDefault(ipKey, 0);
        Long ipLockedUntil = ipLockTime.get(ipKey);

        if (ipLockedUntil != null && System.currentTimeMillis() < ipLockedUntil) {
            long remaining = (ipLockedUntil - System.currentTimeMillis()) / 1000;
            auditLogger.log(username, ipAddress, "LOGIN_FAIL", "IP rate limited");
            return new LoginResult(false, "Too many attempts. Try again in " + remaining + " seconds", false, null,
                    null);
        }

        // Account lockout logic
        if (lockTime.containsKey(username)) {
            long currentTime = System.currentTimeMillis();
            long lockedAt = lockTime.get(username);
            int level = lockLevel.getOrDefault(username, 0);
            long duration = LOCK_DURATIONS[Math.min(level, LOCK_DURATIONS.length - 1)];

            if (currentTime - lockedAt < duration) {
                long remaining = (duration - (currentTime - lockedAt)) / 1000;
                auditLogger.log(username, ipAddress, "LOGIN_FAIL", "Account locked");
                return new LoginResult(false, "Account locked. Try again in " + remaining + " seconds", false, null,
                        null);
            } else {
                lockTime.remove(username);
                lockLevel.remove(username);
                failedAttempts.put(username, 0);
            }
        }

        boolean userExists = users.containsKey(username);
        UserData userData = users.get(username);

        boolean passwordValid = false;
        if (userExists && userData != null) {
            try {
                String decrypted = SecurityUtil.decryptPassword(userData.encryptedPassword);
                passwordValid = decrypted.equals(password);
            } catch (Exception e) {
                passwordValid = false;
            }
        }

        if (!userExists || !passwordValid) {
            // NEW: Send email warning if user exists and password is wrong
            if (userExists && userData != null && userData.email != null && !userData.email.isEmpty()) {
                sendWrongPasswordEmail(userData.email, username, ipAddress);
            }

            int attempts = failedAttempts.getOrDefault(username, 0) + 1;
            failedAttempts.put(username, attempts);

            ipAttempts.put(ipKey, ipAttemptCount + 1);
            if (ipAttemptCount + 1 >= MAX_IP_ATTEMPTS) {
                ipLockTime.put(ipKey, System.currentTimeMillis() + IP_WINDOW_MS);
            }

            int newLevel = 0;
            for (int i = 0; i < LOCK_THRESHOLDS.length; i++) {
                if (attempts >= LOCK_THRESHOLDS[i]) {
                    newLevel = i;
                }
            }

            if (newLevel > 0) {
                lockTime.put(username, System.currentTimeMillis());
                lockLevel.put(username, newLevel);
                auditLogger.log(username, ipAddress, "ACCOUNT_LOCKED", "Level " + newLevel);
                return new LoginResult(false, "Suspicious activity detected. Account locked for security.", true, null,
                        null);
            }

            auditLogger.log(username, ipAddress, "LOGIN_FAIL", "Invalid credentials");
            boolean requireCaptcha = attempts >= 2;
            return new LoginResult(false, "Invalid username or password", requireCaptcha, null, null);
        }

        // Successful login – reset counters
        failedAttempts.put(username, 0);
        ipAttempts.remove(ipKey);

        String lastLoginInfo = "";
        if (userData.lastLoginTime > 0) {
            lastLoginInfo = new Date(userData.lastLoginTime).toString();
        }
        userData.lastLoginTime = System.currentTimeMillis();
        userData.lastLoginIP = ipAddress;

        String sessionToken = SecurityUtil.generateSessionToken();
        userData.activeSessions.put(sessionToken, System.currentTimeMillis());

        auditLogger.log(username, ipAddress, "LOGIN_SUCCESS", "Session: " + sessionToken.substring(0, 8));

        return new LoginResult(true, "Login successful", false, sessionToken, lastLoginInfo);
    }

    public static class LoginResult {
        public boolean success;
        public String message;
        public boolean requireCaptcha;
        public String token;
        public String lastLogin;

        public LoginResult(boolean success, String message, boolean requireCaptcha, String token, String lastLogin) {
            this.success = success;
            this.message = message;
            this.requireCaptcha = requireCaptcha;
            this.token = token;
            this.lastLogin = lastLogin;
        }
    }
}