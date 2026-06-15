import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Arrays;
import java.util.List;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import javax.crypto.spec.IvParameterSpec;

public class SecurityUtil {

    private static final String PEPPER = "MySuperSecretPepperKey2024!";
    // For AES encryption (16 bytes = AES-128). In production, use a proper key
    // management.
    private static final String ENCRYPTION_KEY = "ThisIsA16ByteKey";
    private static final String AES_ALGO = "AES/CBC/PKCS5Padding";

    private static final List<String> WEAK_PASSWORDS = Arrays.asList(
            "password", "123456", "qwerty", "admin", "welcome", "password123",
            "abc123", "admin123", "letmein", "iloveyou", "12345678");

    // ========== AES Encryption for Passwords ==========

    public static String encryptPassword(String password) throws Exception {
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);
        IvParameterSpec ivSpec = new IvParameterSpec(iv);

        SecretKeySpec keySpec = new SecretKeySpec(ENCRYPTION_KEY.getBytes("UTF-8"), "AES");
        Cipher cipher = Cipher.getInstance(AES_ALGO);
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, ivSpec);

        byte[] encrypted = cipher.doFinal(password.getBytes("UTF-8"));

        // Combine IV + encrypted data
        byte[] combined = new byte[iv.length + encrypted.length];
        System.arraycopy(iv, 0, combined, 0, iv.length);
        System.arraycopy(encrypted, 0, combined, iv.length, encrypted.length);

        return Base64.getEncoder().encodeToString(combined);
    }

    public static String decryptPassword(String encryptedData) throws Exception {
        byte[] combined = Base64.getDecoder().decode(encryptedData);

        byte[] iv = new byte[16];
        byte[] encrypted = new byte[combined.length - 16];
        System.arraycopy(combined, 0, iv, 0, iv.length);
        System.arraycopy(combined, iv.length, encrypted, 0, encrypted.length);

        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        SecretKeySpec keySpec = new SecretKeySpec(ENCRYPTION_KEY.getBytes("UTF-8"), "AES");
        Cipher cipher = Cipher.getInstance(AES_ALGO);
        cipher.init(Cipher.DECRYPT_MODE, keySpec, ivSpec);

        byte[] decrypted = cipher.doFinal(encrypted);
        return new String(decrypted, "UTF-8");
    }

    // ========== Original Hashing Methods (kept for compatibility, not used for
    // password storage now) ==========

    public static String generateSalt() {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        return Base64.getEncoder().encodeToString(salt);
    }

    public static String hashPassword(String password, String salt) {
        try {
            String saltedPassword = salt + password + PEPPER;
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(saltedPassword.getBytes("UTF-8"));

            for (int i = 0; i < 1000; i++) {
                hash = md.digest(hash);
            }

            StringBuilder sb = new StringBuilder();
            for (byte b : hash) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            return null;
        }
    }

    public static boolean verifyPassword(String password, String salt, String storedHash) {
        String computedHash = hashPassword(password, salt);
        return computedHash != null && computedHash.equals(storedHash);
    }

    public static boolean isStrongPassword(String password) {
        if (password == null || password.length() < 8)
            return false;

        boolean hasUpper = false, hasLower = false, hasDigit = false, hasSpecial = false;

        for (char c : password.toCharArray()) {
            if (Character.isUpperCase(c))
                hasUpper = true;
            else if (Character.isLowerCase(c))
                hasLower = true;
            else if (Character.isDigit(c))
                hasDigit = true;
            else
                hasSpecial = true;
        }

        String lowerPass = password.toLowerCase();
        for (String weak : WEAK_PASSWORDS) {
            if (lowerPass.contains(weak))
                return false;
        }

        return hasUpper && hasLower && hasDigit && hasSpecial;
    }

    public static String generateSessionToken() {
        byte[] token = new byte[32];
        new SecureRandom().nextBytes(token);
        return Base64.getEncoder().encodeToString(token);
    }
}