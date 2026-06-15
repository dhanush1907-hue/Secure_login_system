import java.io.*;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

public class AuditLogger {
    private static final String LOG_FILE = "audit.log";
    
    public synchronized void log(String username, String ipAddress, String event, String details) {
        try (FileWriter fw = new FileWriter(LOG_FILE, true);
             PrintWriter pw = new PrintWriter(fw)) {
            
            String timestamp = LocalDateTime.now().format(DateTimeFormatter.ISO_LOCAL_DATE_TIME);
            pw.printf("[%s] User: %s | IP: %s | Event: %s | Details: %s%n",
                      timestamp, username != null ? username : "ANONYMOUS", 
                      ipAddress, event, details);
            
        } catch (IOException e) {
            System.err.println("Failed to write audit log: " + e.getMessage());
        }
    }
}