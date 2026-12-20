import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.web.bind.annotation.CrossOrigin;

public class ConfigRulesFixture {
    public void stackTraces(Exception e, PrintWriter out) {
        // ruleid: java-print-stack-trace
        e.printStackTrace(out);
        // ok: java-print-stack-trace
        e.printStackTrace();
        // ok: java-print-stack-trace
        e.printStackTrace(System.err);
        // ok: java-print-stack-trace
        e.printStackTrace(System.out);
        // ok: java-print-stack-trace
        // e.printStackTrace(out);
        // ok: java-print-stack-trace
        String msg = "e.printStackTrace(out)";
        // ok: java-print-stack-trace
        myprintStackTrace(out);
    }

    public void catches() {
        try {
            work();
        // ruleid: java-empty-catch
        } catch (Exception e) {
            // swallowed
        }
        try {
            work();
        // ruleid: java-empty-catch
        } catch (Throwable t) {}
        try {
            work();
        // ok: java-empty-catch
        } catch (Exception e) {
            log(e);
        }
        try {
            work();
        // ok: java-empty-catch
        } catch (IllegalArgumentException e) {}
        // ok: java-empty-catch
        /* catch (Exception e) {} */
    }

    public void spring(HttpSecurity http) throws Exception {
        // ruleid: java-spring-csrf-disable
        http.csrf()
            .disable()
            // ruleid: java-spring-permit-all
            .authorizeRequests().anyRequest()
            .permitAll();
        // ok: java-spring-csrf-disable
        String s = "http.csrf().disable()";
    }

    // ruleid: java-cross-origin-wildcard-creds
    @CrossOrigin(origins = "*", allowCredentials = "true")
    public String openCors() {
        return "ok";
    }

    // ok: java-cross-origin-wildcard-creds
    @CrossOrigin(origins = "https://example.com", allowCredentials = "true")
    public String strictCors() {
        return "ok";
    }

    // ok: java-cross-origin-wildcard-creds
    @CrossOrigin(origins = "*")
    public String publicNoCreds() {
        return "ok";
    }

    public void perms(Path p) throws Exception {
        // ruleid: java-posix-world-writable
        Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rw-rw-rw-"));
        // ruleid: java-posix-world-writable
        Files.setPosixFilePermissions(p, java.util.Set.of(java.nio.file.attribute.PosixFilePermission.OTHERS_WRITE));
        // ok: java-posix-world-writable
        Files.setPosixFilePermissions(p, PosixFilePermissions.fromString("rw-------"));
    }
}
