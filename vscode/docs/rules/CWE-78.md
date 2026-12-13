# CWE-78: Improper Neutralization of Special Elements used in an OS Command (OS Command Injection)

- **Severity:** Critical
- **OWASP Category:** A03:2021-Injection
- **Mitre Link:** [CWE-78](https://cwe.mitre.org/data/definitions/78.html)

## Description
The application constructs OS command strings using untrusted input, allowing an attacker to execute arbitrary shell commands on the host operating system.

## Taint Flow
- **Source:** User input parameters, command-line arguments, environment variables.
- **Sink:** Process execution APIs (e.g., `java.lang.Runtime.getRuntime().exec()`, `subprocess.Popen()`, `os.system()`).

## Example Vulnerable Code

### Java
```java
public void pingHost(HttpServletRequest request) throws IOException {
    String host = request.getParameter("host");
    // VULNERABLE: Direct concatenation of user input into command string
    String cmd = "ping -c 3 " + host;
    Runtime.getRuntime().exec(cmd);
}
```

### Python
```python
import os
def check_host(request):
    host = request.GET.get('host')
    # VULNERABLE: Executing raw input in command shell
    os.system(f"ping -c 3 {host}")
```

## Example Secure Code

### Java
```java
public void pingHost(HttpServletRequest request) throws IOException {
    String host = request.getParameter("host");
    
    // SECURE: Use list of arguments and validate input against a strict whitelist
    if (!host.matches("^[a-zA-Z0-9.-]+$")) {
        throw new IllegalArgumentException("Invalid host format.");
    }
    
    ProcessBuilder pb = new ProcessBuilder("ping", "-c", "3", host);
    pb.start();
}
```

### Python
```python
import subprocess
import re
def check_host(request):
    host = request.GET.get('host')
    
    // SECURE: Input validation and array-based execution (no shell=True)
    if not re.match(r"^[a-zA-Z0-9.-]+$", host):
        return HttpResponseBadRequest("Invalid host format.")
        
    subprocess.run(["ping", "-c", "3", host], capture_output=True)
```

## References
1. [OWASP Command Injection](https://owasp.org/www-community/attacks/Command_Injection)
2. [Mitre CWE-78](https://cwe.mitre.org/data/definitions/78.html)
