# CWE-22: Path Traversal / Improper Limitation of a Pathname to a Restricted Directory

- **Severity:** High
- **OWASP Category:** A05:2021-Security Misconfiguration
- **Mitre Link:** [CWE-22](https://cwe.mitre.org/data/definitions/22.html)

## Description
The application uses unsanitized input to construct filesystem paths, allowing an attacker to access files and directories outside of the intended restricted directory. This is often achieved using directory traversal sequences such as `../`.

## Taint Flow
- **Source:** User-controlled parameters (e.g., HTTP request parameters, header values, file uploads, environment variables).
- **Sink:** Filesystem access APIs (e.g., `java.io.FileInputStream`, `open()`, `os.path` operations).

## Example Vulnerable Code

### Java
```java
public void readFile(HttpServletRequest request, HttpServletResponse response) throws IOException {
    String fileName = request.getParameter("file");
    File file = new File("/var/www/uploads/" + fileName);
    // VULNERABLE: fileName is not checked for traversal sequences like "../"
    FileInputStream fis = new FileInputStream(file);
    byte[] data = fis.readAllBytes();
    response.getOutputStream().write(data);
}
```

### Python
```python
def get_file(request):
    filename = request.GET.get('file')
    # VULNERABLE: filename is not sanitized or validated
    with open(f"/var/www/uploads/{filename}", 'r') as f:
        return HttpResponse(f.read())
```

## Example Secure Code

### Java
```java
public void readFile(HttpServletRequest request, HttpServletResponse response) throws IOException {
    String fileName = request.getParameter("file");
    File file = new File("/var/www/uploads/" + fileName);
    
    // SECURE: Verify that the canonical path is within the target base directory
    String canonicalPath = file.getCanonicalPath();
    if (!canonicalPath.startsWith("/var/www/uploads/")) {
        throw new SecurityException("Unauthorized path access.");
    }
    
    FileInputStream fis = new FileInputStream(file);
    byte[] data = fis.readAllBytes();
    response.getOutputStream().write(data);
}
```

### Python
```python
def get_file(request):
    filename = request.GET.get('file')
    base_dir = os.path.abspath("/var/www/uploads/")
    target_path = os.path.abspath(os.path.join(base_dir, filename))
    
    // SECURE: Check if path starts with base directory path
    if not target_path.startswith(base_dir):
        return HttpResponseForbidden("Unauthorized path access.")
        
    with open(target_path, 'r') as f:
        return HttpResponse(f.read())
```

## References
1. [OWASP Path Traversal](https://owasp.org/www-community/attacks/Path_Traversal)
2. [Mitre CWE-22](https://cwe.mitre.org/data/definitions/22.html)
