# CWE-79: Improper Neutralization of Input During Web Page Generation (Cross-Site Scripting - XSS)

- **Severity:** High
- **OWASP Category:** A03:2021-Injection
- **Mitre Link:** [CWE-79](https://cwe.mitre.org/data/definitions/79.html)

## Description
The application receives untrusted input and includes it in dynamic web page content without proper validation or escaping. This allows an attacker to execute malicious scripts in the victim's browser.

## Taint Flow
- **Source:** User input parameters, cookie values, HTTP headers.
- **Sink:** Web response outputs (e.g., `response.getWriter().println()`, `HttpResponse()`, template rendering engines without auto-escape).

## Example Vulnerable Code

### Java
```java
public void greetUser(HttpServletRequest request, HttpServletResponse response) throws IOException {
    String name = request.getParameter("name");
    // VULNERABLE: Printing raw input directly to HTML output
    response.getWriter().println("<h1>Hello " + name + "</h1>");
}
```

### Python
```python
def greet(request):
    name = request.GET.get('name')
    # VULNERABLE: Direct string interpolation into HTML output
    return HttpResponse(f"<h1>Hello {name}</h1>")
```

## Example Secure Code

### Java
```java
import org.owasp.encoder.Encode;
public void greetUser(HttpServletRequest request, HttpServletResponse response) throws IOException {
    String name = request.getParameter("name");
    // SECURE: HTML encoding user input before rendering
    String safeName = Encode.forHtml(name);
    response.getWriter().println("<h1>Hello " + safeName + "</h1>");
}
```

### Python
```python
from django.utils.html import escape
def greet(request):
    name = request.GET.get('name')
    # SECURE: Escape HTML characters using built-in helper
    safe_name = escape(name)
    return HttpResponse(f"<h1>Hello {safe_name}</h1>")
```

## References
1. [OWASP Cross-Site Scripting (XSS)](https://owasp.org/www-community/attacks/xss/)
2. [Mitre CWE-79](https://cwe.mitre.org/data/definitions/79.html)
