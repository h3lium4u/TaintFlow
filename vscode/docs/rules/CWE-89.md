# CWE-89: Improper Neutralization of Special Elements used in an SQL Command (SQL Injection)

- **Severity:** Critical
- **OWASP Category:** A03:2021-Injection
- **Mitre Link:** [CWE-89](https://cwe.mitre.org/data/definitions/89.html)

## Description
The application constructs SQL queries by directly concatenating untrusted user input without parameterization or escaping. This allows an attacker to manipulate query structure and execute arbitrary SQL commands.

## Taint Flow
- **Source:** User input parameters, HTTP request arguments.
- **Sink:** Database query execution APIs (e.g., `java.sql.Statement.execute()`, `Connection.prepareStatement()` when used with concatenated strings, `cursor.execute()` in Python).

## Example Vulnerable Code

### Java
```java
public void authenticate(HttpServletRequest request, Connection conn) throws SQLException {
    String user = request.getParameter("username");
    String pass = request.getParameter("password");
    // VULNERABLE: Direct concatenation of user input into SQL query string
    String query = "SELECT * FROM users WHERE username = '" + user + "' AND password = '" + pass + "'";
    Statement stmt = conn.createStatement();
    ResultSet rs = stmt.executeQuery(query);
}
```

### Python
```python
def get_user_details(request, db_cursor):
    userId = request.GET.get('userId')
    # VULNERABLE: Dynamic SQL string concatenation
    query = f"SELECT * FROM profiles WHERE id = {userId}"
    db_cursor.execute(query)
```

## Example Secure Code

### Java
```java
public void authenticate(HttpServletRequest request, Connection conn) throws SQLException {
    String user = request.getParameter("username");
    String pass = request.getParameter("password");
    
    // SECURE: Use parameterized PreparedStatement
    String query = "SELECT * FROM users WHERE username = ? AND password = ?";
    PreparedStatement pstmt = conn.prepareStatement(query);
    pstmt.setString(1, user);
    pstmt.setString(2, pass);
    ResultSet rs = pstmt.executeQuery();
}
```

### Python
```python
def get_user_details(request, db_cursor):
    userId = request.GET.get('userId')
    # SECURE: Use query parameter bindings
    query = "SELECT * FROM profiles WHERE id = %s"
    db_cursor.execute(query, (userId,))
```

## References
1. [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)
2. [Mitre CWE-89](https://cwe.mitre.org/data/definitions/89.html)
