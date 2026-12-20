# ruleid: py-django-debug-true
DEBUG = True
# ok: py-django-debug-true
DEBUG = False
# ok: py-django-debug-true
if DEBUG == True:
    pass
# ok: py-django-debug-true
# DEBUG = True
# ruleid: py-django-debug-true
DEBUG: bool = True

# ruleid: py-django-allowed-hosts-wildcard
ALLOWED_HOSTS = ["*"]
# ruleid: py-django-allowed-hosts-wildcard
ALLOWED_HOSTS = ['*']
# ok: py-django-allowed-hosts-wildcard
ALLOWED_HOSTS = ["example.com"]

# ruleid: py-django-cookie-insecure
SESSION_COOKIE_SECURE = False
# ruleid: py-django-cookie-insecure
CSRF_COOKIE_SECURE = False
# ok: py-django-cookie-insecure
SESSION_COOKIE_SECURE = True
# ok: py-django-cookie-insecure
CSRF_COOKIE_SECURE = True

def run_examples(app):
    # ruleid: py-server-run-debug
    app.run(debug=True)
    # ruleid: py-server-run-wildcard-host
    app.run(host="0.0.0.0")
    # ruleid: py-server-run-debug
    app.run(host="0.0.0.0", debug=True)
    # ok: py-server-run-debug, py-server-run-wildcard-host
    app.run(host="127.0.0.1", debug=False)
    # ok: py-server-run-debug
    # app.run(debug=True)

# ruleid: py-csrf-exempt
@csrf_exempt
def webhook(request):
    return None

# ok: py-csrf-exempt
def protected_view(request):
    return None

def except_examples():
    try:
        risky()
    # ruleid: py-except-pass
    except:
        pass
    try:
        risky()
    # ruleid: py-except-pass
    except Exception as exc:
        # ignored on purpose
        ...
    try:
        risky()
    # ok: py-except-pass
    except Exception as exc:
        log.warning("failed: %s", exc)
    try:
        risky()
    # ok: py-except-pass
    except ValueError:
        pass
    # ok: py-except-pass
    # except: pass

def assert_examples(user, count):
    # ruleid: py-assert-security
    assert user.is_admin
    # ruleid: py-assert-security
    assert verify_token(user.tok)
    # ok: py-assert-security
    assert count > 0
    # ok: py-assert-security
    msg = "assert user.is_admin"

def chmod_examples(path):
    # ruleid: py-chmod-world-writable
    os.chmod(path, 0o777)
    # ruleid: py-chmod-world-writable
    os.chmod(path, 0o666)
    # ruleid: py-chmod-world-writable
    os.chmod(path, stat.S_IRUSR | stat.S_IWOTH)
    # ok: py-chmod-world-writable
    os.chmod(path, 0o600)
    # ok: py-chmod-world-writable
    os.chmod(path, 0o755)
    # ok: py-chmod-world-writable
    my_chmod(path, 0o777)
