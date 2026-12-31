"""Check the public (Caddy) layer of the stack (used by CI with SITE_HOST=localhost).

    python3 -m scripts.prod_smoke [https://localhost]

Standard library only. Caddy's certificate for localhost comes from its own local authority,
so this check does not verify it; on the real VM, open the site in a browser instead.
"""

import base64
import ssl
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

DEPLOY = Path(__file__).parents[1] / "deploy"
BASE = sys.argv[1] if len(sys.argv) > 1 else "https://localhost"
CTX = ssl.create_default_context()
CTX.check_hostname, CTX.verify_mode = False, ssl.CERT_NONE


def login() -> str:
    env = dict(line.split("=", 1) for line in (DEPLOY / "caddy.env").read_text().splitlines())
    user, pw = env["DEMO_USER"].strip("'"), env["DEMO_PASSWORD"].strip("'")
    return "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()


def call(path, auth=None, body=None):
    headers = {"Content-Type": "application/json", **({"Authorization": auth} if auth else {})}
    req = urllib.request.Request(BASE + path, data=body, headers=headers)
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=60) as r:
            return r.status, r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.headers


def check(ok: bool, what: str) -> None:
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        raise SystemExit(1)


def main() -> None:
    auth = login()
    for _ in range(36):  # Caddy and the recreated demo app need a moment
        try:
            if call("/health")[0] == 200:
                break
        except OSError:
            pass
        time.sleep(5)
    status, _ = call("/health")
    check(status == 200, f"uptime check /health answers without a login ({status})")
    status, _ = call("/")
    check(status == 401, f"the demo asks for a password ({status})")
    status, _ = call("/", "Basic " + base64.b64encode(b"reviewer:wrong").decode())
    check(status == 401, f"a wrong password is refused ({status})")
    status, headers = call("/", auth)
    check(status == 200, f"the right password opens the demo ({status})")
    check("max-age" in (headers.get("Strict-Transport-Security") or ""), "HTTPS is enforced (HSTS)")
    check(not headers.get("Server"), "the server software is not announced")
    status, _ = call("/v1/models", auth)
    check(status == 404, f"the gateway API is not reachable from outside ({status})")
    statuses = [call("/api/chat", auth, b'{"message": "hi", "role": "nobody"}')[0] for _ in range(7)]
    check(statuses[:6] == [400] * 6 and statuses[6] == 429,
          f"one address gets 6 messages a minute, then 429 ({statuses})")
    print("public layer smoke test passed")


if __name__ == "__main__":
    main()
