"""Create the dashboard sign-in: a random password, its scrypt hash and a session secret.

    python -m dashboard.set_password

The hash and secret go into .env.db (git-ignored). The password itself is written once to
.dashboard-password (git-ignored, readable only by you) so you can sign in; change it by running
this again. Restart the dashboard afterwards.
"""

import os
import re
import secrets
from pathlib import Path

from dashboard.passwords import hash_password

ROOT = Path(__file__).parents[1]


def main() -> None:
    password = secrets.token_urlsafe(15)
    env = ROOT / ".env.db"
    text = env.read_text() if env.exists() else ""
    for key, value in (("DASHBOARD_USER", "admin"), ("DASHBOARD_PASSWORD_HASH", hash_password(password)),
                       ("DASHBOARD_SECRET", secrets.token_urlsafe(32))):
        line = f"{key}={value}"
        text = re.sub(rf"^{key}=.*$", line, text, flags=re.MULTILINE) if re.search(rf"^{key}=", text, re.MULTILINE) \
            else text.rstrip("\n") + "\n" + line + "\n"
    env.write_text(text)
    out = ROOT / ".dashboard-password"
    out.write_text(f"user: admin\npassword: {password}\n")
    os.chmod(out, 0o600)
    print(f"Sign-in saved. Username admin; the password is in {out.name} (not shown here).")


if __name__ == "__main__":
    main()
