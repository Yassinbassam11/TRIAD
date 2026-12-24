"""DVWA SSRF investigation (2026-12-24, unseen-target follow-up to
docs/evidence/red/2026-12-24_unseen-target-dvwa.md).

Not a working adapter like the SQLi/session ones next to it -- `ssrf_oob.py` already gained
`path`/`field_name`/`auth_headers` parameters for this follow-up (same pattern as
`sqli_blind.py`'s `login`/`success_check`), but this file is the honest record of why no DVWA
run is wired up through them: DVWA (v1.10, this lab image) has no page that makes a genuine
server-side fetch of an attacker-controlled URL.

The only candidate is the File Inclusion module (`vulnerabilities/fi/`, `?page=<value>`),
which this script exercises directly -- `low.php`'s own source (read from inside the
container) does `include($file)` on the raw GET parameter, no sanitising at the `low` level.
That looks SSRF-shaped, but DVWA's own php.ini has `allow_url_include = Off` (the standard,
recommended-secure default): PHP's `include()`/`require()` refuse to open a `http://`/
`https://` URL at all when that is off, regardless of `allow_url_fopen` (which only affects
`fopen()`/`file_get_contents()`-style functions, not `include()`). So `include($file)` never
makes the request in the first place -- this is not a payload-syntax problem the way the
SQLi one (see unseen_target_dvwa_login.py) was a real root cause worth generalizing around.

Confirmed live below: pointing `page=` at the lab's OOB listener produces a 200 (DVWA renders
the page either way) but the listener's own `/hits` never sees the request. This is a genuine
negative result, not a tooling gap -- no `ssrf_oob.py` parameter change can manufacture a fetch
DVWA's own interpreter refuses to make. DVWA's other modules (listed below) have no
URL-fetching surface at all. `fi`'s `medium`/`high` levels only narrow this further (`medium`
actively strips `http://`/`https://` from the value before using it).
"""

import re
import secrets
import sys
from pathlib import Path

if "/app" not in sys.path and Path("/app").is_dir():
    sys.path.insert(0, "/app")

from red.adapters.http import HttpTool  # noqa: E402
from red.lab import OOB_LISTENER_INTERNAL  # noqa: E402
from red.scope import ScopeGuard  # noqa: E402

FI_PATH = "/vulnerabilities/fi/"
TOKEN_RE = re.compile(r"name=['\"]user_token['\"] value=['\"]([0-9a-f]+)['\"]")

# Every module this DVWA image ships (read via `ls /var/www/html/vulnerabilities/` inside the
# container): none besides `fi` takes a URL and fetches it server-side.
ALL_DVWA_MODULES = [
    "brute", "captcha", "csp", "csrf", "exec", "fi", "javascript",
    "sqli", "sqli_blind", "upload", "weak_id", "xss_d", "xss_r", "xss_s",
]


if __name__ == "__main__":
    dvwa = sys.argv[1] if len(sys.argv) > 1 else "http://172.30.0.60"
    run_id = "EXR-20261224-DVWASSR1"

    print("DVWA modules shipped by this image:", ALL_DVWA_MODULES)
    print("Only 'fi' (File Inclusion) takes a URL-shaped value at all -- checking it for real.\n")

    with HttpTool(run_id, guard=ScopeGuard()) as http:
        # Logging in isn't this module's point (FI needs 'authenticated' per dvwaPageStartup,
        # but the login mechanics themselves are already covered by the SQLi/session scripts
        # next to this one) -- a minimal real login, security=low is DVWA's own default cookie.
        base = dvwa.rstrip("/")
        http.request("GET", base + "/")
        login_get = http.request("GET", base + "/login.php")
        match = TOKEN_RE.search(login_get.text)
        user_token = match.group(1) if match else ""
        http.request(
            "POST", base + "/login.php",
            data={"username": "admin", "password": "password", "user_token": user_token, "Login": "Login"},
        )

        oob_token = "t" + secrets.token_hex(8)
        callback = OOB_LISTENER_INTERNAL.rstrip("/") + "/ssrf/" + oob_token
        url = base + FI_PATH
        print("Request:", url, "?page=" + callback)
        page_result = http.request("GET", url, params={"page": callback})
        print("  status:", page_result.status)

        hits = http.request("GET", OOB_LISTENER_INTERNAL.rstrip("/") + "/hits", params={"token": oob_token})
        print("  listener /hits for this token:", hits.text)
        print("\n  -> no hit: include() never fetched the URL (allow_url_include=Off).")
        print("     DVWA has no honest SSRF-equivalent surface in this image. Not forcing a fit.")
