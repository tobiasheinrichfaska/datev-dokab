# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""HTTP transports for the DATEVconnect client:
  • make_curl_sso_transport — Windows SSO (Negotiate) as the current user via curl.exe,
    matching how the other DATEV programs authenticate (no username/password needed). This is
    the transport the **in-app** DatevService builds (datev/inapp.py connect()).
  • make_urllib_transport  — stdlib urllib + Basic (the client adds the Basic header); used by
    the standalone probe.
Both tolerate DATEVconnect's self-signed localhost cert when asked. HTTP is injected, so
the client stays testable; the curl ARG construction is a pure, tested helper."""
import os
import ssl
import subprocess
import tempfile
import urllib.error
import urllib.request
from urllib.parse import urlparse

from .types import DatevError, HttpResponse

# Hide the curl.exe console window on Windows — otherwise each SSO call flashes a window
# in the windowed exe.
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: urllib would otherwise forward the Authorization header to the
    redirect target (possibly another host). The 3xx is returned to the caller as a response."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def make_urllib_transport(allow_self_signed=False, timeout=30):
    ctx = ssl.create_default_context()
    if allow_self_signed:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirect())

    def transport(method, url, headers, body=None):
        if urlparse(url or "").scheme.lower() != "https":
            raise DatevError("Nur https-URLs sind erlaubt.")
        req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
        try:
            with opener.open(req, timeout=timeout) as resp:
                return HttpResponse(resp.status, dict(resp.headers.items()), resp.read())
        except urllib.error.HTTPError as e:
            # A 4xx/5xx (and an unfollowed 3xx) is a normal response we want to inspect
            # (license envelope, 401, ...), not an exception.
            body_bytes = e.read() if hasattr(e, "read") else b""
            headers_out = dict(e.headers.items()) if e.headers else {}
            return HttpResponse(e.code, headers_out, body_bytes or b"")

    return transport


def parse_header_dump(text):
    """Last response block of a curl ``-D`` dump → a lowercased header dict (Negotiate makes
    curl emit a 401 block then the final block; we want the final one's headers, e.g. Location)."""
    blocks = [b for b in text.replace("\r\n", "\n").split("\n\n") if b.strip()]
    out = {}
    for line in (blocks[-1].splitlines() if blocks else []):
        if ":" in line and not line.startswith("HTTP/"):
            k, _, v = line.partition(":")
            out[k.strip().lower()] = v.strip()
    return out


def system32_exe(name: str) -> str:
    """Absolute System32 path for a Windows in-box tool (curl.exe, whoami.exe).

    A bare name goes through the CreateProcess search path, which checks the
    CURRENT DIRECTORY before System32 — a planted curl.exe would run with the
    user's SSO (audit 2026-11-03, L9). curl ships in-box since Windows 10 1803;
    the app's MSIX MinVersion is 10.0.17763."""
    root = os.environ.get("SystemRoot") or r"C:\Windows"
    return os.path.join(root, "System32", name)


def build_curl_args(method, url, headers, allow_self_signed, out_path, body_path=None,
                    header_path=None, curl=None):
    """Pure: the curl command line for one SSO request.
    ``--negotiate -u :`` authenticates as the current Windows user; ``--http1.1`` avoids the
    HTTP/2 framing errors that show up as ``http_code 000`` on large bodies (the big documents
    list); bounded timeouts + one retry let a transient drop self-heal; ``--compressed`` shrinks
    big JSON. Status → stdout (``-w``), body → ``out_path`` (``-o``, binary-safe so a fetched PDF
    survives). A request body is passed as a **file** (``--data-binary @<path>``), NOT stdin:
    Negotiate sends an unauthenticated probe first and must **replay** the body on the
    authenticated retry — a streamed stdin body can't be rewound, so a POST/PUT would stall.
    We never forward an Authorization header — SSO does the auth."""
    if curl is None:
        curl = system32_exe("curl.exe")  # absolute path, never the CWD search (L9)
    # --proto/--proto-redir: https only, even if a URL or redirect says otherwise (review H-2).
    # -q must be the FIRST arg: it makes curl ignore any .curlrc (planted config).
    args = [curl, "-q", "-sS", "--proto", "=https", "--proto-redir", "=https",
            "--http1.1", "--negotiate", "-u", ":",
            "--connect-timeout", "15", "--max-time", "30"]
    if str(method).upper() in ("GET", "HEAD"):   # retry only idempotent reads, never writes
        args += ["--retry", "1", "--retry-connrefused", "--retry-delay", "2"]
    args += ["--compressed", "-X", method, "-w", "%{http_code}", "-o", out_path]
    if header_path is not None:
        args += ["-D", header_path]     # dump response headers (Location carries a created id)
    if allow_self_signed:
        args.append("-k")
    for key, value in (headers or {}).items():
        if key.lower() == "authorization":
            continue
        args += ["-H", f"{key}: {value}"]
    if body_path is not None:
        # Disable Expect:100-continue — DATEVconnect may not answer it, which stalls the POST
        # until curl's internal 1s fallback (and on some stacks longer); send the body straight.
        args += ["-H", "Expect:", "--data-binary", "@" + body_path]
    args += ["--", url]
    return args


def make_curl_sso_transport(allow_self_signed=False, timeout=40, curl=None, popen=None):
    # Every curl stream goes to a FILE (status via -w, body via -o, headers via -D, stderr too),
    # so we never read through OS pipes. That matters on timeout: subprocess.run(capture_output)
    # re-drains its pipes after killing curl and can block forever if a handle survives; with
    # files there is nothing to drain, so a hung call is killed and surfaced cleanly. timeout (40)
    # > curl's --max-time (30) so curl normally self-reports first; this is the hard backstop.
    # All temp files live in one private TemporaryDirectory, removed on every exit path.
    # ``popen`` is an injection seam for tests (default subprocess.Popen).
    def transport(method, url, headers, body=None):
        run = popen or subprocess.Popen
        with tempfile.TemporaryDirectory(prefix="datevprobe_") as tmp:
            paths = {k: os.path.join(tmp, k) for k in ("out", "hdr", "status", "err")}
            for pth in paths.values():
                open(pth, "wb").close()
            body_path = None
            if body is not None:                   # write the body to a re-readable file
                body_path = os.path.join(tmp, "body")
                with open(body_path, "wb") as bf:
                    bf.write(body)
            args = build_curl_args(method, url, headers, allow_self_signed, paths["out"],
                                   body_path, paths["hdr"], curl)
            with open(paths["status"], "wb") as sf, open(paths["err"], "wb") as ef:
                proc = run(args, stdin=subprocess.DEVNULL, stdout=sf, stderr=ef,
                           creationflags=_NO_WINDOW)
                try:
                    proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise DatevError(f"Zeitüberschreitung nach {timeout}s — {method} {url} "
                                     f"ohne Antwort (curl beendet).")
            with open(paths["status"], "rb") as f:
                status_text = f.read().decode("ascii", "ignore").strip()[-3:]
            status = int(status_text) if status_text.isdigit() else 0
            with open(paths["out"], "rb") as f:
                data = f.read()
            with open(paths["hdr"], "r", encoding="utf-8", errors="replace") as f:
                resp_headers = parse_header_dump(f.read())
            if status == 0:  # curl itself failed (no HTTP exchange) — surface its stderr
                with open(paths["err"], "rb") as f:
                    err = f.read().decode("utf-8", "replace").strip()
                raise DatevError(f"SSO/curl fehlgeschlagen: {err or 'kein Statuscode (curl.exe vorhanden?)'}")
            return HttpResponse(status, resp_headers, data)

    return transport
