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
import time
import urllib.error
import urllib.request

from .types import DatevError, DatevNotSent, HttpResponse

# Hide the curl.exe console window on Windows — otherwise each SSO call flashes a window
# in the windowed exe.
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: urllib would re-send the Authorization header to the redirect
    target (another origin, or plain http). The 3xx is returned to the client as a response."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def make_urllib_transport(allow_self_signed=False, timeout=30):
    ctx = ssl.create_default_context()
    if allow_self_signed:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirect)

    def transport(method, url, headers, body=None):
        req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
        try:
            with opener.open(req, timeout=timeout) as resp:
                # lower-case keys, like the curl transport (the client looks up "location")
                return HttpResponse(resp.status,
                                    {k.lower(): v for k, v in resp.headers.items()}, resp.read())
        except urllib.error.HTTPError as e:
            # A 4xx/5xx is a normal response we want to inspect (license envelope, 401, …),
            # not an exception — hand the body back to the client for error mapping.
            body_bytes = e.read() if hasattr(e, "read") else b""
            headers_out = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
            return HttpResponse(e.code, headers_out, body_bytes or b"")

    return with_get_retry(transport)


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
    list); bounded timeouts (the single GET retry is ``with_get_retry``); ``--compressed`` shrinks
    big JSON. Status → stdout (``-w``), body → ``out_path`` (``-o``, binary-safe so a fetched PDF
    survives). A request body is passed as a **file** (``--data-binary @<path>``), NOT stdin:
    Negotiate sends an unauthenticated probe first and must **replay** the body on the
    authenticated retry — a streamed stdin body can't be rewound, so a POST/PUT would stall.
    We never forward an Authorization header — SSO does the auth."""
    if curl is None:
        curl = system32_exe("curl.exe")  # absolute path, never the CWD search (L9)
    # --proto/--proto-redir: https only, even if a URL or redirect says otherwise (review H-2).
    args = [curl, "-sS", "--proto", "=https", "--proto-redir", "=https",
            "--http1.1", "--negotiate", "-u", ":",
            "--connect-timeout", "15", "--max-time", "30",
            "--compressed", "-X", method, "-w", "%{http_code}", "-o", out_path]
    # No curl --retry: its HTTP-5xx rules differ per curl version (a 503 on GET was not retried by
    # the CI runners' curl) and it would re-POST a request that may already be committed
    # (duplicate DATEV documents). The one retry of idempotent reads is ``with_get_retry``.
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
    args.append(url)
    return args


# curl exit codes that mean the request never (fully) left: unsupported protocol / init / bad URL /
# could not resolve proxy|host / could not connect / TLS handshake / cert + SSL setup problems /
# bad local cert / auth setup. 28 (timeout), 52, 55, 56, 18 and any other code stay "maybe sent".
CURL_NOT_SENT = frozenset({1, 2, 3, 5, 6, 7, 35, 51, 53, 54, 58, 59, 60, 64, 66, 77, 80, 82, 83, 90, 91})

_TRANSIENT = frozenset({408, 429, 500, 502, 503, 504})


def with_get_retry(once, sleep=time.sleep, delay=2):
    """Wrap a transport: GET/HEAD are retried ONCE after ``delay`` s on a transient HTTP status
    (408/429/500/502/503/504) or a transport failure. Every other method is sent exactly once
    (a POST that got a 5xx may already be committed). Deterministic, independent of curl's version."""
    def call(method, url, headers, body=None):
        if method.upper() not in ("GET", "HEAD"):
            return once(method, url, headers, body)
        try:
            resp = once(method, url, headers, body)
            if resp.status not in _TRANSIENT:
                return resp
        except DatevError:
            pass
        sleep(delay)
        return once(method, url, headers, body)
    return call


def make_curl_sso_transport(allow_self_signed=False, timeout=40, curl=None):
    # Every curl stream goes to a FILE (status via -w, body via -o, headers via -D, stderr too),
    # so we never read through OS pipes. That matters on timeout: subprocess.run(capture_output)
    # re-drains its pipes after killing curl and can block forever if a handle survives; with
    # files there is nothing to drain, so a hung call is killed and surfaced cleanly. timeout (40)
    # > curl's --max-time (30) so curl normally self-reports first; this is the hard backstop.
    def _mk(prefix):
        # mkstemp hands back an OPEN fd; close it right away (we only need the name — curl and
        # our own open() re-open it). Dropping the fd leaked 4 per request and, on Windows,
        # made os.remove fail with a sharing violation (temp files stayed in %TEMP%).
        fd, path = tempfile.mkstemp(prefix=prefix)
        os.close(fd)
        return path

    def transport(method, url, headers, body=None):
        created = []   # everything we create is tracked so ``finally`` removes whatever exists
        try:
            try:                                   # nothing has left yet: any failure is NotSent
                paths = {}
                for k in ("out", "hdr", "status", "err"):
                    paths[k] = _mk(f"datevprobe_{k}_")
                    created.append(paths[k])
                body_path = None
                if body is not None:               # write the body to a re-readable file
                    body_path = _mk("datevprobe_body_")
                    created.append(body_path)
                    with open(body_path, "wb") as bf:
                        bf.write(body)
                args = build_curl_args(method, url, headers, allow_self_signed, paths["out"],
                                       body_path, paths["hdr"], curl)
                sf = open(paths["status"], "wb")
                try:
                    ef = open(paths["err"], "wb")
                    try:
                        proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=sf,
                                                stderr=ef, creationflags=_NO_WINDOW)
                    except BaseException:
                        ef.close()
                        raise
                except BaseException:
                    sf.close()
                    raise
            except OSError as e:                   # (a TypeError etc. is a caller bug: propagate)
                raise DatevNotSent(f"Anfrage nicht gesendet: {e}") from e
            with sf, ef:
                try:
                    proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise DatevError(f"Zeitüberschreitung nach {timeout}s — {method} {url} "
                                     f"ohne Antwort (curl beendet).")
                except BaseException:      # KeyboardInterrupt/SystemExit/thread abort: no orphan curl
                    proc.kill()
                    proc.wait()
                    raise
            rc = proc.returncode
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
                msg = f"SSO/curl fehlgeschlagen: {err or 'kein Statuscode (curl.exe vorhanden?)'}"
                if rc in CURL_NOT_SENT:
                    raise DatevNotSent(msg)    # never left: safe to retry / not "maybe created"
                raise DatevError(msg)
            if rc not in (0, None) and method.upper() in ("GET", "HEAD"):
                # a read that ended abnormally (e.g. 18 partial file) must not look complete;
                # DatevError (not NotSent) so with_get_retry heals it with its single retry.
                raise DatevError(f"unvollständige Antwort (curl {rc})")
            return HttpResponse(status, resp_headers, data)
        finally:
            for p in created:
                try:
                    os.remove(p)
                except OSError:
                    pass

    return with_get_retry(transport)
