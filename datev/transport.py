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
import http.client
import math
import os
import re
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

from .types import DatevError, DatevNotSent, DatevResponseTooLarge, HttpResponse, clean_text

# Response size cap (R21-1): a hostile / man-in-the-middle server must not be able to fill memory or disk. Both
# transports take ``max_response_bytes`` (default 256 MiB: far above any real document PDF, far below "disk full");
# a body over the cap raises ``DatevResponseTooLarge`` (see ``datev.types``: status None, counts as "maybe sent"
# for a write, never as "not sent"). curl: ``--max-filesize`` (only works when the server announces a length) AND a
# ``getsize`` check of the ``-o`` temp file before it is read into memory. Residual risk (documented): a body
# that is sent without a length or inflated by ``--compressed`` can occupy the temp directory up to the
# ``--max-time`` (30 s) before the check runs; that is why document-file downloads (``Accept:
# application/octet-stream``) are fetched WITHOUT ``--compressed`` (a PDF does not shrink anyway), which removes
# the decompression-bomb case where the cap cannot bound the disk use. JSON calls keep ``--compressed``.
DEFAULT_MAX_RESPONSE_BYTES = 256 * 1024 * 1024


def _check_cap(max_response_bytes):
    if (isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int)
            or max_response_bytes <= 0):
        raise DatevError(f"Ungültiges max_response_bytes: {max_response_bytes!r} (ganze Zahl > 0 erwartet)")
    return max_response_bytes


def _too_large(cap):
    return DatevResponseTooLarge(f"Antwort größer als {cap} Bytes - abgebrochen.")


# Hide the curl.exe console window on Windows — otherwise each SSO call flashes a window
# in the windowed exe.
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class _Refused(DatevNotSent):
    """A DETERMINISTIC pre-flight refusal (R17-3): the request itself is invalid (bad URL / method / header), so
    nothing was sent and sending it again can only fail the same way. ``with_get_retry`` never retries it, unlike
    a transient ``DatevNotSent`` (curl could not connect), which it still retries once."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: urllib would re-send the Authorization header to the redirect
    target (another origin, or plain http). The 3xx is returned to the client as a response."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def make_urllib_transport(allow_self_signed=False, timeout=30,
                          max_response_bytes=DEFAULT_MAX_RESPONSE_BYTES):
    cap = _check_cap(max_response_bytes)
    ctx = ssl.create_default_context()
    if allow_self_signed:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirect)

    def transport(method, url, headers, body=None):
        bad = False
        try:
            req = urllib.request.Request(url, data=body, method=method, headers=_with_identity(headers))
        except ValueError:                 # (R17-1) validated already; never echo the value
            bad = True
        if bad:                            # raised OUTSIDE the except block: no __context__ with the URL text
            _refuse("Adresse")
        try:
            with opener.open(req, timeout=timeout) as resp:
                # lower-case keys, like the curl transport (the client looks up "location")
                return HttpResponse(resp.status,
                                    {k.lower(): v for k, v in resp.headers.items()}, _read_capped(resp, cap))
        except DatevResponseTooLarge:
            raise
        except urllib.error.HTTPError as e:
            # A 4xx/5xx is a normal response we want to inspect (license envelope, 401, …),
            # not an exception — hand the body back to the client for error mapping.
            try:
                try:
                    body_bytes = _read_capped(e, cap) if hasattr(e, "read") else b""
                except http.client.IncompleteRead as ir:
                    body_bytes = ir.partial          # the status is the answer; keep what arrived
                except (http.client.HTTPException, OSError):
                    body_bytes = b""
                headers_out = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
            finally:
                e.close()      # an unclosed HTTPError is a ResourceWarning (its body is a temp file)
            return HttpResponse(e.code, headers_out, body_bytes or b"")
        except (http.client.InvalidURL, UnicodeEncodeError):
            # (R17-1) http.client validates the request target / encodes the request line and the header values BEFORE it
            # connects (putrequest / putheader), so these two can only mean "nothing was sent". Every other
            # HTTPException / ValueError may come from the response phase and keeps its maybe-sent meaning.
            bad = True
        except (http.client.HTTPException, ssl.SSLError) as e:
            # BadStatusLine / IncompleteRead are HTTPException (NOT OSError), so they escaped both
            # with_get_retry and create_document's DatevError handling; a DatevError is retried (GET/HEAD)
            # and a failed POST /documents becomes DatevMaybeCreated.
            raise DatevError(f"Transportfehler: {type(e).__name__}") from e
        _refuse("Adresse")                 # only reached with ``bad`` set by the pre-connect errors above

    retrying = with_get_retry(transport)

    def checked(method, url, headers, body=None):
        # (R16-I3) urllib's default opener also reads file:// (a local file), ftp:// and data:. Only http(s) is a DATEV
        # transport; refuse the rest before any I/O and outside the GET retry. (http stays: the probe uses loopback.)
        # (R17-1) the same pre-flight checks as the curl transport, plus what http.client would only reject later
        # (non-ASCII URL, a header value outside latin-1) or not at all (NUL in a header value was SENT).
        _validate_request(method, url, headers, urllib_mode=True)
        return retrying(method, url, headers, body)

    return checked


_CHUNK = 64 * 1024


def _read_capped(resp, cap):
    """(R22-2) Read in 64 KiB chunks and count: memory grows with what actually arrives, never with ``cap + 1`` up
    front (a 2-byte body must not allocate 256 MiB)."""
    chunks = []
    total = 0
    while True:
        chunk = resp.read(min(_CHUNK, cap + 1 - total))
        if not chunk:
            break
        total += len(chunk)
        if total > cap:
            raise _too_large(cap)
        chunks.append(chunk)
    return b"".join(chunks)


def parse_header_dump(text):
    """Final response of a curl ``-D`` dump → a lowercased header dict (Negotiate makes curl emit a
    401 block then the final block; we want the final one's headers, e.g. Location). The final
    response is the LAST block that starts with ``HTTP/`` plus every non-``HTTP/`` block after it:
    those are the trailers of a chunked answer (curl dumps them as a separate blank-line block),
    which must not replace the headers (Location!) that came before them."""
    blocks = [b for b in text.replace("\r\n", "\n").split("\n\n") if b.strip()]
    start = max(len(blocks) - 1, 0)        # no status line anywhere: the last block, as before
    for i, block in enumerate(blocks):
        if block.lstrip().startswith("HTTP/"):
            start = i
    out = {}
    for block in blocks[start:]:
        for line in block.split("\n"):    # (R21-3) NOT splitlines(): it also splits on \x0b \x0c \x1c-\x1e \x85 U+2028/2029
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


# curl ``-w`` write-out: HTTP status, seconds until the TLS handshake finished (0 = it never did,
# so no request byte can have left; https only, ``--proto =https``) and the request bytes sent.
# curl prints the numbers C-locale ("0.000000") and still prints them when the transfer failed
# ("000 0.000000 0"). time_appconnect needs curl >= 7.19 (Windows' in-box curl is 7.55+).
WRITE_OUT = "%{http_code} %{time_appconnect} %{size_upload}"


_HEADER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")     # an RFC 7230 token, never starting with '@' / '-'
_METHOD = re.compile(r"[A-Za-z]+")                            # an HTTP method: letters only (no CR/LF/space/option)
_BAD_VALUE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")             # C0 controls + DEL (a TAB is legal in a header value)
_BAD_URL = re.compile(r"[\x00-\x20\x7f]")                        # control characters and whitespace
_BAD_PATH = re.compile(r"[\x00\r\n]")                            # NUL / CR / LF can never be part of a file name


def _refuse(what):
    # (R16-1) nothing of the refused value is echoed
    raise _Refused(f"Anfrage nicht gesendet: ungültiger {what}.")


def _validate_request(method, url, headers, *, urllib_mode):
    """Pure pre-flight check shared by both transports: raises ``_Refused`` (a ``DatevNotSent``, nothing echoed) before any
    I/O. (R15-F2) untrusted text must never become a curl OPTION or an '@file' read: the URL must be https:// (a leading
    '-' / '@' can't pass) and goes after ``--url``; a header NAME is a token (curl reads ``-H @file``). (R16-1) A CR/LF in
    a header VALUE or the METHOD makes the client send extra headers / split the request line, a NUL makes Popen raise a
    raw ValueError. (R17-1) The urllib transport (probe only: http or https) gets the same checks plus ASCII-only URLs
    and latin-1 header values, which is all http.client can encode; curl percent-encodes a non-ASCII URL itself."""
    if urllib_mode:
        scheme_ok = isinstance(url, str) and url.lower().startswith(("http://", "https://"))
    else:
        scheme_ok = isinstance(url, str) and url.startswith("https://")
    if not scheme_ok or _BAD_URL.search(url):
        raise _Refused("Anfrage nicht gesendet: ungültige Adresse (nur "
                       + ("http:// oder https://" if urllib_mode else "https://") + ").")
    if urllib_mode and not url.isascii():
        _refuse("Adresse")
    if not isinstance(method, str) or not _METHOD.fullmatch(method):
        _refuse("Methodenname")
    for key, value in (headers or {}).items():
        if not isinstance(key, str) or not _HEADER_NAME.fullmatch(key):
            raise _Refused("Anfrage nicht gesendet: ungültiger Header-Name.")
        if not isinstance(value, str) or _BAD_VALUE.search(value) or (urllib_mode and not _latin1(value)):
            _refuse("Header-Wert")


def _latin1(text):
    try:
        text.encode("latin-1")
    except UnicodeEncodeError:
        return False
    return True


def _num(token):
    """A finite, non-negative number from a write-out token, else None (never guess)."""
    try:
        v = float(token)
    except ValueError:
        return None
    return v if math.isfinite(v) and v >= 0 else None


def parse_write_out(text):
    """Pure: ``(status, time_appconnect, size_upload)`` from the ``-w`` text. ``status`` is 0 unless
    the first token is exactly three digits (empty / partial / garbage output => 0); a missing or
    unparseable number is ``None`` (callers must then stay conservative: "maybe sent")."""
    tokens = text.split()
    first = tokens[0] if tokens else ""
    status = int(first) if len(first) == 3 and first.isascii() and first.isdigit() else 0
    appconnect = _num(tokens[1]) if len(tokens) > 1 else None
    size_upload = _num(tokens[2]) if len(tokens) > 2 else None
    return status, appconnect, size_upload


def _wants_raw(headers):
    """A document-file download (``Accept: application/octet-stream``): fetched without ``--compressed`` (R21-1)."""
    for k, v in (headers or {}).items():
        if k.lower() == "accept" and isinstance(v, str) and v.strip().lower() == "application/octet-stream":
            return True
    return False


def _with_identity(headers):
    """(R22-6) A raw document download asks for ``Accept-Encoding: identity`` (unless the caller set its own), so a
    gzipping server cannot hand back bytes that neither transport decodes."""
    out = dict(headers or {})
    if _wants_raw(out) and not any(isinstance(k, str) and k.lower() == "accept-encoding" for k in out):
        out["Accept-Encoding"] = "identity"
    return out


def build_curl_args(method, url, headers, allow_self_signed, out_path, body_path=None,
                    header_path=None, curl=None, max_time=30, max_filesize=None):
    """Pure: the curl command line for one SSO request.
    ``--negotiate -u :`` authenticates as the current Windows user; ``--http1.1`` avoids the
    HTTP/2 framing errors that show up as ``http_code 000`` on large bodies (the big documents
    list); bounded timeouts (the single GET retry is ``with_get_retry``); ``--compressed`` shrinks
    big JSON. Status + timings → stdout (``-w``, see ``WRITE_OUT``), body → ``out_path`` (``-o``, binary-safe so a fetched PDF
    survives). A request body is passed as a **file** (``--data-binary @<path>``), NOT stdin:
    Negotiate sends an unauthenticated probe first and must **replay** the body on the
    authenticated retry — a streamed stdin body can't be rewound, so a POST/PUT would stall.
    We never forward an Authorization header — SSO does the auth."""
    _validate_request(method, url, headers, urllib_mode=False)
    for p in (out_path, body_path, header_path, curl):
        if p is not None and (not isinstance(p, str) or _BAD_PATH.search(p)):
            _refuse("Dateipfad")
    if curl is None:
        curl = system32_exe("curl.exe")  # absolute path, never the CWD search (L9)
    # --proto/--proto-redir: https only, even if a URL or redirect says otherwise (review H-2).
    # HEAD is ``-I`` (``-X HEAD`` makes curl wait for a body the server never sends -> rc 18);
    # ``-I`` writes the headers into the ``-o`` file, which the transport discards for HEAD.
    verb = ["-I"] if method.upper() == "HEAD" else ["-X", method]
    if isinstance(max_time, bool) or not isinstance(max_time, (int, float)) or not max_time > 0:
        _refuse("max_time")
    args = [curl, "-q",      # (T2) FIRST argument: never read _curlrc/.curlrc (a planted file could add options)
            "-sS", "--proto", "=https", "--proto-redir", "=https",
            "--http1.1", "--negotiate", "-u", ":",
            "--globoff",      # (R16-2) no {a,b} / [1-3] expansion: one URL is one request
            "--connect-timeout", "15", "--max-time", _fmt_max_time(max_time),
            *([] if _wants_raw(headers) else ["--compressed"]),
            *verb, "-w", WRITE_OUT, "-o", out_path]
    if max_filesize is not None:
        args += ["--max-filesize", str(_check_cap(max_filesize))]
    # No curl --retry: its HTTP-5xx rules differ per curl version (a 503 on GET was not retried by
    # the CI runners' curl) and it would re-POST a request that may already be committed
    # (duplicate DATEV documents). The one retry of idempotent reads is ``with_get_retry``.
    if header_path is not None:
        args += ["-D", header_path]     # dump response headers (Location carries a created id)
    if allow_self_signed:
        args.append("-k")
    for key, value in _with_identity(headers).items():
        if key.lower() == "authorization":
            continue
        args += ["-H", f"{key}: {value}"]
    if body_path is not None:
        # Disable Expect:100-continue — DATEVconnect may not answer it, which stalls the POST
        # until curl's internal 1s fallback (and on some stacks longer); send the body straight.
        args += ["-H", "Expect:", "--data-binary", "@" + body_path]
    args += ["--url", url]
    return args


# curl exit codes that mean the request never (fully) left: unsupported protocol / init / bad URL /
# could not resolve proxy|host / could not connect / TLS handshake / cert + SSL setup problems /
# bad local cert / auth setup. 28 (timeout), 52, 55, 56, 18 and any other code stay "maybe sent" —
# except a 28 whose TLS handshake never completed (``time_appconnect`` 0, nothing uploaded): see
# ``_never_sent``.
CURL_NOT_SENT = frozenset({1, 2, 3, 5, 6, 7, 35, 51, 53, 54, 58, 59, 60, 64, 66, 77, 80, 82, 83, 90, 91})

def _never_sent(rc, appconnect, size_upload):
    """curl timed out (28) before the TLS handshake completed and uploaded nothing: connect-phase
    timeout, the request cannot have reached the server. Unknown timings => False (maybe sent)."""
    return rc == 28 and appconnect == 0 and size_upload == 0


_TRANSIENT = frozenset({408, 429, 500, 502, 503, 504})


def with_get_retry(once, sleep=time.sleep, delay=2):
    """Wrap a transport: GET/HEAD are retried ONCE after ``delay`` s on a transient HTTP status
    (408/429/500/502/503/504) or a transport failure (``DatevError`` from the curl transport and, for ``http.client`` errors, from the urllib one;
    ``OSError`` from urllib). Every other method is sent exactly once
    (a POST that got a 5xx may already be committed). Deterministic, independent of curl's version."""
    def call(method, url, headers, body=None):
        if method.upper() not in ("GET", "HEAD"):
            return once(method, url, headers, body)
        try:
            resp = once(method, url, headers, body)
            if resp.status not in _TRANSIENT:
                return resp
        except DatevResponseTooLarge:    # (R21-1) a hostile server would only repeat it
            raise
        except _Refused:                 # (R17-3) a deterministic refusal fails the same way again: no 2 s wait
            raise
        except (DatevError, OSError):    # urllib raises URLError/ConnectionResetError (OSError)
            pass
        sleep(delay)
        return once(method, url, headers, body)
    return call


_CURL_ERR_MAX = 500


def _decode_stderr(raw):
    """curl stderr bytes as text (R23-3): UTF-8 when valid, else cp1252 (the Windows ANSI code page; undefined bytes
    become U+FFFD) - a German message with an umlaut must not turn into replacement characters."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp1252", "replace")


def _curl_max_time(timeout):
    """curl ``--max-time`` for a Python wait of ``timeout`` s: 75 % below 20 s, else ``timeout - 10``
    but never below 15 (monotonic: a larger timeout never gives a smaller max_time)."""
    if timeout >= 20:
        return max(timeout - 10, 15)
    return max(timeout * 0.75, 0.001)


def _fmt_max_time(max_time):
    """Plain decimal (no exponent), at most 3 decimals; never "0" (curl reads 0 as no limit)."""
    text = f"{max_time:.3f}".rstrip("0").rstrip(".")
    return text if text and float(text) > 0 else "0.001"


def _mk(prefix, created):
    # mkstemp hands back an OPEN fd; close it right away (we only need the name — curl and
    # our own open() re-open it). Dropping the fd leaked 4 per request and, on Windows,
    # made os.remove fail with a sharing violation (temp files stayed in %TEMP%).
    # The path is registered in ``created`` BEFORE the close, so an interrupt anywhere after
    # mkstemp still gets the file removed by the caller's ``finally``.
    fd, path = tempfile.mkstemp(prefix=prefix)
    created.append(path)
    os.close(fd)
    return path


def _prepare_curl_call(method, url, headers, body, allow_self_signed, curl, max_time, cap, created):
    """(R23-6) Everything before curl starts: the temp files for the response streams (and the request body, written
    to a re-readable file), then the argv from ``build_curl_args`` (which refuses invalid input as ``DatevNotSent``).
    Returns ``(args, paths)``; every temp file is registered in ``created`` for the caller's cleanup."""
    paths = {}
    for k in ("out", "hdr", "status", "err"):
        paths[k] = _mk(f"datevprobe_{k}_", created)
    body_path = None
    if body is not None:               # write the body to a re-readable file
        body_path = _mk("datevprobe_body_", created)
        with open(body_path, "wb") as bf:
            bf.write(body)
    args = build_curl_args(method, url, headers, allow_self_signed, paths["out"],
                           body_path, paths["hdr"], curl, max_time=max_time,
                           max_filesize=cap)
    return args, paths


def make_curl_sso_transport(allow_self_signed=False, timeout=40, curl=None,
                            max_response_bytes=DEFAULT_MAX_RESPONSE_BYTES):
    # Every curl stream goes to a FILE (status via -w, body via -o, headers via -D, stderr too),
    # so we never read through OS pipes. That matters on timeout: subprocess.run(capture_output)
    # re-drains its pipes after killing curl and can block forever if a handle survives; with
    # files there is nothing to drain, so a hung call is killed and surfaced cleanly. timeout (40)
    # > curl's --max-time (30) so curl normally self-reports first; this is the hard backstop.
    # (T1) curl's --max-time is derived from ``timeout`` and stays below it (the Python wait is the backstop).
    if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
            or not (0 < timeout < float("inf"))):
        # (None would otherwise surface as a raw TypeError at construction; there is no "no timeout" mode)
        raise DatevError(f"Ungültiges timeout: {timeout!r} (Zahl > 0 erwartet)")
    max_time = _curl_max_time(timeout)
    cap = _check_cap(max_response_bytes)

    def transport(method, url, headers, body=None):
        bad = False
        try:
            req = urllib.request.Request(url, data=body, method=method, headers=_with_identity(headers))
        except ValueError:                 # (R17-1) validated already; never echo the value
            bad = True
        if bad:                            # raised OUTSIDE the except block: no __context__ with the URL text
            _refuse("Adresse")
        try:
            with opener.open(req, timeout=timeout) as resp:
                # lower-case keys, like the curl transport (the client looks up "location")
                return HttpResponse(resp.status,
                                    {k.lower(): v for k, v in resp.headers.items()}, _read_capped(resp, cap))
        except DatevResponseTooLarge:
            raise
        except urllib.error.HTTPError as e:
            # A 4xx/5xx is a normal response we want to inspect (license envelope, 401, …),
            # not an exception — hand the body back to the client for error mapping.
            try:
                try:
                    body_bytes = _read_capped(e, cap) if hasattr(e, "read") else b""
                except http.client.IncompleteRead as ir:
                    body_bytes = ir.partial          # the status is the answer; keep what arrived
                except (http.client.HTTPException, OSError):
                    body_bytes = b""
                headers_out = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
            finally:
                e.close()      # an unclosed HTTPError is a ResourceWarning (its body is a temp file)
            return HttpResponse(e.code, headers_out, body_bytes or b"")
        except (http.client.InvalidURL, UnicodeEncodeError):
            # (R17-1) http.client validates the request target / encodes the request line and the header values BEFORE it
            # connects (putrequest / putheader), so these two can only mean "nothing was sent". Every other
            # HTTPException / ValueError may come from the response phase and keeps its maybe-sent meaning.
            bad = True
        except (http.client.HTTPException, ssl.SSLError) as e:
            # BadStatusLine / IncompleteRead are HTTPException (NOT OSError), so they escaped both
            # with_get_retry and create_document's DatevError handling; a DatevError is retried (GET/HEAD)
            # and a failed POST /documents becomes DatevMaybeCreated.
            raise DatevError(f"Transportfehler: {type(e).__name__}") from e
        _refuse("Adresse")                 # only reached with ``bad`` set by the pre-connect errors above

    retrying = with_get_retry(transport)

    def checked(method, url, headers, body=None):
        # (R16-I3) urllib's default opener also reads file:// (a local file), ftp:// and data:. Only http(s) is a DATEV
        # transport; refuse the rest before any I/O and outside the GET retry. (http stays: the probe uses loopback.)
        # (R17-1) the same pre-flight checks as the curl transport, plus what http.client would only reject later
        # (non-ASCII URL, a header value outside latin-1) or not at all (NUL in a header value was SENT).
        _validate_request(method, url, headers, urllib_mode=True)
        return retrying(method, url, headers, body)

    return checked


_CHUNK = 64 * 1024


def _read_capped(resp, cap):
    """(R22-2) Read in 64 KiB chunks and count: memory grows with what actually arrives, never with ``cap + 1`` up
    front (a 2-byte body must not allocate 256 MiB)."""
    chunks = []
    total = 0
    while True:
        chunk = resp.read(min(_CHUNK, cap + 1 - total))
        if not chunk:
            break
        total += len(chunk)
        if total > cap:
            raise _too_large(cap)
        chunks.append(chunk)
    return b"".join(chunks)


def parse_header_dump(text):
    """Final response of a curl ``-D`` dump → a lowercased header dict (Negotiate makes curl emit a
    401 block then the final block; we want the final one's headers, e.g. Location). The final
    response is the LAST block that starts with ``HTTP/`` plus every non-``HTTP/`` block after it:
    those are the trailers of a chunked answer (curl dumps them as a separate blank-line block),
    which must not replace the headers (Location!) that came before them."""
    blocks = [b for b in text.replace("\r\n", "\n").split("\n\n") if b.strip()]
    start = max(len(blocks) - 1, 0)        # no status line anywhere: the last block, as before
    for i, block in enumerate(blocks):
        if block.lstrip().startswith("HTTP/"):
            start = i
    out = {}
    for block in blocks[start:]:
        for line in block.split("\n"):    # (R21-3) NOT splitlines(): it also splits on \x0b \x0c \x1c-\x1e \x85 U+2028/2029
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


# curl ``-w`` write-out: HTTP status, seconds until the TLS handshake finished (0 = it never did,
# so no request byte can have left; https only, ``--proto =https``) and the request bytes sent.
# curl prints the numbers C-locale ("0.000000") and still prints them when the transfer failed
# ("000 0.000000 0"). time_appconnect needs curl >= 7.19 (Windows' in-box curl is 7.55+).
WRITE_OUT = "%{http_code} %{time_appconnect} %{size_upload}"


_HEADER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")     # an RFC 7230 token, never starting with '@' / '-'
_METHOD = re.compile(r"[A-Za-z]+")                            # an HTTP method: letters only (no CR/LF/space/option)
_BAD_VALUE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")             # C0 controls + DEL (a TAB is legal in a header value)
_BAD_URL = re.compile(r"[\x00-\x20\x7f]")                        # control characters and whitespace
_BAD_PATH = re.compile(r"[\x00\r\n]")                            # NUL / CR / LF can never be part of a file name


def _refuse(what):
    # (R16-1) nothing of the refused value is echoed
    raise _Refused(f"Anfrage nicht gesendet: ungültiger {what}.")


def _validate_request(method, url, headers, *, urllib_mode):
    """Pure pre-flight check shared by both transports: raises ``_Refused`` (a ``DatevNotSent``, nothing echoed) before any
    I/O. (R15-F2) untrusted text must never become a curl OPTION or an '@file' read: the URL must be https:// (a leading
    '-' / '@' can't pass) and goes after ``--url``; a header NAME is a token (curl reads ``-H @file``). (R16-1) A CR/LF in
    a header VALUE or the METHOD makes the client send extra headers / split the request line, a NUL makes Popen raise a
    raw ValueError. (R17-1) The urllib transport (probe only: http or https) gets the same checks plus ASCII-only URLs
    and latin-1 header values, which is all http.client can encode; curl percent-encodes a non-ASCII URL itself."""
    if urllib_mode:
        scheme_ok = isinstance(url, str) and url.lower().startswith(("http://", "https://"))
    else:
        scheme_ok = isinstance(url, str) and url.startswith("https://")
    if not scheme_ok or _BAD_URL.search(url):
        raise _Refused("Anfrage nicht gesendet: ungültige Adresse (nur "
                       + ("http:// oder https://" if urllib_mode else "https://") + ").")
    if urllib_mode and not url.isascii():
        _refuse("Adresse")
    if not isinstance(method, str) or not _METHOD.fullmatch(method):
        _refuse("Methodenname")
    for key, value in (headers or {}).items():
        if not isinstance(key, str) or not _HEADER_NAME.fullmatch(key):
            raise _Refused("Anfrage nicht gesendet: ungültiger Header-Name.")
        if not isinstance(value, str) or _BAD_VALUE.search(value) or (urllib_mode and not _latin1(value)):
            _refuse("Header-Wert")


def _latin1(text):
    try:
        text.encode("latin-1")
    except UnicodeEncodeError:
        return False
    return True


def _num(token):
    """A finite, non-negative number from a write-out token, else None (never guess)."""
    try:
        v = float(token)
    except ValueError:
        return None
    return v if math.isfinite(v) and v >= 0 else None


def parse_write_out(text):
    """Pure: ``(status, time_appconnect, size_upload)`` from the ``-w`` text. ``status`` is 0 unless
    the first token is exactly three digits (empty / partial / garbage output => 0); a missing or
    unparseable number is ``None`` (callers must then stay conservative: "maybe sent")."""
    tokens = text.split()
    first = tokens[0] if tokens else ""
    status = int(first) if len(first) == 3 and first.isascii() and first.isdigit() else 0
    appconnect = _num(tokens[1]) if len(tokens) > 1 else None
    size_upload = _num(tokens[2]) if len(tokens) > 2 else None
    return status, appconnect, size_upload


def _wants_raw(headers):
    """A document-file download (``Accept: application/octet-stream``): fetched without ``--compressed`` (R21-1)."""
    for k, v in (headers or {}).items():
        if k.lower() == "accept" and isinstance(v, str) and v.strip().lower() == "application/octet-stream":
            return True
    return False


def _with_identity(headers):
    """(R22-6) A raw document download asks for ``Accept-Encoding: identity`` (unless the caller set its own), so a
    gzipping server cannot hand back bytes that neither transport decodes."""
    out = dict(headers or {})
    if _wants_raw(out) and not any(isinstance(k, str) and k.lower() == "accept-encoding" for k in out):
        out["Accept-Encoding"] = "identity"
    return out


def build_curl_args(method, url, headers, allow_self_signed, out_path, body_path=None,
                    header_path=None, curl=None, max_time=30, max_filesize=None):
    """Pure: the curl command line for one SSO request.
    ``--negotiate -u :`` authenticates as the current Windows user; ``--http1.1`` avoids the
    HTTP/2 framing errors that show up as ``http_code 000`` on large bodies (the big documents
    list); bounded timeouts (the single GET retry is ``with_get_retry``); ``--compressed`` shrinks
    big JSON. Status + timings → stdout (``-w``, see ``WRITE_OUT``), body → ``out_path`` (``-o``, binary-safe so a fetched PDF
    survives). A request body is passed as a **file** (``--data-binary @<path>``), NOT stdin:
    Negotiate sends an unauthenticated probe first and must **replay** the body on the
    authenticated retry — a streamed stdin body can't be rewound, so a POST/PUT would stall.
    We never forward an Authorization header — SSO does the auth."""
    _validate_request(method, url, headers, urllib_mode=False)
    for p in (out_path, body_path, header_path, curl):
        if p is not None and (not isinstance(p, str) or _BAD_PATH.search(p)):
            _refuse("Dateipfad")
    if curl is None:
        curl = system32_exe("curl.exe")  # absolute path, never the CWD search (L9)
    # --proto/--proto-redir: https only, even if a URL or redirect says otherwise (review H-2).
    # HEAD is ``-I`` (``-X HEAD`` makes curl wait for a body the server never sends -> rc 18);
    # ``-I`` writes the headers into the ``-o`` file, which the transport discards for HEAD.
    verb = ["-I"] if method.upper() == "HEAD" else ["-X", method]
    if isinstance(max_time, bool) or not isinstance(max_time, (int, float)) or not max_time > 0:
        _refuse("max_time")
    args = [curl, "-q",      # (T2) FIRST argument: never read _curlrc/.curlrc (a planted file could add options)
            "-sS", "--proto", "=https", "--proto-redir", "=https",
            "--http1.1", "--negotiate", "-u", ":",
            "--globoff",      # (R16-2) no {a,b} / [1-3] expansion: one URL is one request
            "--connect-timeout", "15", "--max-time", _fmt_max_time(max_time),
            *([] if _wants_raw(headers) else ["--compressed"]),
            *verb, "-w", WRITE_OUT, "-o", out_path]
    if max_filesize is not None:
        args += ["--max-filesize", str(_check_cap(max_filesize))]
    # No curl --retry: its HTTP-5xx rules differ per curl version (a 503 on GET was not retried by
    # the CI runners' curl) and it would re-POST a request that may already be committed
    # (duplicate DATEV documents). The one retry of idempotent reads is ``with_get_retry``.
    if header_path is not None:
        args += ["-D", header_path]     # dump response headers (Location carries a created id)
    if allow_self_signed:
        args.append("-k")
    for key, value in _with_identity(headers).items():
        if key.lower() == "authorization":
            continue
        args += ["-H", f"{key}: {value}"]
    if body_path is not None:
        # Disable Expect:100-continue — DATEVconnect may not answer it, which stalls the POST
        # until curl's internal 1s fallback (and on some stacks longer); send the body straight.
        args += ["-H", "Expect:", "--data-binary", "@" + body_path]
    args += ["--url", url]
    return args


# curl exit codes that mean the request never (fully) left: unsupported protocol / init / bad URL /
# could not resolve proxy|host / could not connect / TLS handshake / cert + SSL setup problems /
# bad local cert / auth setup. 28 (timeout), 52, 55, 56, 18 and any other code stay "maybe sent" —
# except a 28 whose TLS handshake never completed (``time_appconnect`` 0, nothing uploaded): see
# ``_never_sent``.
CURL_NOT_SENT = frozenset({1, 2, 3, 5, 6, 7, 35, 51, 53, 54, 58, 59, 60, 64, 66, 77, 80, 82, 83, 90, 91})

def _never_sent(rc, appconnect, size_upload):
    """curl timed out (28) before the TLS handshake completed and uploaded nothing: connect-phase
    timeout, the request cannot have reached the server. Unknown timings => False (maybe sent)."""
    return rc == 28 and appconnect == 0 and size_upload == 0


_TRANSIENT = frozenset({408, 429, 500, 502, 503, 504})


def with_get_retry(once, sleep=time.sleep, delay=2):
    """Wrap a transport: GET/HEAD are retried ONCE after ``delay`` s on a transient HTTP status
    (408/429/500/502/503/504) or a transport failure (``DatevError`` from the curl transport and, for ``http.client`` errors, from the urllib one;
    ``OSError`` from urllib). Every other method is sent exactly once
    (a POST that got a 5xx may already be committed). Deterministic, independent of curl's version."""
    def call(method, url, headers, body=None):
        if method.upper() not in ("GET", "HEAD"):
            return once(method, url, headers, body)
        try:
            resp = once(method, url, headers, body)
            if resp.status not in _TRANSIENT:
                return resp
        except DatevResponseTooLarge:    # (R21-1) a hostile server would only repeat it
            raise
        except _Refused:                 # (R17-3) a deterministic refusal fails the same way again: no 2 s wait
            raise
        except (DatevError, OSError):    # urllib raises URLError/ConnectionResetError (OSError)
            pass
        sleep(delay)
        return once(method, url, headers, body)
    return call


_CURL_ERR_MAX = 500


def _decode_stderr(raw):
    """curl stderr bytes as text (R23-3): UTF-8 when valid, else cp1252 (the Windows ANSI code page; undefined bytes
    become U+FFFD) - a German message with an umlaut must not turn into replacement characters."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp1252", "replace")


def _curl_max_time(timeout):
    """curl ``--max-time`` for a Python wait of ``timeout`` s: 75 % below 20 s, else ``timeout - 10``
    but never below 15 (monotonic: a larger timeout never gives a smaller max_time)."""
    if timeout >= 20:
        return max(timeout - 10, 15)
    return max(timeout * 0.75, 0.001)


def _fmt_max_time(max_time):
    """Plain decimal (no exponent), at most 3 decimals; never "0" (curl reads 0 as no limit)."""
    text = f"{max_time:.3f}".rstrip("0").rstrip(".")
    return text if text and float(text) > 0 else "0.001"


def make_curl_sso_transport(allow_self_signed=False, timeout=40, curl=None,
                            max_response_bytes=DEFAULT_MAX_RESPONSE_BYTES):
    # Every curl stream goes to a FILE (status via -w, body via -o, headers via -D, stderr too),
    # so we never read through OS pipes. That matters on timeout: subprocess.run(capture_output)
    # re-drains its pipes after killing curl and can block forever if a handle survives; with
    # files there is nothing to drain, so a hung call is killed and surfaced cleanly. timeout (40)
    # > curl's --max-time (30) so curl normally self-reports first; this is the hard backstop.
    # (T1) curl's --max-time is derived from ``timeout`` and stays below it (the Python wait is the backstop).
    if (isinstance(timeout, bool) or not isinstance(timeout, (int, float))
            or not (0 < timeout < float("inf"))):
        # (None would otherwise surface as a raw TypeError at construction; there is no "no timeout" mode)
        raise DatevError(f"Ungültiges timeout: {timeout!r} (Zahl > 0 erwartet)")
    max_time = _curl_max_time(timeout)
    cap = _check_cap(max_response_bytes)

    def _mk(prefix, created):
        # mkstemp hands back an OPEN fd; close it right away (we only need the name — curl and
        # our own open() re-open it). Dropping the fd leaked 4 per request and, on Windows,
        # made os.remove fail with a sharing violation (temp files stayed in %TEMP%).
        # The path is registered in ``created`` BEFORE the close, so an interrupt anywhere after
        # mkstemp still gets the file removed by the caller's ``finally``.
        fd, path = tempfile.mkstemp(prefix=prefix)
        created.append(path)
        os.close(fd)
        return path

    def transport(method, url, headers, body=None):
        created = []   # everything we create is tracked so ``finally`` removes whatever exists
        try:
            try:                                   # nothing has left yet: any failure is NotSent
                args, paths = _prepare_curl_call(method, url, headers, body, allow_self_signed, curl,
                                                 max_time, cap, created)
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
                status, appconnect, size_upload = parse_write_out(
                    f.read().decode("ascii", "ignore"))
            # (R21-1) size check BEFORE the read: curl exit 63 = --max-filesize hit; a body that came without a
            # length (or grew past it) is caught here by the size of the temp file. The write (if any) has been sent.
            if rc == 63 or os.path.getsize(paths["out"]) > cap:
                raise _too_large(cap)
            with open(paths["out"], "rb") as f:
                data = f.read()
            if method.upper() == "HEAD":
                data = b""                         # ``-I`` put the header block into the -o file
            with open(paths["hdr"], "r", encoding="utf-8", errors="replace") as f:
                resp_headers = parse_header_dump(f.read())
            if status == 0:  # curl itself failed (no HTTP exchange) — surface its stderr
                with open(paths["err"], "rb") as f:
                    err = _decode_stderr(f.read()).strip()
                if len(err) > _CURL_ERR_MAX:       # (R13-I3) bounded: the text goes into the UI / log
                    err = err[:_CURL_ERR_MAX] + "…"
                err = clean_text(err)              # (R21-2) stderr may quote server-controlled text
                msg = f"SSO/curl fehlgeschlagen: {err or 'kein Statuscode (curl.exe vorhanden?)'}"
                if rc in CURL_NOT_SENT or _never_sent(rc, appconnect, size_upload):
                    raise DatevNotSent(msg)    # never left: safe to retry / not "maybe created"
                raise DatevError(msg)
            if rc not in (0, None) and (method.upper() in ("GET", "HEAD") or status in (401, 407)):
                # a read that ended abnormally (e.g. 18 partial file) must not look complete;
                # DatevError (not NotSent) so with_get_retry heals it with its single retry.
                # A 401/407 with an abnormal exit on a write is (R10-1) the Negotiate PROBE status curl
                # keeps from an earlier leg while the authenticated request stalled/reset: it may have
                # been applied, so it is "maybe sent" (-> maybe_created / maybe_written), never a
                # DatevAuthError "the server said no". Any other status (2xx/3xx/4xx/5xx) is a final answer.
                raise DatevError(f"unvollständige Antwort (curl {rc})")
            return HttpResponse(status, resp_headers, data)
        finally:
            for p in created:
                try:
                    os.remove(p)
                except OSError:
                    pass

    return with_get_retry(transport)
