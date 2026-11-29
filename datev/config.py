# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""Connection config:
a ``datev.config.json`` next to the exe ({base_url, auth, user, password, verify_tls}),
loopback-aware self-signed TLS, and auth-mode resolution."""
import ipaddress
import re
import unicodedata
import json
import os
import sys
from pathlib import Path
from urllib.parse import urlparse

from ._log import logger
from .types import DatevError, shown

CONFIG_NAME = "datev.config.json"
DMS_PATH = "/datev/api/dms/v2"  # the Dokumentenablage API base path (spec: document management 2.3.1)
MASTER_DATA_PATH = "/datev/api/master-data/v1"  # client master data (spec: Client Master Data 1.7.1)
IAM_PATH = "/datev/api/iam/v1"  # identity/users (per the Mitarbeiter domain link)

# The on-prem DATEVconnect host to use when no datev.config.json is present — a PLACEHOLDER
# (the client runs on a workstation, DATEVconnect on the server). Set the REAL host in the
# site-specific, gitignored datev.config.json; this hard-coded default is only a fallback.
DEFAULT_HOST = "your-datev-server:58452"
DEFAULT_BASE = f"https://{DEFAULT_HOST}"


def basis_dir():
    """Where the config lives: next to the exe when frozen; else the folder named by the
    ``DATEV_CONFIG_DIR`` environment variable (explicit, for source/dev runs); else the folder
    that contains the ``datev`` package (the source tree root, or site-packages once installed).

    NEVER the current working directory: opening a document by double-click makes ITS folder
    the CWD, so a ``datev.config.json`` planted next to a received file would redirect the
    Negotiate/SSO traffic to an attacker host (security review 2026-11-25, H-2)."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).parent
    override = os.environ.get("DATEV_CONFIG_DIR")
    if override:                      # (K1) an empty value counts as unset; a set one must exist
        d = Path(override)
        if not d.is_dir():
            raise DatevError("DATEV_CONFIG_DIR verweist auf keinen vorhandenen Ordner.")
        return d
    return Path(__file__).resolve().parent.parent


def _decode_config(raw: bytes) -> str:
    """Config bytes -> text. Tolerates a UTF-8 BOM (PowerShell 5 / old Notepad default) and
    UTF-16 with a BOM; anything else is UTF-8."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    return raw.decode("utf-8-sig")


def load_config(path=None):
    """Load datev.config.json (explicit path, else next to the exe — never the CWD). ``{}`` when
    the file does not exist or is empty/whitespace-only (logged). A file that EXISTS but cannot be used (unreadable, bad encoding, bad
    JSON, not a JSON object) raises a clear ``DatevError`` naming the file — it must never
    silently degrade to the placeholder host."""
    candidates = [Path(path)] if path else [basis_dir() / CONFIG_NAME]
    for p in candidates:
        p = Path(p)
        unusable = None
        try:
            text = _decode_config(p.read_bytes())
            if not text.strip():
                # A created-but-empty file is a normal artefact (nothing configured, nothing lost).
                logger.warning("[datev] config %s is empty - treated as {}", p)
                return {}
            cfg = json.loads(text)
        except FileNotFoundError as e:
            if p.is_symlink():          # a dangling symlink is an unusable file, not an absent one
                logger.warning("[datev] config %s is a dangling symlink", p)
                raise DatevError(f"{p.name} ist nicht lesbar ({p}): {e}") from e
            continue
        except OSError as e:
            logger.warning("[datev] config %s unusable: %s", p, e)
            raise DatevError(f"{p.name} ist nicht lesbar ({p}): {e}") from e
        except (ValueError, RecursionError) as e:   # JSONDecodeError/UnicodeDecodeError are ValueErrors
            # (R13-I2) their ``.doc`` / ``.object`` hold the WHOLE config text incl. the password: keep only
            # the message and raise OUTSIDE the except block, so neither __cause__ nor __context__ carries it.
            logger.warning("[datev] config %s unusable: %s", p, e)
            unusable = str(e)
        if unusable is not None:
            raise DatevError(f"{p.name} ist nicht lesbar ({p}): {unusable}")
        if not isinstance(cfg, dict):
            logger.warning("[datev] config %s is not a JSON object", p)
            raise DatevError(f"{p.name} ({p}) muss ein JSON-Objekt sein, nicht "
                             f"{type(cfg).__name__}.")
        return cfg
    return {}


def is_loopback(base_url):
    """True for localhost/127.0.0.1/::1 — where DATEVconnect's self-signed cert is expected."""
    if not isinstance(base_url, str):
        return False
    try:
        host = (urlparse(base_url).hostname or "").strip("[]")
        return host in ("localhost", "127.0.0.1", "::1")
    except ValueError:
        return False


def resolve_auth_mode(cfg):
    """Explicit ``auth`` wins; else Basic when a user is configured, else SSO .

    Host API (no in-package caller): ``DatevService.connect`` is SSO only and never calls it."""
    a = str((cfg or {}).get("auth") or "").strip().lower()
    if a in ("sso", "basic"):
        return a
    if a:                             # (K4) an unknown explicit value is never guessed
        raise DatevError("Ungültiger Wert für 'auth': erlaubt sind 'sso' und 'basic'.")
    return "basic" if (cfg or {}).get("user") else "sso"


_HINT_MAX = 60


def _cut(s, n=_HINT_MAX):
    """Bound a piece of a rejected URL that goes into a message (R13-1): at most ``n`` characters + an ellipsis."""
    return s if len(s) <= n else s[:n] + "…"


_HINT_SCHEMES = ("https", "http", "ftp", "ftps")


def _safe_host(candidate):
    """``candidate`` if it is a plain hostname / bracketed IPv6 literal (hostname characters only, non-empty
    labels), else ``None``: the only text of a rejected URL that may ever be echoed after an ``@`` (R14-1)."""
    if candidate.startswith("[") and candidate.endswith("]"):
        inner = candidate[1:-1]
        return candidate if inner and all(c in "0123456789abcdefABCDEF:." for c in inner) else None
    host = candidate[:-1] if candidate.endswith(".") else candidate
    labels = host.split(".")
    ok = all(lb and all(c.isascii() and (c.isalnum() or c in "-_") for c in lb) for lb in labels)
    return candidate if ok else None


def _url_hint(raw):
    """What of a rejected base_url may appear in an error message or a log (R12-1, R14-1): ``scheme://host``
    and nothing else. Never the userinfo (``user:password@``), the path, the query, or urlparse's own text.
    Whenever the raw value contains an ``@`` ANY text before the LAST ``@`` may be (part of) a password, however
    urlparse split it ('/', '?', '#' or '@' inside the password move the netloc boundary), so the host comes
    ONLY from the text after the last ``@`` (cut at the first '/', '?' or '#', port dropped) and only if that is
    a valid hostname; otherwise a fixed placeholder."""
    try:
        p = urlparse(raw)
        host = p.hostname
    except ValueError:
        return "<Adresse nicht lesbar>"
    if "@" in raw:
        tail = re.split(r"[/?#]", raw.rsplit("@", 1)[-1], maxsplit=1)[0]
        if not tail.endswith("]") and ":" in tail:
            tail = tail.rsplit(":", 1)[0]
        safe = _safe_host(tail) if tail else None
        scheme = p.scheme if raw.lower().startswith(p.scheme.lower() + "://") and p.scheme.lower() in _HINT_SCHEMES else None
        if safe is None:
            return "<Zugangsdaten entfernt>"
        return f"{scheme.lower() if scheme else '<Zugangsdaten entfernt>'}://{_cut(safe.lower())}"
    if not host:
        return "<kein Host>"
    return f"{_cut(p.scheme)}://{_cut(host)}"


def _safe_urlparse(raw):
    """``urlparse(raw)`` whose ``ValueError`` (its text carries the whole netloc incl. ``user:password@``, e.g. for a
    netloc invalid under NFKC normalisation) never escapes: a ``DatevError`` with a fixed text, raised OUTSIDE the
    ``except`` block so neither ``__cause__`` nor ``__context__`` holds the original (R14-2)."""
    failed = False
    try:
        return urlparse(raw)
    except ValueError:
        failed = True
    if failed:
        raise DatevError("Ungültige DATEV-Adresse <Adresse nicht lesbar>: Host oder Port nicht lesbar.")


def validate_base_url(raw):
    """The ONE base_url policy (config file value AND settings override): a string, no control
    characters (NUL, newline, DEL), plain https with a real host and a valid port, no ``user:pw@``.
    Returns ``scheme://netloc`` or raises ``DatevError`` (urlparse's ValueError never escapes)."""
    if not isinstance(raw, str) or not raw.strip():
        raise DatevError(f"Ungültige DATEV-Adresse: {shown(raw, 60)}")
    if any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise DatevError("Ungültige DATEV-Adresse: enthält Steuerzeichen.")
    if any(c.isspace() or unicodedata.category(c) in ("Cc", "Cf", "Zs", "Zl", "Zp")
           for c in raw):
        raise DatevError("Ungültige DATEV-Adresse: enthält Leer-/unsichtbare Zeichen.")
    if "@" in unicodedata.normalize("NFKC", raw):
        # (R15-F1) userinfo is forbidden and no hostname contains an '@': refuse it ANYWHERE in the raw value.
        # urlparse only sees an '@' inside the netloc, so 'https://hunter2#@host' (a password, then '#', '/' or
        # '?') used to be accepted as host 'hunter2'. NFKC also catches the lookalikes (U+FF20, U+FE6B).
        # Naming the host is only safe when urlparse itself saw the userinfo (the '@' lies in the netloc); for an '@'
        # after '/', '?' or '#' (or a lookalike) whatever looks like the host may be the password: placeholder.
        try:
            seen_by_urlparse = "@" in urlparse(raw).netloc
        except ValueError:
            seen_by_urlparse = False
        hint = _url_hint(raw) if seen_by_urlparse else "<Zugangsdaten entfernt>"
        raise DatevError(f"Ungültige DATEV-Adresse {hint}: nur https ohne Zugangsdaten erlaubt.")
    if any(c in raw for c in "%\\;"):
        raise DatevError("Ungültige DATEV-Adresse: enthält %, Backslash oder Semikolon.")
    unreadable = False
    try:
        p = urlparse(raw)
        host = p.hostname
        p.port                           # raises ValueError on a bad/out-of-range port
    except ValueError:
        unreadable = True                # raised OUTSIDE the except block: no __context__ carries urlparse's text
    if unreadable:
        raise DatevError(f"Ungültige DATEV-Adresse {_url_hint(raw)}: Host oder Port nicht lesbar.")
    if p.scheme != "https" or not host or "@" in p.netloc:
        raise DatevError(f"Ungültige DATEV-Adresse {_url_hint(raw)}: nur https ohne Zugangsdaten erlaubt.")
    hostport = p.netloc
    tail = hostport[hostport.find("]") + 1:] if hostport.startswith("[") else hostport
    if ":" in tail:
        # a port is present ("h:" / "h:0"): it must be a real one, 1..65535
        if p.port is None or not 1 <= p.port <= 65535:
            raise DatevError(f"Ungültige DATEV-Adresse {_url_hint(raw)}: ungültiger Port.")
    if p.netloc.rsplit("@", 1)[-1].startswith("["):
        # (R17-2) urlparse only checks that a bracketed host starts with ``v<hex>.`` (IPvFuture) and otherwise accepts
        # anything: '[vF.{a,b}]', '[v1.-o]' and '[v1."x]' passed. DATEV is reached by an IPv6 ADDRESS or a name, so
        # the text in the brackets must be one (no zone id: '%' is refused above). Nothing of it is echoed.
        try:
            ipaddress.IPv6Address(hostport[1:hostport.find("]")])
            valid_literal = True
        except ValueError:
            valid_literal = False
        if not valid_literal:
            raise DatevError("Ungültige DATEV-Adresse: ungültiges IPv6-Literal.")
    else:
        if host.endswith("."):                   # a fully-qualified name: ONE trailing dot is fine
            host = host[:-1]
        for label in host.split("."):
            if (not label or label.startswith("-")
                    or label.endswith("-")
                    or not all((c.isascii() and c.isalnum()) or c in "-_" for c in label)):
                raise DatevError(f"Ungültige DATEV-Adresse {_url_hint(raw)}: ungültiger Hostname.")
    return f"{p.scheme}://{p.netloc}"


def dms_base_url(cfg, default=DEFAULT_BASE + DMS_PATH):
    """The Dokumentenablage base, taking host+port from the config but **pinning the DMS
    path**. A ``datev.config.json`` often points ``base_url`` at the *accounting* API
    (``/datev/api/accounting/v1``); reusing it here would 404 on ``/info``. We keep its host
    and force ``/datev/api/dms/v2``. No usable host ⇒ ``default``
    (the on-prem DATEV server, not localhost)."""
    raw = (cfg or {}).get("base_url")
    if not raw or not isinstance(raw, str):
        return default
    # Only plain https with a real host (see validate_base_url; review H-2). This lenient helper
    # falls back to ``default``; DatevService.connect validates strictly and fails instead.
    try:
        return validate_base_url(raw) + DMS_PATH
    except DatevError:
        return default


def master_data_base_url(dms_base, default=DEFAULT_BASE + MASTER_DATA_PATH):
    """The Client-Master-Data base, taking host+port from the DMS base but pinning the
    master-data path. Round 2 needs ``…/master-data/v1/clients`` to turn a Mandant number
    into the ``correspondence_partner_guid`` a document create requires; the live server serves
    it on the same host:port as DMS (see the domain ``correspondence_partner.link``)."""
    p = _safe_urlparse(dms_base or "")
    if not p.scheme or not p.netloc:
        return default
    return f"{p.scheme}://{p.netloc}{MASTER_DATA_PATH}"


def iam_base_url(dms_base, default=DEFAULT_BASE + IAM_PATH):
    """The IAM base (host+port from the DMS base, IAM path pinned) — for listing users to
    fill the document's mandatory ``user`` with a live, non-deleted GUID."""
    p = _safe_urlparse(dms_base or "")
    if not p.scheme or not p.netloc:
        return default
    return f"{p.scheme}://{p.netloc}{IAM_PATH}"


def self_signed_allowed(cfg, base_url):
    """Explicit ``verify_tls`` wins; else trust the self-signed cert for a loopback host OR the
    default on-prem DATEV host (DATEVconnect serves an internal/self-signed cert there — there is
    no public CA on the practice LAN). Any OTHER host must opt in via ``verify_tls: false``."""
    v = (cfg or {}).get("verify_tls")
    if isinstance(v, bool):
        return not v
    if is_loopback(base_url):
        return True
    host = (_safe_urlparse(base_url).hostname or "").lower() if isinstance(base_url, str) else ""
    return host == DEFAULT_HOST.split(":")[0].lower()
