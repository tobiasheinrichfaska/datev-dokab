# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""In-app DATEV orchestration — the glue a host application calls in **DATEV mode only**.

Sits on top of the (tested, injected-transport) ``DatevConnectClient`` and the pure
``writeback``/``provenance`` helpers, and turns the open/save/file-anew flows of
the integration design into concrete steps:

- **capture** a document's DATEV origin from its checkout path (+ the open-time baseline),
- **write back** edited bytes to an existing DATEV document, **guarded** by ``decide_save_back``
  (DokAb keeps no revision, so the overwrite is permanent — never write on a failed guard),
- **file** a not-connected document (or an exported PDF) as a NEW DATEV document,
- look up the **same client** of an existing document (for "export → file under the same Mandant").

The ``DatevConnectClient`` is **injected**, so every orchestration step is unit-tested with a
fake client — no live DATEVconnect. Live wiring (SSO curl transport, ``GET /info``) is in
``connect()`` and is the only part not exercised by the unit tests.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import math
import tempfile
import threading
import time
from contextlib import contextmanager
from datetime import date, datetime
from typing import Any, Optional, Union

from ._log import diag, logger
from .provenance import parse_checkout_path
from .client import MAX_ID, _ascii_id
from .types import (DatevAuthError, DatevError, DatevLicenseError, DatevMaybeCreated,
                    DatevNotSent, DatevUnparseableResponse, clean_text, program_keeps_revisions,
                    shown)
from .verdicts import (BACKUP_FAILED, BUSY, ERROR, FILE_CHANGED, MAYBE_WRITTEN, NO_STRUCTURE_ITEM)
from .types import GUID_RE as _GUID_RE   # one definition (R23-4); alias kept
from .writeback import CHECKED_OUT_SELF, LOCKED, OK, decide_save_back


# (R22-1) One lock per document GUID serialises the whole check -> backup -> upload -> PUT -> read-back sequence of
# ``DatevService.writeback`` (across service instances in this process), so two concurrent calls from the same
# baseline can never both pass the guard. The registry is refcounted: an entry exists only while a call holds or
# waits for it, so it cannot grow without bound.
_DOC_LOCKS: dict = {}
_DOC_LOCKS_GUARD = threading.Lock()


def _lock_key(doc_guid):
    """(R23-1) One key per document however the GUID is spelled: stripped, surrounding braces removed, lower-cased."""
    text = str(doc_guid).strip()
    if text.startswith("{") and text.endswith("}"):
        text = text[1:-1].strip()
    return text.lower()


@contextmanager
def _doc_lock(doc_guid, timeout=None):
    """Hold the per-document lock; yields ``True`` once acquired. ``timeout=None`` blocks until it is free (not
    cancellable); a number tries for at most that many seconds and yields ``False`` on expiry (the body then runs
    WITHOUT the lock - the caller must check). The lock is not re-entrant."""
    key = _lock_key(doc_guid)
    with _DOC_LOCKS_GUARD:
        entry = _DOC_LOCKS.get(key)
        if entry is None:
            entry = _DOC_LOCKS[key] = [threading.Lock(), 0]
        entry[1] += 1
    acquired = False
    try:
        if timeout is None:
            acquired = entry[0].acquire()
        else:
            acquired = entry[0].acquire(timeout=min(float(timeout), threading.TIMEOUT_MAX))
        yield acquired
    finally:
        if acquired:
            entry[0].release()
        with _DOC_LOCKS_GUARD:
            entry[1] -= 1
            if entry[1] == 0:
                _DOC_LOCKS.pop(key, None)


def sha256(data) -> str:
    return hashlib.sha256(data or b"").hexdigest()


_REPLACE_ATTEMPTS = 5
_REPLACE_DELAYS = (0.05, 0.1, 0.2, 0.4)      # between attempts (Windows: a virus scanner / indexer may hold the file briefly)


def _replace_with_retry(src, dst, sleep=None):
    """``os.replace`` retried on ``PermissionError`` (a transient sharing violation on Windows): up to 5 attempts
    with short growing sleeps, then the last error propagates (-> ``backup_failed``). Other errors are not retried."""
    sleep = sleep or time.sleep
    for attempt in range(_REPLACE_ATTEMPTS):
        try:
            return os.replace(src, dst)
        except PermissionError:
            if attempt == _REPLACE_ATTEMPTS - 1:
                raise
            sleep(_REPLACE_DELAYS[min(attempt, len(_REPLACE_DELAYS) - 1)])


def _write_backup_atomic(path, data, _sleep=None):
    """Write ``data`` to ``path`` atomically: a temp file in the SAME directory (so ``os.replace`` is
    a rename, not a copy), flushed + fsynced, then swapped in. A failure at any point removes the
    temp file and re-raises; an existing backup of the same name is never truncated or half-written
    (the only undo on revision-less DokAb must not be destroyed by a failed refresh)."""
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=os.path.basename(path) + ".", suffix=".tmp", dir=directory)
    try:
        try:
            f = os.fdopen(fd, "wb")
        except BaseException:
            os.close(fd)           # fdopen failed: the raw handle would otherwise block removal (Windows)
            raise
        with f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        _replace_with_retry(tmp, path, _sleep)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_LINK_REPARSE_TAGS = frozenset({getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C),
                                getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)})


def _is_link_stat(st):
    """(R22-3) Pure decision on an ``lstat`` result: a POSIX symlink, or a Windows reparse point whose tag is a
    symlink or a junction (mount point). Other reparse points (OneDrive / cloud placeholders, dedup, WSL ...) are
    ordinary folders for this purpose and pass. A reparse point whose tag cannot be read is refused (fail closed)."""
    if stat.S_ISLNK(st.st_mode):
        return True
    if getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT:
        tag = getattr(st, "st_reparse_tag", None)
        return tag is None or tag in _LINK_REPARSE_TAGS
    return False


def _refuse_link_dir(directory):
    """(R21-4) A backup directory that is a symlink / junction (its LAST component) is refused with ``OSError``
    (-> ``backup_failed``): the undo copy must land where the caller said, not wherever a planted link points. A
    not-yet-existing directory and a normal directory pass. (Links in PARENT components are not refused: legitimate
    setups such as a redirected profile folder or a mapped drive use them.) (R22-3) Trailing path separators are
    stripped first (``lstat("link/")`` follows the link on POSIX), and on Windows only symlink / junction reparse
    tags count, not every reparse point (OneDrive placeholders must keep working)."""
    directory = os.fspath(directory)
    seps = os.sep + (os.altsep or "")
    stripped = directory.rstrip(seps)
    if stripped and os.path.splitdrive(stripped)[1]:    # a bare root ("/", "C:\\") keeps its separator
        directory = stripped
    try:
        st = os.lstat(directory)
    except FileNotFoundError:
        return
    if _is_link_stat(st) or os.path.islink(directory):
        raise OSError("Sicherungsordner ist ein Link - abgelehnt.")


def _now_iso():
    # DATEV wants a naive local ISO timestamp (seconds) for the structure item dates.
    return datetime.now().replace(microsecond=0).isoformat()


def pick_connection_user(users, my_sid=None):
    """Choose the document ``user`` GUID from an IAM **SCIM** user list. Prefers the user
    whose ``linked_windows_identity.value`` (Windows SID) matches the connecting user;
    falls back to the first ACTIVE user. Returns ``{id, name, sid}`` or None.

    Accepts either the raw SCIM envelope (``{resources:[...]}``) or a plain list."""
    resources = users.get("resources", users) if isinstance(users, dict) else users
    if not isinstance(resources, list):     # 5 / "x" / {"resources": 7}: no usable rows
        return None
    parsed = []
    for u in resources:
        if not isinstance(u, dict):
            continue
        sid = ((u.get("linked_windows_identity") or {}).get("value")
               if isinstance(u.get("linked_windows_identity"), dict) else None)
        if not isinstance(sid, str):
            sid = None
        active = u.get("active", True)
        if isinstance(active, str):          # "false"/"0"/"no" must not count as truthy
            active = active.strip().lower() not in ("false", "0", "no", "")
        if u.get("is_deleted"):
            active = False
        parsed.append({"id": u.get("id"), "name": u.get("display_name") or u.get("name"),
                       "sid": sid, "active": active})
    if my_sid:
        matches = [u for u in parsed
                   if u["sid"] and u["sid"].lower() == str(my_sid).lower() and u["id"]]
        for u in [m for m in matches if m["active"]] + matches:
            return {"id": u["id"], "name": u["name"], "sid": u["sid"]}
    for u in parsed:
        if u["active"] and u["id"]:
            return {"id": u["id"], "name": u["name"], "sid": u["sid"]}
    return None


def _text_of(value):
    """A stripped string, or "" for anything that is not a ``str`` (a hostile/odd server may answer a
    number, list or dict where a name belongs): element-level shape surprises must not raise."""
    return value.strip() if isinstance(value, str) else ""


def checkout_label(doc):
    """A human label of WHO has the document checked out, from a ``get_document`` response, or
    None. The DMS document carries ``checkout_user`` (a User ``{name, id}``) + ``checkout_computer``
    (the machine name, e.g. ``WTS (USER_4)``). Used to show 'ausgecheckt von …' instead of a bare
    'checked out' — so the user can tell their OWN checkout (the normal flow) from someone else's."""
    if not isinstance(doc, dict):
        return None
    user = doc.get("checkout_user")
    name = _text_of(user.get("name") if isinstance(user, dict) else None)
    computer = str(doc.get("checkout_computer") or "").strip()
    if name and computer:
        return f"{name} ({computer})"
    return name or computer or None


def _local_identity():
    """(COMPUTERNAME, USERNAME) of the running session — what 'me on this computer' means."""
    return ((os.environ.get("COMPUTERNAME") or "").strip(),
            (os.environ.get("USERNAME") or "").strip())


def is_my_checkout(doc, *, my_machine, my_user, my_dms_id=None):
    """Pure: is ``doc`` checked out by ME? The reliable identifier — confirmed against live data
    on the DATEV terminal server — is the **Windows session user** in ``checkout_computer``.

    DATEV reports ``checkout_computer`` as ``"<label> (<windows-user>)"``, e.g. ``"WTS (USER1)"``.
    On a terminal server ``<label>`` (``WTS``) is a DATEV/TS session label, **not** the Windows
    ``COMPUTERNAME`` (e.g. ``TSHOST``), so comparing the machine string is meaningless — and
    the same per-person, per-machine label is stable. The discriminating part is the **session user**
    (``USER1``), which equals the Windows ``USERNAME`` (``user1``) → that is "me on this machine".

    The DMS user id (``checkout_user.id``) is kept as an ADDITIONAL accept signal, but it is NOT
    reliable on its own: a re-provisioned Nutzer leaves the checkout stamped with a now-DELETED
    GUID that differs from the live connection's (a DATEV-side data problem - a DATEV-side
    data problem), so we never *require* it. ``my_machine`` is accepted for signature/diagnostic
    stability but no longer gates the decision.

    CONSERVATIVE: with neither the session user nor the DMS id confirmed → False, so a checkout by
    ANOTHER user (a different ``(windows-user)``) BLOCKS the write-back. (The caller logs the live
    inputs so the match can be verified on a live system.)"""
    if not isinstance(doc, dict):
        return False
    # (works from the holder fields alone: DATEV may omit/None the ``checked_out`` flag while it names
    # a holder; with neither holder field the result is False anyway)
    cc = str(doc.get("checkout_computer") or "")
    m = re.search(r"\(([^)]+)\)", cc)
    sess_user = m.group(1).strip() if m else ""
    same_session_user = bool(my_user) and sess_user.lower() == str(my_user).lower()
    cu = doc.get("checkout_user")
    cu = cu if isinstance(cu, dict) else {}
    same_dms_user = (bool(my_dms_id) and cu.get("id") is not None
                     and str(cu.get("id")).strip().lower() == str(my_dms_id).strip().lower())
    return same_session_user or same_dms_user


def _parse_folders(folders):
    """Defensive: normalize a domain's folders (+ nested registers) into
    ``[{id, name, registers:[{id, name}]}]``. Tolerates missing/oddly-named keys."""
    out = []
    for f in (folders if isinstance(folders, list) else []):
        if not isinstance(f, dict) or f.get("id") is None:
            continue
        regs = []
        rows = f.get("registers") or f.get("register") or []
        for r in (rows if isinstance(rows, list) else []):
            if isinstance(r, dict) and r.get("id") is not None:
                regs.append({"id": r["id"], "name": _text_of(r.get("name"))})
        out.append({"id": f["id"], "name": _text_of(f.get("name")), "registers": regs})
    return out


def build_create_payload(*, file_id, client_guid, description, user_guid, domain_id=1,
                         folder_id=None, register_id=None, structure_name="beleg.pdf",
                         created=None, receipt_date=None, fiscal_year=None, fiscal_month=None):
    """Pure: the DocumentCreate body for a class-1 ("Dokument") create — the mandatory
    set proven on the live server (class · correspondence_partner_guid · description · domain ·
    user · one structure_item with counter/parent_counter + the dates + the int file id).
    **No `state` for class 1.** Optional, per the DATEV DMS Document spec: ``folder``/``register``
    placement; ``receipt_date`` (Belegdatum, the document's own date); ``year``/``month`` (the
    Veranlagungszeitraum/-monat, ints). ``created`` sets the structure-item technical dates
    (default now)."""
    # Everything caller-supplied is validated HERE, and file_document builds the payload once before
    # the upload, so a bad value is an error instead of an orphan file on a rollback-less server.
    when = _checked_date(created) or _now_iso()
    for what, text in (("Bezeichnung", description), ("Dateiname", structure_name)):
        if not isinstance(text, str) or not text.strip():
            raise DatevError(f"Ungültige Angabe {what}: {shown(text)}")
    file_no = _ascii_id(file_id, "document_file_id", label="Datei-ID")
    for what, guid in (("client_guid", client_guid), ("user_guid", user_guid)):
        if not isinstance(guid, str) or not _GUID_RE.fullmatch(guid):
            raise DatevError(f"Ungültige {what}: {shown(guid)}")
    domain = _ascii_id(domain_id, "domain_id", label="Domänen-ID")
    # 0 is accepted for the placements (round 8, R8-8): no spec and no live answer say either way (the
    # docs show 177 / 461 only), so only the CERTAINLY invalid is rejected; the ids come from the
    # server's own placement list. Domain / file / structure ids keep >= 1 (1 is the documented domain).
    folder = None if folder_id is None else _ascii_id(folder_id, "folder_id", minimum=0,
                                                       label="Ordner-ID")
    register = None if register_id is None else _ascii_id(register_id, "register_id", minimum=0,
                                                           label="Register-ID")
    receipt = _checked_date(receipt_date)
    year, month = _checked_period(fiscal_year, fiscal_month)
    payload = {
        "class": {"id": 1},
        "correspondence_partner_guid": client_guid,
        "description": description,
        "domain": {"id": domain},
        "user": {"id": user_guid},
        "structure_items": [{
            "name": structure_name, "type": 1,
            "counter": 1, "parent_counter": 0,
            "creation_date": when, "last_modification_date": when,
            "document_file_id": file_no,
        }],
    }
    if folder is not None:
        payload["folder"] = {"id": folder}
    if register is not None:
        payload["register"] = {"id": register}
    if receipt:
        payload["receipt_date"] = receipt  # DATEV "date of the receipt or the document"
    if year is not None:
        payload["year"] = year
    if month is not None:          # _checked_period guarantees a year whenever there is a month
        payload["month"] = month
    return payload


_DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T([0-9]{2}):([0-9]{2}):([0-9]{2}))?")
_YEAR_RE = re.compile(r"[0-9]{1,4}")


def _checked_date(value):
    """``None``/``''`` = not given; otherwise an ISO ``YYYY-MM-DD`` calendar date (optionally with a
    ``THH:MM:SS`` time, as the host/DATEV use it) as str, or a ``datetime.date``; anything else is a ``DatevError`` (never sent to the server to fail there)."""
    if value is None or value == "":
        return None
    if isinstance(value, date) and not isinstance(value, datetime):
        return value.isoformat()
    m = isinstance(value, str) and _DATE_RE.fullmatch(value)
    # explicit clock check: 3.14's fromisoformat accepts T24:00:00 (3.12/3.13 do not)
    if m and (m.group(1) is None or (int(m.group(1)) <= 23 and int(m.group(2)) <= 59
                                     and int(m.group(3)) <= 59)):
        try:
            datetime.fromisoformat(value)
            return value
        except ValueError:
            pass
    raise DatevError(f"Ungültiges Belegdatum: {shown(value)}")


def _checked_int(value, what, low, high):
    """An int (never bool) or a short ASCII digit string within ``low..high``, else ``DatevError``."""
    number = None
    if isinstance(value, bool):
        pass
    elif isinstance(value, int):
        number = value
    elif isinstance(value, str) and _YEAR_RE.fullmatch(value):
        number = int(value)
    if number is None or not low <= number <= high:
        raise DatevError(f"Ungültige Angabe {what}: {shown(value)}")
    return number


def _checked_period(year, month):
    """The Veranlagungszeitraum: DATEV ``year`` (1..9999) and ``month`` (1..12), each ``None``/``''``
    when not given. An invalid value raises ``DatevError`` (filing without the year silently would be
    a data error), and so does a month without a year (meaningless on its own; it used to be dropped
    silently, the host UI blocks that combination anyway)."""
    year = None if year in (None, "") else _checked_int(year, "Veranlagungsjahr", 1, 9999)
    month = None if month in (None, "") else _checked_int(month, "Veranlagungsmonat", 1, 12)
    if month is not None and year is None:
        raise DatevError("Veranlagungsmonat ohne Veranlagungsjahr")
    return year, month


def _structure_items_list(structure_items):
    """Normalize the SCIM-ish envelope (``{structure_items:[...]}``) or a plain list to a list of
    dict items that carry an ``id``."""
    items = (structure_items.get("structure_items", structure_items)
             if isinstance(structure_items, dict) else structure_items)
    return [it for it in (items or []) if isinstance(it, dict) and it.get("id") is not None]


def _same_id(a, b):
    """Ids compare equal across the int / numeric-string representations DATEVconnect mixes
    (``document_file_id`` is an int, other ids arrive as numeric strings)."""
    if a is None or b is None or isinstance(a, bool) or isinstance(b, bool):
        return False
    return a == b or str(a).strip() == str(b).strip()


def structure_item_id_for_file(structure_items, file_id):
    """The STABLE structure-item id whose ``document_file_id`` matches the checkout path's
    ``file_id`` — the durable PUT handle (``document_file_id`` changes per version, the
    structure-item id does not). Accepts the SCIM-ish envelope or a plain list. None if absent."""
    for it in _structure_items_list(structure_items):
        if _same_id(it.get("document_file_id"), file_id):
            return it["id"]
    return None


def resolve_structure_item(structure_items, path_file_id=None):
    """Choose the structure item to write back to → ``{id, document_file_id}`` or None.

    The number in a DokOrg checkout path is NOT reliably a server ``document_file_id``: the
    ``AppData\\Roaming\\DokOrg\\CheckOut\\<guid>\\<n>\\…`` *working-copy* id is a different
    namespace, so ``get_document_file(<n>)`` 404s and matching it against ``document_file_id``
    finds nothing. Strategy: (1) prefer a structure item whose ``document_file_id`` matches the
    path number (the DMS / ``…\\DokorgPro\\<file-id>`` case, where the number IS the file id);
    (2) else fall back to the SOLE structure item (single-file document — the common case). With
    several items and no path match → None (ambiguous; caller refuses rather than guess)."""
    items = _structure_items_list(structure_items)
    chosen = None
    if path_file_id is not None:
        for it in items:
            if _same_id(it.get("document_file_id"), path_file_id):
                chosen = it
                break
    if chosen is None and len(items) == 1:
        chosen = items[0]
    if chosen is None:
        return None
    return {"id": chosen["id"], "document_file_id": chosen.get("document_file_id")}


def _validate_writeback_args(provenance, baseline, edited_bytes, comment) -> Optional[dict]:
    """The input checks of ``writeback`` that run before any server call: the error result, or ``None`` if fine."""
    if not isinstance(edited_bytes, (bytes, bytearray, memoryview)):
        return {"ok": False, "verdict": ERROR, "error": "Keine Daten zum Zurückschreiben."}
    if not edited_bytes:       # never overwrite a DATEV document with an empty file
        return {"ok": False, "verdict": ERROR, "error": "Keine Daten zum Zurückschreiben."}
    if not isinstance(provenance, dict) or not isinstance(baseline, dict):
        return {"ok": False, "verdict": ERROR, "error": "Ungültige Herkunftsdaten."}   # R11-5
    if comment is not None and not isinstance(comment, str):
        return {"ok": False, "verdict": ERROR, "error": "Ungültiger Kommentar."}
    return None


class DatevService:
    """Live in-app DATEV operations over an (injected) ``DatevConnectClient``. DATEV-mode
    only; built lazily by the host when the user's settings enable DATEV mode."""

    def __init__(self, client: Any, feature: Optional[str] = None, my_sid: Optional[str] = None,
                 base_url: Optional[str] = None) -> None:
        self._client = client
        self.feature = feature if isinstance(feature, str) else None   # /info said 5 / ["DMS"]: unknown
        self._my_sid = my_sid
        self._base_url = base_url

    # --- construction (the only live-wired part) ---------------------------
    @classmethod
    def connect(cls, settings: Optional[dict] = None, client: Any = None,
                my_sid: Optional[str] = None) -> "DatevService":
        """Build a live service: an SSO-curl ``DatevConnectClient`` against the configured
        DMS base, probed once with ``GET /info`` (→ ``feature``). ``client`` may be injected
        (tests / a pre-built client); otherwise it is constructed from ``settings``
        (``dms_base_url`` override, else the placeholder host)."""
        base = None
        if client is None:
            from .config import dms_base_url, self_signed_allowed, load_config, validate_base_url
            from .transport import make_curl_sso_transport
            from .client import DatevConnectClient
            from .types import DatevConfig
            # Resolve the DMS host:port from (1) a settings override, then (2) the
            # ``datev.config.json`` next to the exe, then (3) the placeholder host. The file
            # was previously IGNORED here — connect() only ever read the settings override, so
            # a shipped datev.config.json never took effect (v3.10.0 bug). dms_base_url() pins
            # the /datev/api/dms/v2 path onto whichever host:port wins.
            override = (settings or {}).get("dms_base_url")
            try:
                file_cfg = load_config()
            except DatevError:
                if not override:
                    raise            # the file is the only source: fail loudly, never a silent default
                # A settings override decides the host; a broken file must not block it. Without
                # file settings verify_tls falls to its defaults (self-signed only for loopback).
                logger.warning("[datev] unusable datev.config.json ignored: settings override wins",
                               exc_info=True)
                file_cfg = {}
            if override:
                validate_base_url(override)          # DatevError, never urlparse's ValueError
                base = dms_base_url({"base_url": override})
            else:
                # ``null`` / absent = not configured; any other value (false, 0, "", [] ...) is an
                # unusable one and must fail loudly, never fall back silently (R11-3)
                if file_cfg.get("base_url") is not None:
                    validate_base_url(file_cfg["base_url"])
                base = dms_base_url(file_cfg)  # honour the file's base_url (else default)
            allow_self_signed = self_signed_allowed(file_cfg, base)
            cfg = DatevConfig(base_url=base, allow_self_signed=allow_self_signed)
            client = DatevConnectClient(cfg, make_curl_sso_transport(allow_self_signed))
        feature = None
        try:
            feature = (client.get_info() or {}).get("feature")
        except Exception:
            logger.warning("[datev] get_info failed during connect (base=%s)", base, exc_info=True)
            feature = None
        if my_sid is None:
            my_sid = _current_user_sid()
        return cls(client, feature=feature, my_sid=my_sid, base_url=base)

    def status(self) -> dict:
        keeps = program_keeps_revisions(self.feature)
        # Surface WHERE we connected (base_url) + WHICH config file drove it, so the user can
        # see/diagnose the host instead of a hidden default (v3.10.0: "I can not see the path").
        from .config import basis_dir, CONFIG_NAME
        cfg_path, cfg_present, cfg_error = None, False, None
        try:
            path = basis_dir() / CONFIG_NAME
            cfg_path, cfg_present = str(path), path.is_file()
        except DatevError as e:      # a bad DATEV_CONFIG_DIR is diagnosed, not raised
            cfg_error = clean_text(e)
        out = {"ok": True, "connected": self.feature is not None,
               "feature": self.feature, "keeps_revisions": keeps,
               "base_url": self._base_url, "config_path": cfg_path,
               "config_present": cfg_present}
        if cfg_error:
            out["config_error"] = cfg_error
        return out

    # --- on open: capture provenance + baseline ----------------------------
    def capture_provenance(self, path: Any, opened_bytes: Any) -> tuple:
        """If ``path`` is a DATEV checkout path, return ``(provenance, baseline)`` else
        ``(None, None)``. ``provenance`` = ``{doc_guid, file_id, structure_item_id,
        correspondence_partner_guid, source_name}`` (persisted on the node); ``baseline`` =
        ``{open_change_dt, was_checked_out_at_open, opened_sha256}`` (runtime only — the
        opened file IS the server file at open, so its hash is the content guard)."""
        parsed = parse_checkout_path(path)
        if not parsed.get("doc_guid"):
            return None, None
        if not isinstance(opened_bytes, (bytes, bytearray, memoryview)) or not len(opened_bytes):
            # no (or non-bytes) baseline: an empty-content hash must never allow a write-back
            diag("[datev] capture_provenance: opened bytes empty or not bytes - no provenance captured")
            return None, None
        doc_guid = parsed["doc_guid"]
        file_id = parsed.get("file_id")
        prov = {"doc_guid": doc_guid, "file_id": file_id,
                "structure_item_id": None, "correspondence_partner_guid": None,
                "source_name": os.path.basename(str(path)) or None}
        baseline = {"open_change_dt": None, "was_checked_out_at_open": False,
                    "opened_sha256": sha256(opened_bytes)}
        try:
            doc = self._client.get_document(doc_guid) or {}
            baseline["open_change_dt"] = doc.get("change_date_time")
            baseline["was_checked_out_at_open"] = bool(doc.get("checked_out"))
            prov["correspondence_partner_guid"] = doc.get("correspondence_partner_guid")
        except Exception as e:
            diag(f"[datev] capture_provenance: get_document failed - no baseline: {type(e).__name__}")
        # Resolve the structure item (PUT handle) AND the real server document_file_id from the
        # server — the path number is not reliably a document_file_id (DokOrg CheckOut working-copy
        # id), so writing back with it 404s. The doc_guid is the reliable key.
        try:
            items_raw = self._client.list_structure_items(doc_guid)
            chosen = resolve_structure_item(items_raw, file_id)
            if chosen:
                prov["structure_item_id"] = chosen["id"]
                dfid = chosen.get("document_file_id")
                if isinstance(dfid, str) and re.fullmatch(r"-?[0-9]{1,19}", dfid.strip()):
                    dfid = int(dfid)       # (bounded: "--5" / a 5000-digit string never reach int(): R10-5)
                if isinstance(dfid, int) and not isinstance(dfid, bool):
                    if 1 <= dfid <= MAX_ID:
                        prov["file_id"] = dfid  # the REAL server file id (path number may be a working copy)
                    else:   # 0 / negative / > int64: keep the (valid) path id, never persist garbage
                        logger.warning("[datev] ignoring invalid server document_file_id %s", shown(dfid))
            diag(f"[datev] resolved: file_id={prov['file_id']!r} (path={file_id!r}) "
                 f"structure_item_id={prov['structure_item_id']!r}")
        except Exception:
            logger.warning("[datev] structure-item resolve failed", exc_info=True)
        return prov, baseline

    # --- on save: guarded write-back ---------------------------------------
    def writeback(self, provenance: dict, baseline: dict, edited_bytes: Union[bytes, bytearray, memoryview], *,
                  user_confirmed: bool = True, comment: Optional[str] = None,
                  backup_dir: Optional[str] = None, lock_timeout: Optional[float] = None) -> dict:
        """Guarded in-place write-back of ``edited_bytes`` to the connected DATEV document.
        Re-reads the server NOW, runs ``decide_save_back`` against the open-time baseline,
        and only on verdict ``ok`` performs upload + ``PUT structure-item`` (after backing up
        the just-fetched server bytes locally — the only undo on revision-less DokAb).
        If a requested backup cannot be written the verdict is ``backup_failed`` and NOTHING is
        written to DATEV. ``backup_dir=None``/``''`` means no backup is requested (the overwrite still
        happens; the in-app host always passes a directory). Each successful write-back adds its own
        ``datev_backup_<doc>_<file_id>.pdf`` (the name carries the file id, which changes with every
        write-back): the backups are the undo history and are never pruned here - that is the caller's job.
        Returns ``{ok, verdict, ...}``; any non-ok verdict means: do a filesystem save instead.

        (R22-1) Calls for the SAME ``doc_guid`` are serialised by a per-document lock around the whole sequence: a
        second concurrent call sees the first one's result (``conflict_changed`` / ``file_changed``), never two
        ``ok`` PUTs from the same baseline. Open decision for the maintainer: ``user_confirmed`` still defaults to
        ``True`` (a host that forgets to pass the user's real answer overwrites without asking); callers should
        always pass it explicitly.

        (R23-1) The lock key is the GUID stripped, without surrounding braces, lower-cased. The call BLOCKS while
        another write-back of the same document runs, and a blocked call cannot be cancelled: call it from a worker
        thread, not from a UI thread. ``lock_timeout=None`` (default) waits forever; a number (seconds, ``>= 0``) waits
        at most that long and then returns verdict ``busy`` (``ok: False``) WITHOUT touching the server. The lock is
        NOT re-entrant: a callback that re-enters ``writeback`` for the same document on the same thread deadlocks
        unless ``lock_timeout`` is set (then the inner call returns ``busy``)."""
        if lock_timeout is not None and (isinstance(lock_timeout, bool) or not isinstance(lock_timeout, (int, float))
                                         or not 0 <= lock_timeout < math.inf):
            return {"ok": False, "verdict": ERROR, "error": "Ungültiges lock_timeout."}
        guid = provenance.get("doc_guid") if isinstance(provenance, dict) else None
        if guid is None:
            return self._writeback_locked(provenance, baseline, edited_bytes, user_confirmed, comment, backup_dir)
        with _doc_lock(guid, lock_timeout) as acquired:
            if not acquired:
                return {"ok": False, "verdict": BUSY, "error": "Ein anderer Rückschreibevorgang für dieses Dokument läuft."}
            return self._writeback_locked(provenance, baseline, edited_bytes, user_confirmed, comment, backup_dir)

    def _writeback_locked(self, provenance, baseline, edited_bytes, user_confirmed, comment, backup_dir):
        early = _validate_writeback_args(provenance, baseline, edited_bytes, comment)
        if early is not None:
            return early
        doc_guid = provenance.get("doc_guid")
        file_id = provenance.get("file_id")
        sid = provenance.get("structure_item_id")
        # re-read concurrency state
        try:
            doc = self._client.get_document(doc_guid)
            if not isinstance(doc, dict) or not doc:
                return {"ok": False, "verdict": ERROR,
                        "error": "Ungültige Dokument-Antwort des DATEV-Servers."}
            remote_change_dt = doc.get("change_date_time")
            checked_out_now = bool(doc.get("checked_out")
                                   or _text_of(doc.get("checkout_computer"))
                                   or doc.get("checkout_user"))   # flag absent but a holder named: fail closed
        except Exception as e:
            return {"ok": False, "verdict": ERROR, "error": clean_text(e)}
        # CHECKOUT STATE decides the path BEFORE any server overwrite is attempted: DATEV refuses an
        # API update_structure_item on a checked-out document ("The document can't be changed because
        # it is checked out" — confirmed live 2026-06-30). So:
        #   • checked out by ANOTHER user → LOCKED (they may be editing; never touch it);
        #   • checked out by ME → CHECKED_OUT_SELF: the API write-back is impossible, the caller saves
        #     the local working copy and the user checks it in via DATEV (the native DokOrg flow);
        #   • not checked out → the guarded in-place API write-back below.
        mine = False
        if checked_out_now:
            try:
                mine = self._is_my_checkout(doc)
            except Exception:       # a hostile /users answer: conservative "not mine" -> LOCKED
                logger.warning("[datev] checkout ownership check failed", exc_info=True)
        checked_out_by_other = checked_out_now and not mine
        if checked_out_now:
            verdict = LOCKED if checked_out_by_other else CHECKED_OUT_SELF
            diag(f"[datev] writeback: checked_out=True by_other={checked_out_by_other} "
                 f"checkout_computer={doc.get('checkout_computer')!r} → verdict={verdict}")
            out = {"ok": False, "verdict": verdict}
            if verdict == LOCKED:
                try:
                    out["checkout_by"] = checkout_label(doc)  # WHO has it (another user)
                except Exception:       # a hostile answer must not turn LOCKED into an error
                    logger.warning("[datev] checkout label failed", exc_info=True)
                    out["checkout_by"] = None
            return out
        try:
            remote_bytes = self._client.get_document_file(file_id)
        except Exception as e:
            return {"ok": False, "verdict": ERROR, "error": clean_text(e)}
        if not isinstance(remote_bytes, (bytes, bytearray, memoryview)) or not len(remote_bytes):
            return {"ok": False, "verdict": ERROR,
                    "error": "Leere Antwort des DATEV-Servers für die Datei."}
        verdict = decide_save_back(
            user_confirmed=user_confirmed,
            checked_out_by_other_now=False,            # not checked out (handled above)
            open_change_dt=baseline.get("open_change_dt"),
            remote_change_dt=remote_change_dt,
            opened_sha256=baseline.get("opened_sha256"),
            remote_sha256=sha256(remote_bytes))
        if verdict != OK:
            return {"ok": False, "verdict": verdict}
        if sid is None:
            # no durable PUT handle (e.g. structure lookup failed at open) — refuse rather
            # than guess; the UI falls back to a filesystem save.
            return {"ok": False, "verdict": NO_STRUCTURE_ITEM}
        # The structure item must STILL point at the file we opened (someone may have replaced it).
        try:
            items = _structure_items_list(self._client.list_structure_items(doc_guid))
        except Exception as e:
            return {"ok": False, "verdict": ERROR, "error": clean_text(e)}
        item = next((it for it in items if _same_id(it.get("id"), sid)), None)
        if item is None or not _same_id(item.get("document_file_id"), file_id):
            return {"ok": False, "verdict": FILE_CHANGED}
        backup_path = None
        if backup_dir is not None and backup_dir != "":   # only None / '' mean "no backup requested"
            try:
                # Defense-in-depth: this is a reusable service — never let a doc_guid /
                # file_id from a (possibly crafted) provenance inject path separators into
                # the backup filename. Keep only hex/dash/digits; the result stays inside
                # backup_dir regardless of caller (the host also gates with valid_provenance).
                safe_guid = re.sub(r"[^0-9A-Fa-f-]", "", str(doc_guid))[:36] or "doc"
                safe_fid = re.sub(r"[^0-9]", "", str(file_id)) or "f"
                backup_path = os.path.join(
                    backup_dir, f"datev_backup_{safe_guid}_{safe_fid}.pdf")
                # (the path is built - and type-checked - BEFORE the directory is created, so a
                # bytes/int/odd ``backup_dir`` fails without leaving a stray directory behind: R10-3)
                _refuse_link_dir(backup_dir)
                os.makedirs(backup_dir, exist_ok=True)
                _write_backup_atomic(backup_path, remote_bytes or b"")
            except (OSError, ValueError, TypeError) as e:
                # (ValueError/TypeError: a NUL or non-str ``backup_dir`` from a buggy caller)
                # No local undo copy => the (revision-less) overwrite would be irreversible:
                # abort BEFORE anything is uploaded; the caller falls back to a local save.
                logger.warning("[datev] writeback backup failed - aborting", exc_info=True)
                return {"ok": False, "verdict": BACKUP_FAILED, "error": clean_text(e)}
        # The guard has passed; the upload + PUT are the only steps that actually overwrite.
        # A mid-write network/HTTP/license error (or a non-int sid from a crafted provenance)
        # must surface as a clean verdict, NOT an unhandled exception across the JS bridge —
        # the local backup above is already written, so the user can still recover + save local.
        try:
            # validate BEFORE the upload so a bad id never leaves an orphan file on the server
            _ascii_id(sid, "structure_item_id")
            new_file_id = self._client.upload_document_file(edited_bytes)
        except Exception as e:
            return {"ok": False, "verdict": ERROR, "error": clean_text(e),
                    "backup_path": backup_path}
        try:
            res = self._client.update_structure_item(doc_guid, sid, new_file_id,
                                                      revision_comment=comment)
        except Exception as e:
            # The PUT may have left and been applied (timeout / reset / 5xx): the outcome is
            # unknown -> 'maybe_written'. NO automatic retry (DokAbRev/DMS would keep a 2nd
            # revision). A 4xx, 401, license error or a request that never left stays 'error'.
            status = getattr(e, "status", None)
            # (DatevError, or a raw transport failure = OSError/TimeoutError, or a RecursionError
            # from parsing a hostile error body; any other exception is a programming error and
            # stays 'error')
            maybe = (isinstance(e, (DatevError, OSError, RecursionError))
                     and not isinstance(e, (DatevNotSent, DatevAuthError, DatevLicenseError))
                     and (status is None or status >= 500))
            if maybe:
                return {"ok": False, "verdict": MAYBE_WRITTEN,
                        "error": "DATEV hat die Änderung möglicherweise erhalten – in DATEV prüfen",
                        "detail": clean_text(e), "backup_path": backup_path,
                        "new_file_id": new_file_id}
            return {"ok": False, "verdict": ERROR, "error": clean_text(e),
                    "backup_path": backup_path}
        new_prov = dict(provenance)
        new_prov["file_id"] = new_file_id  # structure_item_id stays stable
        # Re-hash the bytes DokAb actually STORED (it may re-process on store), so the next
        # write-back's content guard compares the real server state — hashing our uploaded
        # bytes here would spuriously trip conflict_content if the server normalised them.
        # Fall back to the uploaded bytes if the read-back fails (better than no baseline).
        try:
            new_sha256 = sha256(self._client.get_document_file(new_file_id))
        except Exception:
            new_sha256 = sha256(edited_bytes)
        return {"ok": True, "verdict": OK, "new_file_id": new_file_id,
                "structure_item_id": sid, "http_status": res.get("http_status"),
                "backup_path": backup_path, "provenance": new_prov,
                "new_change_dt": self._safe_change_dt(doc_guid),
                "new_sha256": new_sha256}

    def _safe_change_dt(self, doc_guid: Any) -> Optional[str]:
        try:
            return (self._client.get_document(doc_guid) or {}).get("change_date_time")
        except Exception:
            return None

    # --- file a NEW document (create) --------------------------------------
    def resolve_client(self, mandant_number: Any) -> dict:
        """Mandant number → ``{guid, name, number}`` (raises via the client if not found).

        Host API (no in-package caller)."""
        return self._client.resolve_client_guid(mandant_number)

    def list_clients(self) -> list:
        """All DATEV clients as normalized ``{guid, number, name}`` rows, sorted by number —
        the source for the filing dialog's searchable client dropdown. Raises (via the client)
        when master-data is unreachable; the caller then DISABLES DATEV filing (no client data
        ⇒ no safe target). Tolerates either a bare list or a ``{clients:[…]}`` envelope."""
        data = self._client.list_clients()
        rows = data.get("clients", data) if isinstance(data, dict) else data
        if not isinstance(rows, list):     # 5 / {"clients": 5}: no usable rows
            rows = []
        out = []
        for c in rows:
            if not isinstance(c, dict):
                continue
            guid = c.get("id") or c.get("guid")
            if not guid:
                continue
            out.append({"guid": guid, "number": str(c.get("number") or "").strip(),
                        "name": _text_of(c.get("name"))})
        out.sort(key=lambda r: (r["number"], r["name"]))
        return out

    def list_placements(self, domain_id: Any = 1) -> list:
        """Folders (and their registers) for a domain — the optional placement pickers in the
        filing dialog. Parses the ``/domains`` tree DEFENSIVELY (the live shape is
        domain→folder→register with reused ids); any shape surprise yields an empty list so the
        dialog falls back to plain id entry rather than crashing. Returns
        ``[{id, name, registers:[{id, name}]}]``."""
        try:
            data = self._client.list_domains()
        except Exception:
            logger.warning("[datev] list_domains failed", exc_info=True)
            return []
        domains = data.get("domains", data) if isinstance(data, dict) else data
        if not isinstance(domains, list):
            domains = []
        for dom in domains:
            if not isinstance(dom, dict):
                continue
            if domain_id is not None and dom.get("id") not in (domain_id, str(domain_id)):
                continue
            return _parse_folders(dom.get("folders") or dom.get("folder") or [])
        # no id match (or single untagged domain) → take the first domain's folders
        first = next((d for d in domains if isinstance(d, dict)), None)
        return _parse_folders((first or {}).get("folders") or (first or {}).get("folder") or [])

    def file_document(self, pdf_bytes: Union[bytes, bytearray, memoryview], *, client_guid: str,
                      description: str, domain_id: Any = 1, folder_id: Any = None,
                      register_id: Any = None, structure_name: str = "beleg.pdf",
                      user_guid: Optional[str] = None, document_date: Optional[str] = None,
                      fiscal_year: Optional[int] = None, fiscal_month: Optional[int] = None) -> dict:
        """Create a NEW DATEV document from ``pdf_bytes`` (upload → create). Returns
        ``{ok, provenance}`` where provenance connects the working doc to the new document.
        ``user_guid`` defaults to the SID-matched connection user. ``document_date`` (ISO) sets
        the ``receipt_date`` (Belegdatum); ``fiscal_year``/``fiscal_month`` carry the Veranlagungszeitraum."""
        if not isinstance(pdf_bytes, (bytes, bytearray, memoryview)) or not len(pdf_bytes):
            raise DatevError("Ungültige Angabe Dateiinhalt: leer oder keine Bytes")
        if user_guid is None:
            user = pick_connection_user(self._safe_users(), self._my_sid)
            if not user:
                return {"ok": False, "error": "Kein gültiger DATEV-Benutzer gefunden."}
            user_guid = user["id"]
        # Validate every caller-supplied id BEFORE the upload: a bad folder/register/domain id must
        # not leave an orphan file on a revision-less server (the real file id is substituted below).
        build_create_payload(
            file_id=1, client_guid=client_guid, description=description, user_guid=user_guid,
            domain_id=domain_id, folder_id=folder_id, register_id=register_id,
            structure_name=structure_name, receipt_date=document_date,
            fiscal_year=fiscal_year, fiscal_month=fiscal_month)
        file_id = self._client.upload_document_file(pdf_bytes)
        payload = build_create_payload(
            file_id=file_id, client_guid=client_guid, description=description,
            user_guid=user_guid, domain_id=domain_id, folder_id=folder_id,
            register_id=register_id, structure_name=structure_name,
            receipt_date=document_date, fiscal_year=fiscal_year, fiscal_month=fiscal_month)
        try:
            created = self._client.create_document(payload)
        except DatevMaybeCreated as e:
            # timeout / transport failure / 5xx AFTER the request left: the document MAY exist.
            # New key (not ``created``, which stays reserved for a known creation).
            return {"ok": False, "maybe_created": True, "file_id": file_id,
                    "http_status": e.status,
                    "error": "Dokument wurde möglicherweise angelegt – in DATEV prüfen, "
                             f"bevor erneut abgelegt wird (Beleg: {description})."}
        except DatevUnparseableResponse as e:
            if e.status is not None and 200 <= e.status < 300:
                # POST /documents answered 2xx but the body is unusable: the document EXISTS.
                return self._created_unlinked(file_id, description, e.status)
            raise
        new_guid = created.get("id")
        if not new_guid:
            # The upload + create went through, but the server named no document id (neither
            # body nor Location): the document EXISTS yet cannot be linked.
            return self._created_unlinked(file_id, description, created.get("http_status"))
        sid = None
        try:
            sid = structure_item_id_for_file(
                self._client.list_structure_items(new_guid), file_id)
        except Exception:
            sid = None
        prov = {"doc_guid": new_guid, "file_id": file_id, "structure_item_id": sid,
                "correspondence_partner_guid": client_guid, "source_name": structure_name}
        return {"ok": True, "provenance": prov, "http_status": created.get("http_status")}

    @staticmethod
    def _created_unlinked(file_id, description, http_status):
        """The 'created, unlinked' state: the document exists in DATEV (DokAb has no rollback), so
        the caller must NEVER file again; ``ok`` stays False so nothing adopts provenance."""
        return {"ok": False, "created": True, "linked": False, "file_id": file_id,
                "http_status": http_status,
                "error": "Dokument wurde in DATEV angelegt, konnte aber nicht verknüpft werden - "
                         f"NICHT erneut ablegen, in DATEV prüfen (Beleg: {description})."}

    def _safe_users(self):
        try:
            return self._client.list_users()
        except Exception:
            return []

    def _is_my_checkout(self, doc):
        """Is ``doc`` checked out by the CONNECTING user (the normal DokOrg edit flow)? Decided by
        the Windows **session user** in ``checkout_computer`` (the machine label / Nutzer-GUID / SID
        are unreliable here), with the DMS user id as a bonus signal.
        Conservative — unconfirmed ⇒ False ⇒ another user's checkout blocks the write-back.

        The breadcrumb logs BOTH sides of the computer/owner comparison (the checkout vs. this
        session) so the match rule can be verified — and hardened to require a computer+owner
        match — from the host's field diagnostics."""
        my_machine, my_user = _local_identity()
        me_dms = pick_connection_user(self._safe_users(), self._my_sid) or {}
        sid_match = (bool(me_dms.get("sid")) and bool(self._my_sid)
                     and str(me_dms.get("sid")).lower() == str(self._my_sid).lower())
        # The DMS id is an accept signal ONLY when the user was identified by SID. The
        # first-active fallback is an arbitrary person (see pick_connection_user); treating their
        # id as "me" would show someone else's checkout as my own.
        my_dms_id = me_dms.get("id") if sid_match else None
        mine = is_my_checkout(doc, my_machine=my_machine, my_user=my_user, my_dms_id=my_dms_id)
        d = doc if isinstance(doc, dict) else {}
        cc = str(d.get("checkout_computer") or "")
        m = re.search(r"\(([^)]+)\)", cc)
        sess_user = m.group(1).strip() if m else ""
        cu = d.get("checkout_user")
        cu = cu if isinstance(cu, dict) else {}
        same_session_user = bool(my_user) and sess_user.lower() == str(my_user).lower()
        same_dms_user = (bool(my_dms_id) and cu.get("id") is not None
                         and str(cu.get("id")).strip().lower() == str(my_dms_id).strip().lower())
        diag("[datev] checkout ownership: mine=%s | CHECKOUT computer=%r session_user=%r "
             "user={name=%r id=%r is_deleted=%r} | ME computername=%r username=%r sid=%r "
             "conn_user={name=%r id=%r sid=%r via=%s} | same_session_user=%s same_dms_user=%s"
             % (mine, cc, sess_user, cu.get("name"), cu.get("id"), cu.get("is_deleted"),
                my_machine, my_user, self._my_sid, me_dms.get("name"), me_dms.get("id"),
                me_dms.get("sid"), "sid" if sid_match else "first-active",
                same_session_user, same_dms_user))
        return mine


def _current_user_sid():
    """The connecting Windows user's SID (``whoami /user``) for SCIM user matching, or None.
    Best-effort + Windows-only; the create flow falls back to the first active user."""
    try:
        import subprocess
        from datev.transport import system32_exe  # absolute path — never the CWD search (L9)
        out = subprocess.run([system32_exe("whoami.exe"), "/user", "/fo", "csv", "/nh"],
                             capture_output=True, timeout=10,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        # CSV: "DOMAIN\user","S-1-5-…"
        raw = out.stdout or b""
        # bytes decoded as ASCII, errors ignored: the SID is ASCII, the account name (OEM / ANSI umlauts) may not be (R23-3)
        text = raw if isinstance(raw, str) else bytes(raw).decode("ascii", "ignore")
        parts = [p.strip().strip('"') for p in text.strip().split(",")]
        for p in parts:
            if p.startswith("S-1-"):
                return p
    except Exception:
        pass
    return None
