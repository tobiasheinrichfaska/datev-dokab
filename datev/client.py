# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (C) 2026 Tobias Heinrich
"""DATEVconnect DMS v2 client, governed by the probe GUI. Round 1 = read; round 2a adds
CREATE-ONLY writes (upload a file, create a document) + the master-data client lookup that
turns a Mandant number into the required ``correspondence_partner_guid``. HTTP is injected
(Transport) so this is unit-tested with a fake — no live DATEVconnect. Errors are mapped to
DatevAuthError (401) / DatevLicenseError (missing component license) / DatevError."""
import base64
import json
import re

from .config import iam_base_url, master_data_base_url
from .endpoints import ENDPOINTS, build_url
from .types import (DatevAuthError, DatevError, DatevLicenseError, DatevMaybeCreated,
                    DatevNotSent, DatevResponseTooLarge, DatevUnparseableResponse, clean_text,
                    shown)
from .types import GUID_RE as _GUID_RE, NUM_ID_RE as _ASCII_INT   # one definition each (R23-4)

_LICENSE_STRONG = re.compile(r"\bk0001928\b|\bno licen[sc]e found\b", re.IGNORECASE)
_LICENSE_RE = re.compile(r"\b(?:lizenz\w*|licen[sc]e\w*|k0001928|63218)\b", re.IGNORECASE)
# 4xx other than 400/401/402/403 (404 "File 63218 not found", 409, 422 ...) is an ordinary refusal:
# only the recorded DATEV phrase / component id / "product 63218" counts there, never a loose word.
_LICENSE_MID = re.compile(r"\bk0001928\b|\bno licen[sc]e found\b|\bproduct 63218\b", re.IGNORECASE)
_LICENSE_LOOSE_STATUS = (400, 401, 402, 403)


_ENVELOPE_PROBE_MAX = 4096


def _text(b):
    if isinstance(b, (bytes, bytearray)):
        return b.decode("utf-8", "replace")
    return b or ""


MAX_ID = 2**63 - 1


def _ascii_id(value, what, minimum=1, label=None):
    """A DATEV numeric id as int in ``minimum``..2**63-1 (``minimum`` is 1 unless a caller says
    otherwise): an int (never bool/float) or a pure-ASCII digit string of at most 19 digits. Anything
    else (bool, float, below ``minimum``, > int64, fullwidth/superscript digits, whitespace, a trailing
    newline, 5000 digits, containers) raises DatevError instead of being coerced. ``label`` is the
    German name of a CALLER-supplied field (its message must not claim the server sent it); without it
    the id is one the server (or a checkout path) delivered."""
    number = None
    if isinstance(value, bool):
        pass
    elif isinstance(value, int):
        number = value
    elif isinstance(value, str) and _ASCII_INT.fullmatch(value):
        number = int(value)
    if number is not None and minimum <= number <= MAX_ID:
        return number
    if label:
        raise DatevError(f"Ungültige Angabe {label}: {shown(value)}")
    raise DatevError(f"Ungültige {what} vom DATEV-Server: {shown(value)}")


def _is_error_envelope(parsed):
    """THE rule for a DATEV error/license envelope delivered with a 2xx: a JSON object whose
    ``error`` or ``error_description`` is truthy. ``"error": null`` (a present but empty field)
    is not an error."""
    return isinstance(parsed, dict) and bool(parsed.get("error_description") or parsed.get("error"))


_MAX_ERROR_TEXT = 500      # an error MESSAGE never carries more than this (the full body stays in .body)


def _error_from_body(text, status, name):
    desc = text
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            desc = parsed.get("error_description") or parsed.get("error") or text
    except (ValueError, TypeError, RecursionError):    # deeply nested JSON: keep the raw text
        pass
    if not isinstance(desc, str):      # a hostile/odd server may send a dict/int here
        desc = str(desc)
    # Below 500 (2xx envelope / 4xx = an ANSWER) any whole-word hint classifies. A 5xx is "outcome
    # unknown" (maybe_created / maybe_written) and counts as a licence refusal ONLY for the recorded
    # DATEV phrase ("No License found for component K0001928 ..."), never for an incidental word/id.
    strong_only = isinstance(status, int) and status >= 500
    ordinary_4xx = (isinstance(status, int) and 400 <= status < 500
                    and status not in _LICENSE_LOOSE_STATUS)
    pattern = _LICENSE_STRONG if strong_only else (_LICENSE_MID if ordinary_4xx else _LICENSE_RE)
    licensed = bool(pattern.search(desc or ""))
    if len(desc) > _MAX_ERROR_TEXT:    # a 200 KB error page must not travel into UI/host messages
        desc = desc[:_MAX_ERROR_TEXT] + "…"
    desc = clean_text(desc)            # (R21-2) no control characters in the MESSAGE (the raw body stays in .body)
    if licensed:
        return DatevLicenseError(desc, status, text)
    return DatevError(desc or f"DATEV {name} fehlgeschlagen ({status})", status, text)


_LOCATION_MAX = 2048
_BAD_LOCATION = re.compile(r"[\x00-\x20\x7f-\x9f\u2028\u2029]")
_CTRL_LOCATION = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")   # (R22-4) like _BAD_LOCATION, but a space is tolerated for id recovery


def _location_ok(loc):
    """(R21-3) A ``Location`` header is returned to the caller only if it is a plain string without control
    characters or whitespace, at most 2048 characters long, and either a relative reference (same origin by
    definition) or an ``https`` URL with a host. ``http`` / ``ftp`` / ``file`` / ``javascript`` etc. are dropped."""
    if not isinstance(loc, str) or not loc or len(loc) > _LOCATION_MAX or _BAD_LOCATION.search(loc):
        return False
    try:
        from urllib.parse import urlsplit
        parts = urlsplit(loc)
        if not parts.scheme and not parts.netloc:
            return True
        return parts.scheme.lower() == "https" and bool(parts.hostname)
    except ValueError:
        return False


class DatevConnectClient:
    def __init__(self, config, transport, master_data_base=None):
        self._cfg = config
        self._transport = transport
        # master-data lives at a different path on the same host (round 2); derive if not given.
        self._md_base = master_data_base or master_data_base_url(config.base_url)
        self._iam_base = iam_base_url(config.base_url)
        self._auth = None
        if config.username and config.password:
            raw = f"{config.username}:{config.password}".encode("utf-8")
            self._auth = "Basic " + base64.b64encode(raw).decode("ascii")

    def _headers(self, accept="application/json", content_type=None):
        headers = {"Accept": accept}
        if content_type:
            headers["Content-Type"] = content_type
        if self._auth:
            headers["Authorization"] = self._auth
        return headers

    def _check(self, res, name):
        if res.status == 401:
            raise DatevAuthError("Nicht autorisiert (401) — Anmeldedaten prüfen.",
                                 res.status, _text(res.body))
        if res.status >= 400:
            raise _error_from_body(_text(res.body), res.status, name)
        if 300 <= res.status < 400:    # we never follow redirects; a 3xx is not a success
            raise DatevError(f"DATEV {name}: unerwartete Weiterleitung ({res.status}).",
                             res.status, _text(res.body))
        return res

    def _check_envelope(self, res, name):
        """A license/error envelope can arrive WITH a 2xx status. For calls whose success body is
        empty (204) or opaque, reject a JSON object carrying ``error``/``error_description``."""
        text = _text(res.body).lstrip("\ufeff").strip()    # tolerate a UTF-8 BOM
        if text.startswith("{"):
            try:
                parsed = json.loads(text)
            except (ValueError, RecursionError):
                return res
            # ``"error": null`` is a field that is present but empty, not an error
            if _is_error_envelope(parsed):
                raise _error_from_body(text, res.status, name)
        return res

    def _send(self, name, params=None, query=None, accept="application/json",
              body=None, content_type=None):
        method, tmpl = ENDPOINTS[name]
        url = build_url(self._cfg.base_url, tmpl, params, query)
        res = self._transport(method, url, self._headers(accept, content_type), body)
        return self._check(res, name)

    def _send_url(self, method, url, name, accept="application/json", body=None,
                  content_type=None):
        """Like ``_send`` but to an arbitrary URL (master-data lives off the DMS base)."""
        res = self._transport(method, url, self._headers(accept, content_type), body)
        return self._check(res, name)

    def _as_json(self, res, name):
        text = _text(res.body).lstrip("\ufeff").strip()    # BOM / whitespace-only body == empty
        try:
            parsed = json.loads(text or "null")
        except (ValueError, RecursionError):
            raise DatevError(f"Ungültiges JSON von {name}", res.status, _text(res.body))
        # DATEVconnect can return a license/error envelope WITH a 2xx status.
        if _is_error_envelope(parsed):
            raise _error_from_body(text, res.status, name)
        return parsed

    def _json(self, name, **kw):
        return self._as_json(self._send(name, accept="application/json", **kw), name)

    # --- read API (round 1) ------------------------------------------------
    def get_info(self):
        """The active-data-path info, incl. ``feature`` = DokAB / DokAbRev / DMS."""
        return self._json("info")

    def list_domains(self, filter=None):
        return self._json("domains", query={"filter": filter})

    def list_documents(self, filter=None, top=None, skip=None):
        return self._json("documents", query={"filter": filter, "top": top, "skip": skip})

    def get_document(self, doc_id):
        return self._json("document", params={"id": doc_id})

    def get_document_raw(self, doc_id):
        """GET /documents/{id} returning the HTTP status + raw body verbatim (no parsing/
        filtering) — the decisive existence check: 200 with real data = exists, 404 = never
        persisted. A >=400 raises (so the status/body still surface via the error path)."""
        res = self._send("document", params={"id": doc_id}, accept="application/json")
        return {"http_status": res.status, "raw_body": _text(res.body),
                "location": res.headers.get("location")}

    def list_structure_items(self, doc_id):
        return self._json("structure_items", params={"id": doc_id})

    def get_document_file(self, file_id):
        """The raw bytes of a document file (binary; octet-stream)."""
        res = self._send("document_file", params={"file_id": file_id},
                         accept="application/octet-stream")
        body = res.body
        # A licence/error envelope can arrive with a 2xx. Only a SMALL body that starts with "{" is
        # inspected, so a real (large / %PDF) file is never parsed or affected.
        if isinstance(body, (bytes, bytearray)) and len(body) <= _ENVELOPE_PROBE_MAX:
            head = bytes(body).lstrip(b"\xef\xbb\xbf").lstrip()
            if head.startswith(b"{"):
                self._check_envelope(res, "document_file")
        return body

    # --- master-data (round 2a): Mandant number -> correspondence_partner_guid ----------
    def list_clients(self):
        """All clients from Client-Master-Data. A list (or an envelope with a ``clients``
        array) of ``{id (GUID), number, name, …}``."""
        url = self._md_base.rstrip("/") + "/clients"
        return self._as_json(self._send_url("GET", url, "clients"), "clients")

    def resolve_client_guid(self, number):
        """The GUID (``Client.id``) for a Mandant number — the required
        ``correspondence_partner_guid`` for a document create. Raises if not found."""
        if isinstance(number, bool) or not isinstance(number, (str, int)) or not str(number).strip():
            raise DatevError("Ungültige Mandantennummer.")
        want = str(number).strip()
        data = self.list_clients()
        clients = data.get("clients", data) if isinstance(data, dict) else data
        if not isinstance(clients, list):   # {"a": 1} / 5 / "abc": no usable rows
            clients = []
        for c in clients:
            if not isinstance(c, dict):     # a malformed row is skipped, never an AttributeError
                continue
            cn = c.get("number")
            if isinstance(cn, bool) or not isinstance(cn, (str, int)):
                continue
            if str(cn).strip() == want:
                guid = c.get("id")
                if isinstance(guid, str) and _GUID_RE.fullmatch(guid):
                    return {"guid": guid, "name": c.get("name"), "number": c.get("number")}
        raise DatevError(f"Mandant {want} nicht gefunden (Client-Stammdaten).")

    def list_document_states(self):
        """GET /documentstates — the predefined states (id is server-assigned), so create
        must use one of these ids."""
        return self._json("documentstates")

    def list_users(self):
        """IAM users (id GUID, name, is_deleted) — to fill the document's mandatory ``user``
        with a live, non-deleted GUID (ideally the connecting clerk)."""
        url = self._iam_base.rstrip("/") + "/users"
        return self._as_json(self._send_url("GET", url, "users"), "users")

    # --- create only (round 2a) ---------------------------------------------------------
    def upload_document_file(self, pdf_bytes):
        """POST the file bytes (octet-stream) -> the new ``document_file_id`` (int)."""
        res = self._send("document_files_create", accept="application/json",
                         body=pdf_bytes, content_type="application/octet-stream")
        parsed = self._as_json(res, "document_files_create")
        file_id = parsed.get("id") if isinstance(parsed, dict) else None
        if file_id is None:
            raise DatevError("Kein document_file_id in der Upload-Antwort.", res.status,
                             _text(res.body))
        # DATEV returns the id as a STRING, but DocumentCreate.structure_items[].document_file_id
        # is typed integer — sending the string leaves the file unbound (structure-less doc).
        return _ascii_id(file_id, "document_file_id")

    # --- exchange / delete (round 2b) ---------------------------------------------------
    def update_structure_item(self, doc_id, structure_item_id, document_file_id,
                              revision_comment=None):
        """PUT /documents/{id}/structure-items/{sid} — swap the file of a structure item to a
        newly uploaded ``document_file_id`` (in-place file replacement). DokAb overwrites;
        DMS keeps a revision. Returns the HTTP status + raw body."""
        sid = _ascii_id(structure_item_id, "structure_item_id")
        payload = {"id": sid, "document_file_id": _ascii_id(document_file_id, "document_file_id")}
        if revision_comment:
            payload["revision_comment"] = revision_comment
        body = json.dumps(payload).encode("utf-8")
        res = self._send("structure_item_update",
                         params={"id": doc_id, "sid": sid},
                         body=body, content_type="application/json")
        self._check_envelope(res, "structure_item_update")
        return {"http_status": res.status, "raw_body": _text(res.body)}

    def delete_document(self, doc_id):
        """DELETE /documents/{id} — remove our test document (cleanup)."""
        res = self._send("documents_delete", params={"id": doc_id})
        self._check_envelope(res, "documents_delete")
        return {"http_status": res.status, "raw_body": _text(res.body)}

    def create_document(self, payload):
        """POST a DocumentCreate body -> the created Document. The live server may answer 201 with
        an empty body and the new id only in the ``Location`` header, so we fall back to that
        (and always surface the HTTP status) instead of returning a confusing empty result; that
        also holds when the body is unparseable (a GUID in ``Location`` still names the document;
        ``DatevUnparseableResponse`` only when no id can be found at all).
        A result carries ``id`` ONLY when it is a GUID. A timeout / transport failure / 5xx raises
        ``DatevMaybeCreated`` (the request left; the document may exist). Never retried here."""
        body = json.dumps(payload).encode("utf-8")
        try:
            res = self._send("documents_create", accept="application/json",
                             body=body, content_type="application/json")
        except (DatevAuthError, DatevLicenseError):
            raise                          # the server answered and said no
        except (DatevMaybeCreated, DatevNotSent):
            raise                          # NotSent: the request never left -> plain error
        except DatevResponseTooLarge as e:   # (R21-1) answered, but the body was over the cap: outcome unknown
            raise DatevMaybeCreated(str(e), None, e.body) from e
        except DatevError as e:
            if e.status is not None and e.status < 500:
                raise                      # 3xx/4xx: the server refused, nothing was created
            raise DatevMaybeCreated(str(e), e.status, e.body) from e
        except Exception as e:             # raw transport error (OSError/timeout from urllib …)
            raise DatevMaybeCreated(f"Verbindungsfehler bei documents_create: {clean_text(e)}") from e
        text = _text(res.body).lstrip("\ufeff").strip()
        parsed = None
        unparseable = False
        if text:
            try:
                parsed = json.loads(text)
            except (ValueError, RecursionError):
                unparseable = True         # not fatal yet: a GUID in Location still links it
        body_id = parsed.get("id") if isinstance(parsed, dict) else None
        valid_body_id = isinstance(body_id, str) and bool(_GUID_RE.fullmatch(body_id))
        if _is_error_envelope(parsed) and not valid_body_id:    # a valid id wins over an error field
            raise _error_from_body(text, res.status, "documents_create")
        if valid_body_id:
            parsed["http_status"] = res.status    # OUR status, never a "http_status" the server put in the body
            return parsed
        # no usable body id: recover the created id from Location (201 Created)
        loc = res.headers.get("location")
        result = {"http_status": res.status}
        if loc and isinstance(loc, str) and len(loc) <= _LOCATION_MAX and not _CTRL_LOCATION.search(loc):
            if _location_ok(loc):    # (R21-3) only a sane Location is handed back
                result["location"] = loc
            # (R22-4) a space (the only thing the strict gate rejects here) must not hide the id: recover it from the
            # last path segment after stripping, but never return the raw location in that case
            last = loc.split("#", 1)[0].split("?", 1)[0].strip().rstrip("/").split("/")[-1].strip()
            if _GUID_RE.fullmatch(last):   # an id is a GUID, never "documents", a number or empty
                result["id"] = last
        elif parsed is not None:
            result["body"] = parsed
        if unparseable and "id" not in result:
            raise DatevUnparseableResponse("Ungültiges JSON von documents_create", res.status, text)
        return result
