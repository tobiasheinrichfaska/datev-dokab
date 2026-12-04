# datev-dokab

Headless, dependency-free Python client for the **DATEVconnect Dokumentenablage (DMS v2)**:
read documents, file new ones, and write edited bytes back to an existing document with a
conservative, pure guard (`datev.writeback.decide_save_back`) that refuses to overwrite when the
server state no longer matches what was opened. The import name is `datev`.

Used by the DigitalerUnterlagenOrdner (BelegTool) project in its optional "DATEV mode". Origin: split out
with its full history from DigitalerUnterlagenOrdner (`packages/datev-dokab`) on 2026-11-27. No UI, no third-party dependencies; the transport is injected, so everything
except the real network call is unit-testable.

## Contents

- [Requirements](#requirements)
- [Install](#install)
- [Quick start (runnable, fake transport)](#quick-start-runnable-fake-transport)
- [Configuration](#configuration)
- [Security notes](#security-notes)
- [Result and error conventions](#result-and-error-conventions)
- [Diagnostics and privacy](#diagnostics-and-privacy)
- [Handover to the PC (German): what only a real DATEV/Windows setup can verify](docs/UEBERGABE_PC.md)
- [Trademark notice](#trademark-notice)
- [License](#license)

## Requirements

- Python >= 3.12 (the versions CI covers: 3.12, 3.13, 3.14; the host application needs 3.12+ as well)
- **Windows with `curl.exe`** (in-box since Windows 10 1803) for the default SSO transport
  (`--negotiate -u :`, authenticates as the logged-in Windows user). The pure logic and the tests run on any OS.
- A reachable on-prem DATEVconnect server (not included; no vendor spec is shipped).

## Install

```
pip install .                     # from this directory
pip install "datev-dokab @ git+https://github.com/tobiasheinrichfaska/datev-dokab.git@v0.2.0"
pip install -e .[dev] && pytest   # development
```

## Quick start (runnable, fake transport)

The README example below is executed by `tests/test_datev_r22.py`, so it cannot rot. A **transport** is any
callable `(method: str, url: str, headers: dict, body: bytes | None) -> datev.types.HttpResponse`, where
`HttpResponse(status: int, headers: dict, body: bytes)` carries lower-case header names. The **default** transport
built by `DatevService.connect()` is the SSO transport `datev.transport.make_curl_sso_transport`, which works on
**Windows with `curl.exe` only**; on any other OS inject your own client / transport as below.

<!-- example:happy-path -->
```python
import json
from datev import DatevConfig, DatevConnectClient, DatevService, verdicts
from datev.types import HttpResponse

DOC = "0a0a0a01-0000-4000-8000-000000000001"      # the document being edited
NEW = "0a0a0a01-0000-4000-8000-000000000002"      # the document file_document will create
MANDANT = "0a0a0a01-0000-4000-8000-0000000000c1"  # client (Mandant) GUID
USER = "0a0a0a01-0000-4000-8000-0000000000a1"     # DATEV user GUID


class FakeDatev:
    """A tiny in-memory DATEVconnect: just enough routes for open -> write back -> file anew."""

    def __init__(self):
        self.files = {"100": b"%PDF-1.7 original"}
        self.items = {DOC: [{"id": "5", "document_file_id": "100"}]}
        self.change = "2026-11-29T10:00:00"

    def __call__(self, method, url, headers, body):
        def json_resp(obj, status=200):
            return HttpResponse(status, {}, json.dumps(obj).encode())
        tail = url.split("/datev/api/")[1]
        if method == "GET" and tail == "dms/v2/info":
            return json_resp({"feature": "DokAb"})
        if method == "GET" and tail == "iam/v1/users":
            return json_resp([{"id": USER, "display_name": "Clerk", "active": True}])
        if method == "GET" and tail == f"dms/v2/documents/{DOC}":
            return json_resp({"id": DOC, "change_date_time": self.change, "checked_out": False})
        if method == "GET" and tail.endswith("/structure-items"):
            return json_resp(self.items[tail.split("/")[3]])
        if method == "GET" and "/document-files/" in tail:
            return HttpResponse(200, {}, self.files[tail.rsplit("/", 1)[1]])
        if method == "POST" and tail == "dms/v2/document-files":
            file_id = str(100 + len(self.files))
            self.files[file_id] = body
            return json_resp({"id": file_id})
        if method == "PUT" and "/structure-items/" in tail:
            self.items[DOC][0]["document_file_id"] = str(json.loads(body)["document_file_id"])
            self.change = "2026-11-29T10:05:00"
            return HttpResponse(204, {}, b"")
        if method == "POST" and tail == "dms/v2/documents":
            file_id = json.loads(body)["structure_items"][0]["document_file_id"]
            self.items[NEW] = [{"id": "7", "document_file_id": str(file_id)}]
            return json_resp({"id": NEW}, 201)
        return HttpResponse(404, {}, b"{}")


client = DatevConnectClient(DatevConfig(base_url="https://datev.example/datev/api/dms/v2"), FakeDatev())
service = DatevService.connect(client=client, my_sid="S-1-5-21-1")        # injected client: no curl, no network
assert service.status()["connected"] is True

# 1. a document was checked out as ...\<doc-guid>\100: capture where it came from + the open-time baseline
opened = b"%PDF-1.7 original"
provenance, baseline = service.capture_provenance(rf"C:\Temp\{DOC}\100", opened)

# 2. write the edited bytes back (guarded). ALWAYS pass user_confirmed with the user's real answer.
result = service.writeback(provenance, baseline, b"%PDF-1.7 edited", user_confirmed=True)
assert result["ok"] and result["verdict"] == verdicts.OK
provenance, baseline = result["provenance"], {                      # next write-back starts from the new state
    "open_change_dt": result["new_change_dt"], "opened_sha256": result["new_sha256"]}

# 3. file a NEW document (upload -> create); the result links it to the working document
filed = service.file_document(b"%PDF-1.7 new", client_guid=MANDANT, description="Beleg 1")
assert filed["ok"] and filed["provenance"]["doc_guid"] == NEW
```

## Configuration

`datev.config.json` (`base_url`, `verify_tls` are used by `DatevService.connect`; `auth`, `user` and `password` are **not**
read by `connect()`, which is SSO only - `datev.config.resolve_auth_mode` is a helper without a live caller) is read **only next to
the executable** when frozen, or from the folder named by the environment variable
`DATEV_CONFIG_DIR` (source/dev runs), otherwise from the folder containing the `datev` package.
It is **never** read from the current working directory. (When pip-installed, "the folder containing the
package" is `site-packages`, a shared directory: set `DATEV_CONFIG_DIR` there. The frozen exe is the
intended deployment.) An existing but unusable file (bad JSON / encoding, not an object) raises a
`DatevError` naming the file; it does not fall back to the placeholder. UTF-8 BOM and UTF-16 BOM
files are accepted. An empty / whitespace-only file counts as `{}` (logged); a dangling symlink, a
pathologically nested file (`RecursionError`) and any other unusable file raise `DatevError`.
`base_url` (file value and the host's `dms_base_url` override alike) goes through one policy,
`datev.config.validate_base_url`: https only, no credentials, no control characters, valid port.
`DatevService.connect` raises `DatevError` for an invalid one (never `ValueError`); only `null` / an absent
key means "not configured", every other value (`false`, `0`, `""`, `[]`, ...) is an unusable one and fails the
connect; the lenient `dms_base_url()` helper falls back to the placeholder instead. `verify_tls` is read
as a strict JSON boolean: any other value is ignored (the host default applies), so `0` / `"false"` can
never switch TLS verification off. A settings override still beats a
broken file, but then **nothing** of the file applies, including `verify_tls: false` (a self-signed
non-default host then fails with a TLS error, the safe failure).
The built-in default host `your-datev-server:58452` is a placeholder; set the real host in the config.

## Security notes

- The DATEV host must be **https only**, without credentials in the URL; other schemes are rejected
  (`DatevService.connect` raises `DatevError`; only the lenient `dms_base_url()` helper falls back to the
  placeholder instead). curl runs with `--proto =https --proto-redir =https`.
- The config is never taken from the CWD (a planted file next to a received document could redirect
  SSO traffic to an attacker host).
- `curl.exe`/`whoami.exe` are invoked by absolute System32 path.
- Write-back is guarded: every verdict decided before the upload (`declined`, `locked`, `checked_out_self`, the `conflict_*` verdicts, `file_changed`, `no_structure_item`, `backup_failed` and `error` from the input checks) writes nothing; `maybe_written` and an `error` after the upload/`PUT` was attempted may have written (see `backup_path` / `new_file_id` in the result). DokAb keeps no revision, so an accepted
  write-back is a permanent overwrite (callers should back up first, as `DatevService` does).
- Outcome contracts: `DatevNotSent` (a `DatevError`, status `None`) means the request never left
  (connect refused, DNS, TLS handshake, `curl.exe` missing, temp-file error) - safe to retry, and
  `create_document` re-raises it as a plain error. A failure after the request left (timeout, reset,
  5xx) on `POST /documents` is `DatevMaybeCreated`. A `GET`/`HEAD` whose curl exit code is non-zero
  despite an HTTP status (truncated body) raises `DatevError` and is retried once. A curl timeout
  (exit 28) that happened before the TLS handshake completed (connect phase; `-w` reports
  `time_appconnect` 0 and nothing uploaded) is also `DatevNotSent`; a timeout after the connect stays
  a maybe-sent `DatevError`. With `--negotiate` curl first sends an unauthenticated probe (401) and
  `-w %{http_code}` keeps that status when the authenticated second leg then stalls or resets: a
  `POST`/`PUT` that ended with an abnormal curl exit (non-zero, also a signal) and status 401/407 is
  therefore a maybe-sent `DatevError` (`maybe_created` / `maybe_written`), never a `DatevAuthError`; a
  clean exit with 401 is still `DatevAuthError`, and any other status with an abnormal exit is a response.
- `DatevUnparseableResponse` (a `DatevError`, exported in `__all__`) means the server answered but the
  body could not be read (truncated or not JSON). `file_document` (not `create_document`, which re-raises it) maps it to a created-but-unlinked
  filing, see the result keys below.
- `DatevService.writeback` verdict `maybe_written` (`ok: False`, German text "DATEV hat die Änderung
  möglicherweise erhalten – in DATEV prüfen"): the `PUT` failed with no status or a 5xx, so DATEV may
  already hold the edit. It is **never retried automatically** (DokAbRev/DMS would keep a second
  revision); the result carries `backup_path` and `new_file_id`. A 4xx/401/license/not-sent PUT stays `error`.
- In `writeback`, a `get_document` answer that is `null` or not a dict is an `error` verdict (nothing is written); `comment` must be a string or `None` and `backup_dir` only `None`/`''` (any other falsy value is `backup_failed`); an empty remote file, an empty opened baseline (`capture_provenance` returns `(None, None)`) and non-bytes input are refused. A holder in `checkout_user` / `checkout_computer` counts as a checkout even when `checked_out` is absent, `null` or `false` (own: `checked_out_self`, other: `locked`).
- `-k` (self-signed TLS) trust is **all-or-nothing**: there is no pinning. It is enabled for loopback
  hosts, the built-in default host and any host with `verify_tls: false`; SSO (Negotiate) then runs
  over an unverified channel, so use it only on a trusted internal network.
- **Response size cap (round 21):** both transports take `max_response_bytes` (default `datev.transport.DEFAULT_MAX_RESPONSE_BYTES` = 256 MiB, overridable, must be an int > 0). curl gets `--max-filesize` AND the `-o` temp file's size is checked with `os.path.getsize` before it is read into memory (one copy in memory); the urllib transport reads in 64 KiB chunks and stops once the count exceeds the cap (memory follows what arrives). A larger body raises `DatevResponseTooLarge` (a `DatevError`, status always `None`, never `DatevNotSent`): for a write it counts as *maybe sent* (`create_document` -> `DatevMaybeCreated`, `writeback` -> `maybe_written`), so a write that succeeded is never reported as "not sent"; GETs are not retried on it. Document-file downloads (`Accept: application/octet-stream`) are fetched without `--compressed` and send `Accept-Encoding: identity` (both transports), so there is no decompression bomb and a gzipping server cannot hand back undecoded bytes; JSON calls keep `--compressed`. Residual risk: a hostile server can still write up to the cap (or, for a body without a length, whatever arrives within `--max-time`) into the temp directory before the check runs. Separately, the `timeout` bounds a call in time: (the transport's `timeout` (default 40 s) controls the cap, curl gets `--max-time` = `max(timeout - 10, 15)` s for `timeout >= 20` (30 s by default), else `0.75 * timeout`, and the Python wait stays the larger backstop; `timeout` must be a number > 0, `make_curl_sso_transport(timeout=None)` raises `DatevError` at construction - there is no "no timeout" mode); the DATEV server is
  assumed to be trusted. The `urllib` probe transport has no slowloris protection (no total deadline, only per-socket timeouts); it is probe-only.
- Server-derived text in messages (`error_description`, curl stderr, `error` / `detail` of `writeback`, `status()['config_error']`) goes through `datev.types.clean_text`: CR / LF / CRLF become one space, the other C0/C1 control characters (ESC, NUL, U+0085, U+2028/2029 ...) become visible `\xNN` / `\uNNNN` escapes (`DatevError.body` keeps the raw body). A `Location` header is returned by `create_document` only if it has no control characters / whitespace, is at most 2048 characters and is relative or `https`; otherwise it is dropped (the document id is still recovered when its last path segment is a GUID, even if the header contains a space; control characters and oversize headers yield no id). `writeback` refuses (`backup_failed`) a `backup_dir` whose last path component (trailing separators stripped) is a symlink or a Windows junction; other reparse points such as OneDrive placeholders are accepted.
- A stale `checkout_user` / `checkout_computer` left on a document after check-in keeps write-back blocked (`locked` / `checked_out_self`): this is documented fail-closed behaviour, the tool cannot tell stale from live. To resolve it, clear the checkout holder in DATEV (check the document in / release the checkout there) and re-open the document.
- The `urllib` transport (`make_urllib_transport`, Basic auth) exists for the standalone probe only; it
  does not follow redirects, but it does not enforce https either (plain `http://` is accepted; any other
  scheme such as `file://`, `ftp://` or `data:` is refused as `DatevNotSent` before any I/O). It applies the
  same pre-flight checks as the curl transport (method, URL, header names and values; also an ASCII-only URL
  and latin-1 header values, which is all `http.client` can encode), so an invalid request is `DatevNotSent`
  and never `DatevMaybeCreated`. The in-app path always uses curl.
- **Proxy environment variables are inherited, by design.** `curl.exe` honours `HTTPS_PROXY` / `https_proxy`
  (also `ALL_PROXY` / `all_proxy`, and `NO_PROXY`) from the environment of the process; `urllib` honours `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY`
  but does not read `ALL_PROXY` (curl only). A terminal
  server may require a proxy, so the transports do not pass `--noproxy '*'`. A proxy therefore sees the
  target host and, with `-k` / `verify_tls: false`, can man-in-the-middle the TLS session: keep these
  variables unset (or `NO_PROXY` including the DATEV host) unless a proxy is really intended. curl is started
  with `-q` as its first argument, so a `_curlrc` / `.curlrc` is never read (proxy variables are still inherited).
- `DATEV_CONFIG_DIR`: an empty value counts as unset; a non-empty value that is not an existing folder is an
  error (`DatevError`), never a silent fallback to the placeholder host. An unknown `auth` value is an error too.
- `curl` is called with `--globoff`, so `{}` / `[]` in a URL are never expanded into several requests, and
  `build_curl_args` refuses control characters (CR, LF, NUL, ...) in the method, URL, header values and
  file paths as `DatevNotSent`. Such a refusal is deterministic: `with_get_retry` does not retry it.
- Without a SID link between the Windows user and a DATEV user (common on terminal servers), the
  document `user` falls back to the first active DATEV user, and checkout ownership is decided by the
  Windows session user name only.
- Verdict `backup_failed` (additive): nothing is written to DATEV when the local backup could not be written.
- Vendor OpenAPI specs are vendor IP and are deliberately not part of this repository.

## Result and error conventions

- `DatevService.writeback(...)` **never raises** for server / input problems: it always returns a dict
  `{"ok": bool, "verdict": str, ...}`; `ok` is `True` only for verdict `"ok"` (the constants live in
  `datev.verdicts` and are re-exported as `datev.VERDICT_*`; `datev.ALL_VERDICTS` is the full set). Non-ok
  verdicts: `declined`, `locked` (+ `checkout_by`), `checked_out_self`, `conflict_changed`, `conflict_content`,
  `no_structure_item`, `file_changed`, `backup_failed` (+ `error`), `maybe_written`, `busy` (only with `lock_timeout`), `error` (+ `error`).
  Keys that appear when known: `error` (cleaned text), `detail` (cleaned exception text, `maybe_written`),
  `backup_path`, `new_file_id` (the uploaded file; on `maybe_written` the PUT may have used it), and on success
  `new_file_id`, `structure_item_id`, `http_status`, `provenance` (the updated one), `new_change_dt`, `new_sha256`.
  Any non-ok verdict means: nothing (or, for `maybe_written` / a late `error`, possibly something) was written;
  fall back to a local save.
- `DatevService.file_document(...)` **raises `DatevError`** for an invalid caller input (nothing is uploaded) and for
  a server refusal (also `DatevAuthError` / `DatevLicenseError` / `DatevNotSent`). It **returns a dict** for: success
  `{"ok": True, "provenance": {...}, "http_status"}`; no usable user `{"ok": False, "error"}`; unknown outcome
  `{"ok": False, "maybe_created": True, "file_id", "http_status", "error"}`; created but not linkable
  `{"ok": False, "created": True, "linked": False, "file_id", "http_status", "error"}` (the document EXISTS: never
  file it again). `file_document` is **not** serialised and has no de-duplication: the host must prevent a double
  submission (disable the button, one call at a time per document).
- `DatevService.capture_provenance(path, opened_bytes)` **returns** `(provenance, baseline)` or `(None, None)` (not a
  DATEV checkout path, or empty / non-bytes `opened_bytes`); it does not raise for server problems: a failed
  `get_document` leaves `baseline["open_change_dt"]` `None` (a later write-back then yields `conflict_changed`) and a
  failed structure lookup leaves `structure_item_id` `None` (-> `no_structure_item`).
- `DatevService.status()` **never raises** and `"ok"` is always `True`. `"connected"` is `False` exactly when
  `GET /info` failed during `connect()` (so `feature` is `None`); a connected-but-unlicensed or wrong server is still
  `connected: True` only if `/info` answered. `config_error` appears when the config folder is unusable.
- `DatevService.writeback` is serialised **per `doc_guid`** (a `threading.Lock` per document, across service
  instances in the process, held for the whole check -> backup -> upload -> `PUT` -> read-back sequence; the lock
  registry is refcounted and does not grow). A concurrent second call therefore sees the first one's result
  (`conflict_changed` / `file_changed`). This protects one process only: two processes / machines are still guarded
  by the server-state check alone.
  **Blocking and timeouts (R23):** the lock key is the GUID stripped, without surrounding braces, lower-cased. A call
  waiting for the lock **blocks** and cannot be cancelled, so call `writeback` from a worker thread, never from a UI
  thread. By default it waits forever; `writeback(..., lock_timeout=seconds)` waits at most that long and then returns
  verdict `busy` (`ok: False`, `datev.VERDICT_BUSY`) without touching the server. The lock is **not re-entrant**: a
  callback that calls `writeback` for the same document on the same thread deadlocks, unless `lock_timeout` is set
  (the inner call then returns `busy`).
- **Open decision for the maintainer (R22): `writeback(..., user_confirmed=True)` defaults to `True`.** A host that
  forgets to pass the user's real answer therefore overwrites a revision-less DokAb document without asking. The
  default is kept for API compatibility; always pass `user_confirmed` explicitly. Whether to make it required is
  open.
- Accepted limitation: the `new_change_dt` returned after a successful write-back is read right after the `PUT`; if DATEV
  changes the document metadata in between (another user, a background job), that change is absorbed into the new
  baseline instead of being reported as a conflict on the next write-back.
- Type information: the package ships `py.typed`; the public `DatevService` methods are annotated (results stay
  plain `dict`s, no TypedDicts).

## Diagnostics and privacy

`DatevService` writes always-on diagnostic breadcrumbs through `datev._log.diag` (the host persists them,
e.g. as `belegtool_diag.log`, bounded in size). The checkout-ownership lines intentionally contain the
**Windows user name, computer name and SID, the DATEV user names/ids and the checkout computer** - they are
the evidence needed to diagnose checkout ownership on terminal servers. Treat that log as personal data and
do not share it unredacted.

`file_document` results: success is `ok: True` with `provenance`; the "created, unlinked" state (there is no
`created_unlinked` key) is `ok: False, created: True, linked: False` plus `file_id`; an unknown outcome is
`ok: False, maybe_created: True` plus `file_id`. `created` / `linked` therefore only ever appear together,
and only for a known creation.

A created-but-unlinked filing (`file_document` returns `ok: False, created: True, linked: False` with a
`file_id`) means the document EXISTS in DATEV: callers must not file it again. `created` stays reserved
for a known creation (the server answered 2xx).

**Unknown outcome (`maybe_created`).** curl does not retry at all; the Python wrapper `with_get_retry` retries GET/HEAD once (curl and urllib transports alike, including `http.client` errors such as a bad status line or a truncated body); a write is never re-sent. If
`POST /documents` times out, fails in transport or answers 5xx, `file_document` returns
`{"ok": False, "maybe_created": True, "file_id": ..., "error": "... möglicherweise angelegt – in DATEV
prüfen ..."}` (the client raises `DatevMaybeCreated`). The document may exist: check in DATEV before
filing again; there is no automatic retry. 4xx/3xx/401/license answers are plain `DatevError`s (nothing
was created); a 5xx counts as a licence answer only with DATEV's recorded text ("No License found ... K0001928"), any other 5xx
(even one mentioning "license") stays an unknown outcome. Licence hints match whole words only. A document id is accepted only as a GUID (body or `Location`), else the filing is
"created, unlinked". An `error`/`error_description` is an error envelope only when truthy
(`"error": null` is not), and a valid `id` wins. DATEV ids must be integers in 1..2**63-1, with one
exception: `folder_id` / `register_id` also accept `0` (no spec or live answer says either way, the docs
only show 177 / 461; only the certainly invalid - bool, float, negative, > int64, non-ASCII digits - is
rejected). Every caller-supplied input is validated before the upload, so a bad value leaves no orphan
file: `domain_id` / `folder_id` / `register_id`, `client_guid` / `user_guid` (GUIDs), `description` and
`structure_name` (non-empty strings), `pdf_bytes` (non-empty bytes-like), `document_date` (ISO
`YYYY-MM-DD`, optionally with `THH:MM:SS`), `fiscal_year` (1..9999) and `fiscal_month` (1..12, only
together with a year); an invalid value raises `DatevError` from `file_document` instead of being
dropped. The file id the server returns for the upload cannot be checked before that upload; it is
validated right after it, before the create. A valid `Location` still links a created document
whose body is unparseable.

**Orphan uploads.** `POST /document-files` and `POST /documents` / `PUT structure-item` are separate calls and
DokAb has no rollback: if the upload succeeded and the following create or `PUT` fails, the uploaded file
stays on the server unreferenced (the results carry `file_id` / `new_file_id` so a caller can report it).

**Write-back backup.** `DatevService.writeback` writes the backup atomically (temp file in the same folder,
fsync, `os.replace`): a failed refresh never truncates the previous backup of the same document. If the
backup cannot be written (an `OSError`, including the atomic path, or an unusable `backup_dir` such as a NUL
or non-string value) the verdict is `backup_failed` and nothing is uploaded or `PUT`; `backup_dir=None`/`''`
means no backup is requested (any other falsy value such as `0`, `False`, `[]` is `backup_failed`). Every successful write-back keeps its own backup
`datev_backup_<doc-guid>_<file_id>.pdf` (the file id changes with each write-back, so older backups are not
replaced: they are the undo history of a revision-less DokAb). A transient `PermissionError` on the final `os.replace` (virus scanner, indexer) is retried up to 5 times with short sleeps before the verdict is `backup_failed`. On Windows without `LongPathsEnabled` a `backup_dir` whose backup file path approaches 260 characters fails with `backup_failed` (no long-path prefix is used). Nothing prunes them; deleting old ones is the
caller's job. An empty
`edited_bytes` is refused (verdict `error`). A `RecursionError` from a hostile, deeply nested error body is
classified like any other `DatevError`; error messages carry at most 500 characters of the body (the full
text stays in `DatevError.body`).

**Diagnostics sink.** `datev._log.diag` is a no-op until the host installs a sink with
`datev._log.set_diag(fn)` (`fn(msg: str) -> None`; `None` removes it); a failing sink is swallowed.
`DatevConfig.password` is excluded from `repr()`. The `datev` library logger carries a `NullHandler`: the host configures logging (handlers / levels) itself.

## Trademark notice

DATEV and DATEVconnect are trademarks of DATEV eG. This project is an independent, unofficial client and is
**not affiliated with, endorsed or sponsored by DATEV eG**. The name is used only to describe the system this
library talks to. No DATEV specification or other vendor material is included.

## License

AGPL-3.0-or-later, see [LICENSE](LICENSE) and [COPYING](COPYING) (full AGPL text) - the same as the main project. As in the main project
([DigitalerUnterlagenOrdner](https://github.com/tobiasheinrichfaska/DigitalerUnterlagenOrdner)), a
**commercial license** is available for closed-source or proprietary use (contact:
tobias.a.w.heinrich@gmail.com; terms in that repository's `LICENSE_COMMERCIAL.md`). Contributions
are subject to the project's **Contributor License Agreement** (see `CONTRIBUTING.md` of the main
repository): you grant the maintainer a perpetual, worldwide, non-exclusive, royalty-free,
irrevocable right to use, modify and redistribute your contribution under any license, including
commercial licenses. The full wording of the CLA is part of this package: [`CONTRIBUTING.md`](CONTRIBUTING.md).
