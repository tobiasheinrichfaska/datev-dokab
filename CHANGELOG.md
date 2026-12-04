# Changelog

## 0.2.0 (2026-12-04; hardening audit, PR #1, PR #2 and PR #4)

The `pyproject.toml` version is bumped together with the release tag.

### Round 24
- Cleanup: `datev/transport.py` held a second, identical copy of its helper block (plus a corrupt first `make_curl_sso_transport` carrying urllib code); the dead first set is removed (the last definitions were the effective ones, behaviour unchanged).
- R18-1: `_NoRedirect` declines 301/302/303/307/308 itself, so a hostile `Location: http://[` is returned as a 3xx response instead of a raw `ValueError` (GET and POST).
- R18-2: `with_get_retry` refuses a non-string method as `_Refused` before `.upper()`.
- R18-3: README: urllib does not read `ALL_PROXY` (curl only).
- R18-4: `_validate_request` checks host and port (1-65535); `http:///p` and `http://:80/p` are `DatevNotSent` ("ungültige Adresse").
- Tests: `tests/test_datev_r24.py` (also pins `_url_hint` for `https://u:p@good.Sup3r$ecret` and `resolve_client_guid('')`).

### Round 23
- `DatevService.writeback(..., lock_timeout=None)`: `None` keeps blocking (unchanged), a number waits at most that many seconds for the per-document lock and returns the new non-ok verdict `busy` (`verdicts.BUSY`, `datev.VERDICT_BUSY`, in `ALL_VERDICTS`) without touching the server; an invalid value (bool, negative, nan, non-number) is `error` before any server call. The lock key is normalised (stripped, braces removed, lower-cased). Documented: calls block and cannot be cancelled (use a worker thread), the lock is not re-entrant.
- Atomic backup: `os.replace` is retried on `PermissionError` (5 attempts, sleeps 0.05 / 0.1 / 0.2 / 0.4 s) before `backup_failed`; other errors are not retried.
- `whoami` output is captured as bytes and decoded ASCII with `errors='ignore'` (the SID is ASCII; umlauts in the account name no longer matter); curl stderr is decoded UTF-8 strict, falling back to cp1252 with `replace`. One old test that pinned `text=True` was updated.
- Refactors (no behaviour change, existing tests untouched): `GUID_RE` / `NUM_ID_RE` live once in `datev/types.py` (old `_GUID_RE` etc. names remain as aliases); `_validate_writeback_args` extracted from `_writeback_locked`; `make_curl_sso_transport` uses module-level `_mk` and `_prepare_curl_call` (temp files + argv).
- Docs: "host API (no in-package caller)" notes on `provenance_stats`, `match_entries`, `DatevService.resolve_client`, `resolve_auth_mode`; `datev/types.py` lists every control-character regex and why they differ; CONTRIBUTING "Test layout"; README table of contents, Quick start directly after Install, long-path limitation (`backup_dir` near 260 characters on Windows without `LongPathsEnabled` -> `backup_failed`).
- Tests: `tests/test_datev_r23.py`; the verdict-set test in `test_datev_r22.py` now includes `busy`.
- Skipped (decided): splitting `inapp.py`, CHANGELOG restructuring, 32-bit `SystemRoot` fallback.

### Round 22
- `DatevService.writeback` is serialised per `doc_guid` (module-level refcounted lock registry, held for the whole check -> backup -> upload -> `PUT` -> read-back); a concurrent second call sees the first one's result instead of a second `ok` PUT from the same baseline. `file_document` is NOT serialised (documented: the host must prevent double submission; no de-duplication).
- `transport._read_capped` reads in 64 KiB chunks (no `cap + 1` allocation up front). `_refuse_link_dir` strips trailing separators before `lstat` and, on Windows, refuses only symlink / junction reparse tags (OneDrive placeholders work; unreadable tag fails closed).
- `create_document` recovers the id from a `Location` that only fails the strict gate because of a space (last segment a GUID after stripping); the raw location is not returned; control-character / oversize locations still yield nothing.
- `clean_text`: CR / LF / CRLF become one space instead of `\x0d` / `\x0a` escapes; other controls stay escaped. Tests that pinned the old escape were updated.
- Raw document downloads send `Accept-Encoding: identity` (curl and urllib) unless the caller set its own.
- API: `DatevService`, the `verdicts` module (`OK`, `DECLINED`, `LOCKED`, `CHECKED_OUT_SELF`, `CONFLICT_CHANGED`, `CONFLICT_CONTENT`, `ERROR`, `BACKUP_FAILED`, `NO_STRUCTURE_ITEM`, `FILE_CHANGED`, `MAYBE_WRITTEN`, `ALL_VERDICTS`) and `datev.VERDICT_*` aliases are exported; `inapp.py` uses the constants (values unchanged). `datev/py.typed` + package-data; annotated `DatevService` methods.
- README: runnable quick start (fake transport; executed by `tests/test_datev_r22.py`), transport contract, Windows/curl-only default transport, result / error conventions, `status()` semantics.
- **Open decision for the maintainer:** `writeback(user_confirmed=True)` still defaults to `True` (changing it would break the API); a host that forgets to pass the user's answer overwrites without asking. Documented prominently in the README.
- Accepted, not changed: the `new_change_dt` metadata-absorption edge (a metadata change between the `PUT` and the follow-up read is absorbed into the new baseline); no `file_document` de-duplication.
- Tests: `tests/test_datev_r22.py`; fake responses in three older tests now honour EOF (`b""`) as real responses do.

### Round 21
- Response size cap: `max_response_bytes` (default 256 MiB) on both transports; curl `--max-filesize` plus a `getsize` check of the `-o` file before reading; new `DatevResponseTooLarge` (status `None`, maybe-sent for writes, not retried). Document-file downloads (`Accept: application/octet-stream`) drop `--compressed`. Residual disk risk documented in the README.
- `datev.types.clean_text`: control characters in server-derived text become visible escapes; applied to `_error_from_body`, curl stderr, `writeback` `error`/`detail`, `status()['config_error']`.
- `parse_header_dump` splits on `\n` only; `create_document` returns `location` only when sane (no control chars/whitespace, <= 2048, relative or https); GUID extraction unchanged.
- `writeback`: a `backup_dir` that is a symlink / reparse point is `backup_failed`.
- Tests (`tests/test_datev_r21.py`): bad `sid` (`'abc'`, `'1e3'`, `True`) uploads nothing, `get_document` `{}` is `error`, `resolve_client_guid` skips a `True` number. Fixed a contradicting comment in `test_datev_inapp.py`; `capture_provenance` diag text no longer says "not connected"; README: stale checkout holder blocks write-back (fail closed) and how to clear it; urllib slowloris noted (probe only).

### Round 20
- `checkout_label` / `is_my_checkout` work from `checkout_user` / `checkout_computer` without the `checked_out` flag; `writeback` with the flag absent/`None`/`False` but a holder named is `checked_out_self` (own) or `locked` (other, with `checkout_by`).
- `writeback`: `comment` must be `str`/`None` (else `error` before any server call); empty remote bytes are `error`; a falsy `backup_dir` other than `None`/`''` is `backup_failed`.
- `capture_provenance`: non-bytes or empty `opened_bytes` give `(None, None)` (an empty baseline hash can never allow a write-back).
- `make_curl_sso_transport(timeout=None)` (and non-number / bool / <= 0 / nan) raises `DatevError` at construction.
- Docs: README/CHANGELOG no longer claim that `connect()` reads `auth`/`user`/`password`; write-back and timeout wording corrected; `DatevUnparseableResponse` mapping is in `file_document`; stale references (loopback default, project docs, CLAUDE.md, kill.sh) removed.
- Tests: `tests/test_datev_r20.py`; shadowed duplicate `basis_dir` tests removed; two weak assertions pinned (exact verdict `locked`, `_Refused`). Two old tests that pinned "flag False => no label / not mine" were updated to the new field-based rule.

### Round 19
- `DatevService.status()` no longer raises for a bad `DATEV_CONFIG_DIR`: `config_path` None, `config_present` False, `config_error` text.
- `pick_connection_user`: the SID match prefers active, non-deleted users (falls back to any match).
- `writeback`: a document with `checked_out` absent/None but a `checkout_user`/`checkout_computer` counts as checked out (fail closed).
- `writeback`: `edited_bytes` that is not bytes/bytearray/memoryview is refused up front (`error`), before any server call.
- `datev` logger carries a `NullHandler` (no last-resort stderr output).
- curl `--max-time` is formatted as a plain decimal (never an exponent, never 0); the derived value is monotonic in `timeout` (20 <= timeout < 30 no longer drops below the 19.99 value).

### Added
- Verdict `backup_failed` (`DatevService.writeback`): the local backup could not be written, so the
  server file is NOT overwritten.
- Verdict `maybe_written` (`ok: False`): the `PUT` failed with no status or a 5xx, DATEV may already
  hold the edit; never retried automatically; the result carries `backup_path` and `new_file_id`.
- Exceptions `DatevMaybeCreated` (a `POST /documents` whose outcome is unknown; `file_document`
  returns `maybe_created: True`), `DatevNotSent` (the request never left: refused connect, DNS, TLS
  handshake, connect-phase timeout, `curl.exe` missing, temp-file error; status always `None`) and
  `DatevUnparseableResponse` (answered, body unreadable; drives the created-unlinked result).
- `file_document` result keys `created` + `linked: False` (created but unlinked: the document exists,
  never file again) and `maybe_created`.
- `datev.config.validate_base_url`: the single `base_url` policy (https only, no credentials, no
  control / format / space characters, no `%`, backslash or `;`, valid hostname labels (or, in brackets, a real IPv6 address) and port;
  one trailing dot of a fully-qualified name is accepted). Used by the config file and the settings
  override; `dms_base_url` falls back to the default for an invalid value.
- `with_get_retry`: GET/HEAD are retried ONCE after 2 s on 408/429/500/502/503/504 or a transport
  error; other methods are sent exactly once. Replaces curl `--retry`.
- `transport.WRITE_OUT` / `parse_write_out`: curl writes `%{http_code} %{time_appconnect}
  %{size_upload}`.
- Python 3.12-3.14 CI matrix (Linux and Windows), project metadata, security notes in the README.

### Changed
- `requires-python` is `>=3.12`.
- A curl timeout (exit 28) before the TLS handshake completed is `DatevNotSent` (was a maybe-sent
  error, which blocked a retry although nothing was sent).
- A GET/HEAD whose curl exit code is non-zero despite a status (truncated body) raises `DatevError`
  and is retried once, instead of returning a truncated body.
- Document and file ids are validated strictly: GUIDs for documents (body or `Location`), integers in
  1..2**63-1 for file ids, validated before the upload so a bad id leaves no orphan file.
- 3xx answers and truthy `error` / `error_description` envelopes are errors (also on 2xx);
  `"error": null` is not; a valid `id` wins. Responses with a BOM or deep JSON are handled.
- Config: an empty `datev.config.json` is `{}`, a BOM is tolerated, an unusable file fails loudly, a
  settings override beats a broken file.
- `inapp`: type guards for the checkout user / SID, `my_dms_id` only when SID-matched; a created but
  unlinked filing is reported as non-retryable (`ok: False`).

### Fixed (audit round 18)
- T1: `build_curl_args(max_time=30)`; `make_curl_sso_transport` derives curl's `--max-time` from its `timeout` (below it, so the Python wait stays the backstop); the default behaviour is unchanged.
- T2: `-q` is curl's first argument, so `_curlrc` / `.curlrc` is never read (proxy environment variables are still inherited by design).
- K1: `DATEV_CONFIG_DIR` set to a non-empty value that is no existing folder raises `DatevError` (no placeholder fallback); an empty value is unset.
- K2: the helper `resolve_auth_mode` strips the explicit `auth` value; an unknown non-empty value raises `DatevError` (`connect()` does not call it: it is SSO only and ignores `auth` / `user` / `password` of the file).
- K4: `validate_base_url` accepts only ASCII host labels (`[A-Za-z0-9-_]`) that do not end with `-` (fullwidth letters, `²`, `host-.example` are refused).
- K5: `pikepdf` is in the `dev` extra so CI runs the pikepdf tests (the package itself stays dependency-free).
- Write-back re-checks that the structure item still points to the opened file.
- A missing baseline / remote change date refuses the write-back.
- `get_document_file` rejects small JSON error / licence envelopes.
- JSON parsing tolerates a BOM and surrounding whitespace.
- `resolve_client_guid`: input and GUID validation.
- Licence classification on 4xx: a bare `63218` still classifies as licence on 400-403 and in 2xx envelopes; only the other 4xx (404/409/410/422 ...) need the recorded phrase / `product 63218` / `K0001928`, and loose words no longer match there.
- The `user_confirmed` / `checked_out` flags are read strictly.

### Fixed (audit round 17)
- urllib pre-flight (R17-1, probe-only transport): `make_urllib_transport` let `http.client`'s checks escape raw or as a
  maybe-sent error. A space or non-ASCII character in the URL turned a never-sent `POST /documents` into
  `DatevMaybeCreated` (and a `GET` was retried after 2 s), CR / LF in a header or the method raised a raw `ValueError`,
  and a NUL in a header value was actually SENT (verified with a listener that counts connections). The pre-flight checks
  are now one helper (`_validate_request`) shared with `build_curl_args`; urllib additionally requires an ASCII URL and
  latin-1 header values. `http.client.InvalidURL` / `UnicodeEncodeError` (both raised before it connects) and a failed
  `Request` construction map to `DatevNotSent`; every other error keeps its maybe-sent meaning (pinned: an
  `IncompleteRead` still makes a `POST /documents` `DatevMaybeCreated`).
- IPv6 literal (R17-2): `validate_base_url` accepted any `[v<hex>.<anything>]` (IPvFuture: `[vF.{a,b}]`, `[v1.-o]`,
  `[v1."x]`), and `dms_base_url` pinned the DMS path onto it. The text in brackets must now parse as an IPv6 address
  (zone ids stay refused by the `%` rule). Harmless before (`--globoff`, `--url`; curl answered rc 3), but the
  "valid hostname" promise did not hold.
- Retry (R17-3): a deterministic pre-flight refusal (`_Refused`, a `DatevNotSent` subclass) is no longer retried by
  `with_get_retry` (a `GET` with a bad URL waited 2 s and failed the same way). A transient `DatevNotSent` (curl could
  not connect) is still retried once.
- Docs: the proxy note names `ALL_PROXY` / `all_proxy`, which curl also honours; the README states the urllib scope.
- Tests: the real survivors of the round-17 mutation run (200 fresh AST mutants with new operators, 30 survived) are
  pinned in `tests/test_datev_r17_mutation_gaps.py` (G1 IPv6 literal ending in `::`; G2 the trailing-dot branch of
  `_safe_host`, a guard of the credentials hint; G3 the `sid` of the fallback user; G4 `is_my_checkout` of a non-dict; G5
  the message of an error with an empty body; G6 a 2xx error envelope with leading whitespace must not pass as success; G7
  `parse_header_dump` whitespace blocks; G8 a padded `active` string; G9 lower-case methods in the curl transport). Each
  was shown to be killed by re-applying its mutation in a copy of the tree; the equivalent survivors are justified in that
  file's docstring. New files: `test_datev_r17_urllib_preflight.py` (46), `test_datev_r17_ipv6_literal.py` (40),
  `test_datev_r17_mutation_gaps.py` (48): 1691 tests on a venv with `pikepdf` (1557 before round 17).

### Fixed (audit round 16)
- Header / request-line injection (R16-1): R15-F2 validated header NAMES only. A CR or LF in a header VALUE or in the
  METHOD made curl send extra headers or split the request line (reproduced against a local TLS server), and a NUL made
  `Popen` raise a raw `ValueError`. `build_curl_args` now refuses, as `DatevNotSent` with nothing echoed: a method that
  is not letters only, a non-string header value or one with a control character (TAB stays legal), a URL with
  whitespace or control characters, and a NUL / CR / LF in the output, body, header-dump or curl path. This corrects
  the round-15 sentence that `-X` values "cannot be taken for options": that was true, but it did not cover request-line
  injection.
- curl URL globbing (R16-2): `--globoff` is passed, so `{a,b}` / `[1-3]` in a URL can no longer make curl send several
  requests (a `POST` to `https://host/{a,b}/documents` went out twice; pinned with a real local TLS server that counts
  requests, skipped where `curl` or `openssl` is missing).
- urllib scheme (info I-3): `make_urllib_transport` (probe only) refuses every scheme except `http://` / `https://`
  (`file://` read local files; also `ftp:`, `data:`) as `DatevNotSent`, before any I/O and outside the GET retry.
- Documented (info I-1): `curl.exe` and `urllib` inherit `HTTPS_PROXY` / `https_proxy` from the environment, on purpose
  (a terminal server may need a proxy; no `--noproxy`); see the README security notes.
- Tests: the real survivors of the round-16 mutation run (175 fresh AST mutants, 39 survived) are pinned
  (`tests/test_datev_r16_mutation_gaps.py`: default `domain_id`, `raw_body` key and PUT content type of
  `update_structure_item`, `connect(settings=None)`, a `null` document body in `writeback`, the urllib default timeout,
  `ftps` in the URL hint, an embedded IPv4 in a bracketed IPv6 host, the resolve-failed / users fallbacks); each was
  shown to kill its mutation in a copy. Equivalent survivors (including `capture_provenance`'s `or {}`, whose
  `except Exception: pass` yields the same baseline) are justified in that file's docstring. 1557 tests with `pikepdf`
  installed (1469 before round 16 on a venv without it; the synthetic-PDF test skips there).
- History note (info I-2): `8ece630`, `2100c25` and `3ba3f9f` are red on a cold bytecode cache under `-W error` (an
  invalid `\;` escape in `tests/test_datev_r15_at_sign.py`, fixed in `64507b8`); a squash merge makes this moot.

### Fixed (audit round 15)
- Credential accepted as host (R15-F1): `validate_base_url` only looked for an `@` inside `urlparse`'s netloc, so
  `https://hunter2#@dokab.example` (also `/@`, `?@`) was ACCEPTED as `https://hunter2` (the password became the DNS name,
  the real host was dropped). Any `@` anywhere in the raw value is now refused, also the lookalikes that NFKC-normalise
  to one (U+FF20, U+FE6B). The error hint names the host only when `urlparse` itself saw the userinfo; for an `@` after
  `/`, `?` or `#` it is the placeholder `<Zugangsdaten entfernt>` (the round-13 test that expected the host after the
  last `@` in that shape was changed accordingly). `dms_base_url`, `master_data_base_url` and `iam_base_url` derive
  only from validated values. A property test over a hostile alphabet checks the ACCEPT path: an accepted value is
  exactly `https://<the host the user typed>`, no userinfo.
- curl option injection (R15-F2): `build_curl_args` appended the URL as a bare positional, so a `base_url` such as
  `-o/tmp/pwned` became a curl option. The URL now follows `--url` (still the last argument) and a value that is not an
  `https://` string is refused (`DatevNotSent`, nothing echoed); a header NAME that is not a token (`@file` would make
  curl read headers from a file, newlines, `:`) is refused too. The body file (`--data-binary @<temp path>`), `-o`, `-D`
  and `-X` values are consumed as option arguments and cannot be taken for options.
- Defaults pinned (R15-3): `DatevConfig.allow_self_signed`, `make_urllib_transport` and `make_curl_sso_transport` are
  `False` by default (TLS verification on; the in-app path passes the policy explicitly). No code change.
- Tests (R15-3): the real survivors of the round-15 mutation run (150 fresh AST mutants, 41 survived) are pinned
  (`tests/test_datev_r15_mutation_gaps.py`: `GET /info` URL and method, the three TLS defaults, every `__all__` name
  resolves, `_safe_host` brackets / underscore hosts, the colon-less and status-line header dump, the double-`#`
  `Location`, the config log lines, the synthetic PDF's xref count / `/Size` / offsets (structural; `pikepdf` too when
  installed), the diag breadcrumbs of the capture / write-back / ownership check, `whoami` flags, the singular `folder`
  key and the validation messages); each was shown to kill its mutation in a copy (33 mutations, run by a throw-away script outside the repo). Equivalent
  survivors are justified in that file's docstring. 1469 tests (1372 before round 15).
- Host-side (not in this repo): `tools/datev_probe/probe_gui.py` must catch the `DatevError` that an invalid typed
  base URL now raises in `connect()` (R15-F3, tracked in the host repository).

### Fixed (audit round 14)
- Credentials in errors (R14-1): a password containing `@` followed by `/`, `?` or `#` left the `@` INSIDE
  `urlparse`'s netloc, so the text between the two `@` was shown as the host (`https://user:abc@MIDDLESECRET/x@host`
  showed `MIDDLESECRET`). Whenever the raw value contains an `@`, the hint now takes the host ONLY from the text
  after the LAST `@` (cut at the first `/`, `?`, `#`, port dropped) and only if it is a valid hostname, else the fixed
  placeholder `<Zugangsdaten entfernt>`; the scheme is shown only when it is `https`/`http`/`ftp`/`ftps`. The
  property test now checks every 4-character window and every alphanumeric run of random secrets over a hostile
  alphabet at random positions of the userinfo, not only two sentinels at the ends. (A secret that is itself the text
  after the last `@`, i.e. a value with no real userinfo, cannot be told apart from a host and is shown.)
- `urlparse` errors (R14-2): `urlparse` raises a `ValueError` carrying the whole netloc incl. `user:password@`
  (e.g. for a `\u2100` in the netloc). `self_signed_allowed`, `master_data_base_url`, `iam_base_url` (so
  `DatevConnectClient.__init__`) now parse through one helper that raises a `DatevError` with a fixed text OUTSIDE the
  `except` block (no `__cause__` / `__context__`). This replaces the round-13 "known, not changed" note.
- Tests (R14-3): the 13 real survivors of the round-14 mutation run (170 fresh AST mutants, 29 survived) are pinned,
  one test each, every one shown to kill its mutation in a copy (`tests/test_datev_r14_mutation_gaps.py`: server
  `document_file_id` 1, `_same_id` whitespace, header dump without a status line, BOM / whitespace-only create answer,
  swallowed `os.remove` error, `get_document_raw` Accept header, `whoami` arguments, header key padding, the German
  validation labels and the unknown-Mandant message); the 16 equivalent survivors are justified in that file's
  docstring. 1372 tests (1338 before round 14).
- Info: round 13 consisted of 4 commits (0270eee, 028ba15, 60a1b3c, d116913). Commits c16bad6 and 6032ba9 are red
  only under `-W error` (test-code warnings fixed later; CI has used `-W error` since round 6).

### Fixed (audit round 13)
- Bounded hint (R13-1): the `scheme://host` hint of a rejected `base_url` cuts scheme and host at 60 characters
  (with an ellipsis), so a 100k-character host no longer produces a 100k-character message.
- Credentials in errors (R13-I1): a userinfo whose password contains `/`, `?` or `#` (`https://user:pa/ss@host`,
  `https://pa?ss@host`) is split by `urlparse` so that part of the secret looks like the host; whenever the raw
  value contains an `@` that is not inside the parsed netloc, the hint shows only `<Zugangsdaten entfernt>://`
  plus the (hostname characters of the) text after the LAST `@`, never anything before an `@`. Property-style
  test with random secrets over a hostile alphabet.
- `load_config` (R13-I2): a `ValueError` / `RecursionError` while parsing the config (whose `doc` / `object`
  hold the whole file text incl. the password) is re-raised as `DatevError` OUTSIDE the `except` block, so
  neither `__cause__` nor `__context__` carries it; an `OSError` keeps its cause.
- curl stderr (R13-I3): the text echoed in `SSO/curl fehlgeschlagen: ...` is capped at 500 characters.
- Tests (R13-2): the 10 real survivors of the round-13 mutation run (150 fresh AST mutants, 33 survived) are
  pinned, one test each, every one shown to kill its mutation in a copy (`tests/test_datev_r13_mutation_gaps.py`:
  `connect` feature key, `domains` method, default transport verifies TLS (no `-k`), `is_loopback` on an
  unparseable URL, `list_documents` default query, `file_document` success `http_status`, synthetic PDF content
  stream, default System32 `curl.exe`, `_same_id(None, ...)`, `whoami` in text mode); the 23 equivalent survivors
  are justified in that file's docstring. 1338 tests (1305 before round 13).

### Fixed (audit round 12)
- Credentials in errors (R12-1): the `base_url` errors (`validate_base_url`, so also `DatevService.connect`) show
  only `scheme://host` of a rejected value, never `user:password@`, the path/query or urlparse's own text (a
  `user:pw/x@host` value leaves part of the password in the "port" it complains about); the error carries no
  chained `urlparse` exception either.
- `types.shown` (R12-I1): an `int` subclass whose `bit_length` raises no longer breaks the "never raises" promise.
- Tests (R12-2): the 12 real survivors of the round-12 mutation run (130 fresh AST mutants, 29 survived) are
  pinned, one test each, every one shown to kill its mutation in a copy (`tests/test_datev_r12_mutation_gaps.py`:
  `description` key of the create payload, `writeback` re-read failure is a verdict and never `None`,
  `documentstates` URL, explicit `auth: sso`, `file_document` defaults `domain_id=1` / `beleg.pdf`, the `clients`
  envelope of the service, the `document-files` and `structure-items` URLs, the created-unlinked `http_status`,
  the `correspondence_partner_guid` key of a captured provenance, the JSON `Accept` header); the 17 equivalent
  survivors are justified in that file's docstring. 1305 tests (1251 before round 12; 40 new in
  `tests/test_datev_r12_secrets.py`).
- Scope correction (R12-I2), no code change: only the CREATE fields, GUIDs, dates, the description and the
  `base_url` are guaranteed to fail as `DatevError`. A numeric id with more than 4300 digits given to a read /
  delete method fails in `build_url` with its documented `ValueError`, and a non-JSON-serialisable `comment` /
  `payload` raises `TypeError` from `json.dumps`; the sentence "an invalid caller value is always a
  `DatevError`" of the PR text was broader than the code.
- Accepted, not changed (R12-I3): `https://h:0080` is accepted; a settings override that is `""`/`None` falls
  through to the config file (documented host normalisation).

### Fixed (audit round 11)
- Invalid caller values (R11-1): an int with more than 4300 digits, or an object whose `__str__` raises, in a
  create field, a GUID, a date, the description or a `base_url` is a `DatevError` again; the raw `ValueError`
  came from `str()` inside the error message (`types.shown()` builds that text without ever raising).
- Config (R11-3): a `base_url` in `datev.config.json` that is present but not `null` (`false`, `0`, `""`,
  `[]`, ...) fails `DatevService.connect` with `DatevError` instead of silently using the placeholder host.
- Contract edges (R11-5): `writeback` with a non-dict provenance/baseline returns verdict `error` and writes
  nothing; `is_loopback` / `self_signed_allowed` answer `False` for a non-string instead of raising.
- README (R11-4): the stale 401/407 rule of round 10 is documented, and `verify_tls` is documented as a strict
  JSON boolean (any other value is ignored, so it can never disable TLS verification).
- Tests (R11-2): the 36 real mutation survivors of the round-11 run (225 fresh mutants, 57 survived) are
  pinned, one test each and every one shown to kill its mutation in a copy. Nine are policy/safety pins: a
  lookalike of the default host gets no `-k`; a non-bool `verify_tls` never disables TLS verification; an
  `authorization` header is dropped in any case; `decide_save_back` with `user_confirmed=None` declines and a
  truthy `checked_out_by_other_now` locks; non-ASCII digits are no provenance id; `connect()` passes the
  self-signed policy to transport and config; Basic auth uses standard (not URL-safe) base64; `%`, backslash
  and `;` in `base_url` are refused. The 21 equivalent survivors are justified in
  `tests/test_datev_r11_mutation_gaps.py`. 1251 tests (1079 before round 11).
- Accepted, not changed: `https://h:0080` is accepted as written (curl reads it as port 80, harmless).

### Fixed (audit round 10)
- curl transport (R10-1): with `--negotiate` curl sends an unauthenticated probe (401) first and `-w %{http_code}`
  keeps that status when the authenticated second leg then stalls or resets. A `POST`/`PUT` that ended with an
  abnormal curl exit and status 401/407 is now a plain `DatevError` ("maybe sent"), so `create_document` ->
  `DatevMaybeCreated` and `writeback` -> `maybe_written` instead of "the server said no" (`DatevAuthError`, which
  allowed a duplicate filing). Every other status with an abnormal exit stays a response; a clean exit with 401 is
  still `DatevAuthError`. (Shown with Basic multi-leg auth; real Negotiate could not be run without a KDC.)
- `writeback` (R10-3) builds and type-checks the backup path before creating the directory: an unusable
  `backup_dir` (e.g. `bytes`) leaves no stray directory behind.
- `capture_provenance` (R10-5): only `-?[0-9]{1,19}` reaches `int()`; `"--5"` or a 5000-digit server file id no
  longer takes the exception path with a misleading "resolve failed" traceback.
- Tests (R10-2): the temp-file leftover checks use a private temp dir instead of the shared system one (they
  failed when another process created `datevprobe_*` files). Tests (R10-4): 19 more mutation survivors of the
  round-10 run are pinned (one assertion each, incl. the `https://user@h` userinfo refusal); 10 equivalent ones
  are justified in `tests/test_datev_r10_mutation_gaps.py`. 1079 tests (1001 before round 10).

### Fixed (audit round 9)
- Licence classification (R9-1): hints are whole words (`9063218` / `163218` no longer match). Below 500 (2xx
  envelope, 4xx: an answer) any hint classifies as `DatevLicenseError`; a 5xx is an unknown outcome and counts as
  a licence refusal only for the recorded phrase (`K0001928` / `No License found`), so any other 5xx stays a
  plain `DatevError` (`create_document` -> `maybe_created`, `PUT` -> `maybe_written`).
- urllib transport (R9-2): an error status keeps its status even when its body cannot be read
  (`IncompleteRead` keeps the partial body, other `HTTPException` / `OSError` give an empty body); GET/HEAD 5xx is
  still retried once, a 4xx `POST` stays a plain refusal instead of leaking a raw exception.
- `_checked_date` (R9-3) checks the clock explicitly (hour <= 23, minute/second <= 59), so `T24:00:00` is refused
  on every interpreter (3.14's `fromisoformat` accepts it). `capture_provenance` (R9-4) accepts the server's
  `document_file_id` only in 1..2**63-1; otherwise the path id stays and a warning is logged.
- Tests: 15 more mutation survivors of the round-9 run are pinned (one assertion each).

### Fixed (audit round 8)
- Create inputs are validated before any network call: `description` / `structure_name` must be non-empty
  strings, `pdf_bytes` non-empty bytes-like, the payload's `file_id` a valid id; a month without a year is a
  `DatevError` (it was dropped silently; the host UI blocks it already).
- `folder_id` / `register_id` accept `0` again (round 7 had turned it into an error without evidence; neither
  a spec nor a live answer says either way). Only the certainly invalid is rejected; domain, file and
  structure-item ids stay 1..2**63-1.
- The message for an invalid caller-supplied id names the German field ("Ungültige Angabe Ordner-ID")
  instead of claiming the server sent it.

- Element-level shape surprises no longer raise: a non-string `name` in folders / registers / clients /
  `checkout_user` counts as empty (`_text_of`), a hostile `checkout_user.name` on somebody else's checkout is
  still verdict `locked` (the label is optional), and a non-string `feature` from `/info` is kept as unknown, so
  `status()` works.

- The urllib transport maps `http.client.HTTPException` (`BadStatusLine`, `IncompleteRead`, ...) and
  `ssl.SSLError` to `DatevError`, so GET/HEAD are retried once and a failed `POST /documents` is
  `DatevMaybeCreated`, as documented. README: curl does not retry, `with_get_retry` does.

- Tests: 19 more mutation survivors of the round-8 run are pinned (one assertion each).

### Fixed (audit round 7)
- Create inputs are validated before the upload: `domain_id` / `folder_id` / `register_id` must be integers in
  1..2**63-1 (a bool, float, 0, fullwidth digits or padded string is a `DatevError`), `client_guid` / `user_guid`
  GUIDs, `receipt_date` an ISO date, `fiscal_year` 1..9999 and `fiscal_month` 1..12 (an invalid year is an error,
  no longer silently dropped). `build_url` rejects empty / `None` ids, `parse_checkout_path` only returns file ids
  of 1..19 ASCII digits within 1..2**63-1, `validate_base_url` rejects `https://h:` and port 0 / > 65535.
- Shape surprises (`list_domains` / `list_clients` / `list_users` answering a non-list) yield empty results
  instead of a raw `TypeError`; an ownership check that fails on such an answer counts as "not mine"
  (`locked`). `with_get_retry` also retries an `OSError` (urllib transport), still GET/HEAD only. A bad
  `backup_dir` (NUL, non-string, bytes) is verdict `backup_failed`.
- Docs: each write-back keeps its own backup (`datev_backup_<doc>_<file_id>.pdf`, the file id changes every
  time); backups are the undo history and are not pruned by the library (the old "replaced" wording was wrong).

### Fixed (audit round 6)
- A deeply nested 4xx/5xx error body is a `DatevError` (was a raw `RecursionError`, which turned a 5xx on
  the write-back `PUT` into `error` instead of `maybe_written`); error messages carry at most 500 characters
  of the body.
- `file_document` validates `domain_id` / `folder_id` / `register_id` before the upload (no orphan file);
  `create_document` keeps a GUID from `Location` when the body is unparseable.
- The write-back backup is written atomically and never truncates the previous backup; `writeback`
  refuses empty `edited_bytes`.
- Transport: trailers of a chunked answer no longer hide `Location`; HEAD uses `curl -I` and an empty
  body; temp files are tracked from `mkstemp` on; the `-w` status accepts ASCII digits only; the
  urllib transport closes the `HTTPError` it handles.
- `DatevConfig.password` is not part of `repr()`; `build_url` rejects `.` / `..` path ids;
  `resolve_client_guid` skips malformed client rows; `create_document` reports the real HTTP status
  (a `http_status` key in the body no longer wins).
- CI: `permissions: contents: read`, the suite runs with `-W error`; tests close their servers and files.

### Fixed
- Transport: `mkstemp` fds are closed, temp files are always removed (also on Windows), urllib header
  keys are lower-case, urllib never follows redirects, a hung curl is killed without draining pipes.
- A trailing-dot FQDN (`https://srv.corp.local.`) is accepted again by the base URL policy.
