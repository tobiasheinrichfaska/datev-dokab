# Contributing to datev-dokab

`datev-dokab` (a headless DATEVconnect Dokumentenablage client) is developed in this repository (it was extracted from the [DigitalerUnterlagenOrdner](https://github.com/tobiasheinrichfaska/DigitalerUnterlagenOrdner) repository, its main consumer) and licensed under AGPL-3.0-or-later (see [LICENSE](LICENSE) and [COPYING](COPYING)). Bug reports, ideas and pull requests are welcome; please add tests with your change (`pytest` in this directory).

The agreement below is copied verbatim from the main repository's `CONTRIBUTING.md` (the same text is kept in the sibling packages' copies; change all copies together by hand). It applies to every contribution to this package.

---

## Test layout

Tests live in `tests/` and are named after the audit round that introduced them (`test_datev_r<N>.py`, `test_datev_r<N>_<topic>.py`); `test_datev_r23.py` is the newest. `*_mutation_gaps.py` / `*_mutation_survivors.py` files pin mutants that survived a mutation run: one test per mutant, named after what the mutant would change, so a failing one points at the exact line it guards. Do not merge or rename them (the round number is the audit trail; `CHANGELOG.md` has the matching "Round N" entry). Behaviour changes get a failing test first; a pure refactor must keep every existing test green unchanged. Run `python3 -m pytest -q -W error`.

Finding the tests for a subject (grep for the function name as well; the list is a starting point):

| Subject | Where |
| --- | --- |
| `writeback` verdicts, guard (`decide_save_back`) | `test_datev_writeback.py`, `test_datev_inapp.py`, `test_datev_r20.py`, `test_datev_r22.py` (lock), `test_datev_r23.py` (lock timeout / `busy`) |
| backup (atomic write, link dir, replace retry) | `test_datev_r6_backup.py`, `test_datev_r21.py`, `test_datev_r22.py`, `test_datev_r23.py` |
| `file_document` / `create_document` | `test_datev_r2_created_unlinked.py`, `test_datev_r6_create.py`, `test_datev_client.py` |
| curl / urllib transport, `build_curl_args` | `test_datev_r6_transport.py`, `test_datev_r8_transport.py`, `test_datev_r15_curl_args.py`, `test_datev_r16_*.py`, `test_datev_transport_hardening.py` |
| config, `validate_base_url` | `test_datev_r2_config_policy.py`, `test_datev_config_security.py`, `test_datev_r13_url_hint.py`, `test_datev_r14_urlparse.py` |
| provenance / checkout paths | `test_datev_hardening_inapp.py`, `test_datev_r10_r5_file_id.py` |
| secrets, error text (`clean_text`) | `test_datev_r12_secrets.py` ... `test_datev_r14_secrets.py`, `test_datev_r21.py`, `test_datev_r22.py` |
| README example | `test_datev_r22.py` (`test_readme_happy_path_example_runs`), README structure in `test_datev_r23.py` |

---

## Contributor License Agreement

By submitting a pull request or contribution to this project, you agree that:

1. **Grant of Rights:** You grant the project maintainer (Tobias Heinrich) a
   perpetual, worldwide, non-exclusive, royalty-free, irrevocable right to use,
   reproduce, modify, and redistribute your contributions under any license
   (including commercial licenses) without restriction.
2. **Original Work:** You represent that your contributions are original works or
   properly licensed/attributed third-party work.
3. **No Warranty:** Your contributions are provided "as-is" without warranty of any kind.

By contributing, you accept these terms.
