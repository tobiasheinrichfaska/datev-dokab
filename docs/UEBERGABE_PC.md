# Übergabe an den PC (Windows, DATEV-Umgebung)

Stand: nach Audit-Runde 23 (2026-11-29). Alles, was ohne echten DATEVconnect-Server und ohne
Windows-Rechner machbar war, ist erledigt. Dieses Dokument listet, was **nur dort** geprüft oder
entschieden werden kann. Reihenfolge = Priorität.

## Stand in einem Satz

Die Bibliothek ist gegen Fakes und Fuzzing (rund 180.000 Fälle) gehärtet: Es wird nie hochgeladen oder
geschrieben, ohne dass ein hash-geprüftes Backup, eine gültige Baseline und das passende Strukturelement
vorliegen. Ob DATEV sich in den Randfällen so verhält, wie die Fakes annehmen, ist **nicht** geprüft.

## 1. Echter DATEVconnect-Server (wichtigster offener Punkt)

Alle Tests laufen gegen Fake-Transporte. Mit einem echten Server (Testmandant, **keine** echten
Mandantendaten in Commits, Logs oder Issues) sind diese Annahmen zu messen und hier einzutragen:

| # | Frage | Warum wichtig | Messergebnis |
|---|-------|---------------|--------------|
| 1 | Erhöht DATEV `change_date_time`, wenn die **Datei** unter einem Strukturelement getauscht wird? | Der Guard prüft zusätzlich per Strukturelement-Abgleich, verlässt sich aber teils auf das Datum. | |
| 2 | Erhöht DATEV `change_date_time` bei reiner **Metadaten**-Änderung? | Bestimmt, ob ein `conflict_changed` bei Metadaten-Edits auftritt (false conflict, sicher). | |
| 3 | Format von `change_date_time` zwischen zwei Aufrufen identisch (Bruchteile, `Z` vs. Offset)? | Der Vergleich ist ein roher String-Vergleich; Formatwechsel ergäbe dauerhaft `conflict_changed`. | |
| 4 | Verweigert DATEV ein PUT auf ein ausgechecktes Dokument (HTTP-Status, Text)? | Code-Kommentar behauptet „live bestätigt"; erneut bestätigen. | |
| 5 | Bleiben `checkout_user` / `checkout_computer` nach dem Einchecken gesetzt? | Dann blockiert der fail-closed-Guard fälschlich (siehe README, „stale checkout"). | |
| 6 | Format von `checkout_computer` (`HOST (user)`?) und `checkout_user` | `is_my_checkout` / `checkout_label` stützen sich darauf. | |
| 7 | Antwort auf `POST /documents`: Status, `Location`-Header (absolut/relativ, https?), Body | Die Location-Prüfung ist streng; ein legitimer Fall könnte abgelehnt werden. | |
| 8 | Gibt es 3xx nach POST/PUT? Bedeutet es „angewendet"? | Heute: 3xx = Fehler/„nichts passiert". Wäre es „angewendet", droht ein Duplikat. | |
| 9 | Ist `GET /clients` (Stammdaten) seitenweise begrenzt? | `resolve_client_guid` liest nur eine Seite (Mandant „nicht gefunden" bei Paging). | |
| 10 | Exakter Text der Lizenz-Fehlerantwort (Status, Body) | `_LICENSE_RE` ist auf die bekannten Texte eingestellt. | |
| 11 | Antwortgrößen: größte reale PDF, Dauer bei großen Dateien | Limit 256 MiB, `--max-time` 30 s (aus `timeout`). Große Uploads über langsame Leitung? | |
| 12 | `pick_connection_user`: findet die Windows-SID den richtigen DATEV-Nutzer? | Sonst Rückfall auf den ersten aktiven Nutzer. | |

Vorgehen: Quick start aus dem README mit dem Standard-SSO-Transport laufen lassen (`connect` →
`status` → `capture_provenance` auf einer echten Auscheckdatei → `writeback` mit Testdokument →
`file_document`). Abweichungen als Test (Fake mit echter Antwortform) nachziehen, nicht nur Code ändern.

## 2. Windows-spezifisch

Die CI (Windows, Python 3.12/3.13/3.14) ist auf PR #2 grün; echte Windows-Pfade und curl.exe wurden
dennoch nur gelesen, nicht live geprüft:

- `curl.exe` aus `System32` mit `--negotiate -u :` (SSO) gegen den echten Server; `-q` als erstes
  Argument (die `_curlrc` des Benutzers wird bewusst ignoriert, Proxy-Variablen bleiben wirksam).
- Backup-Ordner auf **OneDrive**, **Netzlaufwerk**, **Verzeichnis-Junction**: OneDrive-Platzhalter
  müssen funktionieren, Symlink/Junction als letzte Pfadkomponente wird abgelehnt (`backup_failed`).
- Lange Pfade (um 260 Zeichen ohne `LongPathsEnabled`) → `backup_failed` (dokumentiert).
- Virenscanner: `os.replace` der Backup-Datei wird bis zu 5-mal wiederholt; im Alltag beobachten.
- 32-Bit-Python unter WOW64 (`SystemRoot` fehlt → Rückfall `C:\Windows`): nur relevant bei Sonderinstallation.
- Kein Konsolenfenster-Aufblitzen im Host (`CREATE_NO_WINDOW`), Umlaute in curl-Fehlertexten
  (cp1252-Rückfall), `whoami`-SID-Dekodierung bei Nicht-ASCII-Benutzernamen.

## 3. Einbindung im Host (DigitalerUnterlagenOrdner)

Diese Punkte lassen sich nur im Host-Repo prüfen (ein Chat arbeitet an einem Repo):

1. **`user_confirmed`**: übergibt jeder Aufrufer von `DatevService.writeback` das Argument ausdrücklich?
   Wenn ja → Standardwert `True` entfernen (Pflicht-Keyword). Das ist eine API-Änderung → nächste
   Minor-Version (siehe 4).
2. Alle Verdikte behandeln: `ok`, `declined`, `locked`, `checked_out_self`, `conflict_changed`,
   `conflict_content`, `no_structure_item`, `file_changed`, `backup_failed`, `maybe_written`, `busy`,
   `error` (Konstanten: `datev.VERDICT_*`, Liste `datev.verdicts.ALL_VERDICTS`).
   `maybe_written` und `maybe_created` **nie automatisch wiederholen**.
3. `writeback` aus einem **Worker-Thread** aufrufen (blockiert, nicht abbrechbar); optional
   `lock_timeout=` setzen, dann kommt `busy` statt Hängen. `file_document`: Doppelklick verhindern
   (keine Duplikat-Erkennung in der Bibliothek).
4. Installation gepinnt auf ein Tag (`datev-dokab @ git+https://github.com/tobiasheinrichfaska/datev-dokab.git@v0.2.0`).

## 4. Release

- Das Tag `v0.1.0` existiert bereits auf dem Remote (Originalstand). `pyproject.toml` und README stehen
  noch auf 0.1.0; der CHANGELOG führt `0.2.0 (unreleased)`.
- Vorschlag: Nach den Messungen aus Abschnitt 1 und der Host-Prüfung aus Abschnitt 3: Version auf `0.2.0`
  setzen, CHANGELOG nach Added/Changed/Fixed/Security gliedern (Rundennummern nur als Anhängsel,
  5-Zeilen-Zusammenfassung für Host-Entwickler oben), Tag `v0.2.0` setzen.
- Falls `user_confirmed` zur Pflicht wird: dasselbe Release (`0.2.0`) oder `0.3.0`, aber im CHANGELOG
  unter „Changed (breaking)" nennen.

## 5. Bewusst offen gelassen (kein Fehler, nur Entscheidung)

- Zeitfenster zwischen Prüfung und PUT: die API hat keine atomare Operation; Sperre pro Dokument
  schützt nur innerhalb eines Prozesses, mehrere Prozesse schützt nur der Serverzustandsabgleich.
- `inapp.py` (rund 900 Zeilen) in Module aufteilen; 12 `*_mutation_gaps`-Testdateien thematisch
  zusammenführen — erst nach dem Release, sonst unnötige Konflikte.
- `provenance_stats`, `match_entries`, `resolve_client`, `resolve_auth_mode` haben keinen Aufrufer im
  Paket („Host API"); im Host prüfen, ob sie gebraucht werden, sonst entfernen.
- Die `urllib`-Variante (nur Probe) hat keinen Gesamt-Timeout (Slowloris); nicht für den Produktivpfad.

## Tests auf dem PC

```
pip install -e .[dev]
python -m pytest -q -W error     # Stand: 1918 bestanden, 1 übersprungen (ohne pikepdf; mit [dev] läuft er mit)
```
