# Reports and investigation folders

The CLI provides four commands: `collect`, `analyze`, `report`, and `run`. Collection uses the local Windows endpoint. Analysis and reporting can use a saved snapshot offline on any supported Python host. None of these commands executes captured evidence.

Running `irsnapshot` with no command shows help and succeeds. An unknown command exits 2. `--version`, `--help` and `python -m irsnapshot` also work, and each command has its own `--help`.

## Render saved evidence

After installing the project, run:

```powershell
irsnapshot report samples/review.snapshot.json --output review.html
irsnapshot report samples/partial.snapshot.json --output partial.html
$LASTEXITCODE
```

Open the generated HTML file directly in a browser. It has embedded CSS, ordinary anchor navigation, expandable details, and print styles. There are no scripts, remote fonts, images, or CDN dependencies. It uses fonts that are already on the computer. Artifact paths and URLs appear as text, never active links. The Jinja2 template ships inside the wheel; a source checkout is not required to render a report.

`report` loads and validates the snapshot, analyzes it with the currently installed ruleset, and presents the resulting `InvestigationReport`. The renderer itself does not recollect, reinterpret commands, or re-evaluate rules. Rendering the same report is deterministic. The capture's tool version is preserved independently of the installed report-tool version.

The report starts with the computer, the collection time, the account used and the tool versions, followed by three numbered sections:

1. **Summary**: how many findings there are, the most severe ones, and what was and was not checked.
2. **Findings**: a list from most to least severe. Select a finding to open its description, recommended actions, evidence and related records.
3. **Scope and limitations**: what the evidence can show, and the status of all nine sources.

The appendices hold the rest of the evidence:

- System facts and the collecting account, with unavailable values labelled.
- Process relationships, with missing or uncertain parents marked, and details of the processes in findings.
- Network connections, with how each one was matched to a program, including those without a match.
- Startup items and services.
- Microsoft Defender's state, the date of its definitions, and links to the findings about its earlier detections and the threats it is set to allow.
- Files read, with SHA-256, size and links to the processes or startup entries that use them, and files not read, grouped by reason.
- A UTC timeline that separates times Windows reported from the start and end of the collection.
- Collection and analysis issues, and the complete source records.

An investigation has one of three outcomes. The console prints the name. The HTML summary says it in a sentence, with the reasons:

| Outcome | Meaning | Exit code |
|---|---|---|
| Investigation complete | Every source succeeded, every file on record was read and compared with a known-malware list, and Defender was on, with its records and allowed threats read as administrator and definitions at most seven days old | 0 |
| Finished, some checks not run | Nothing failed, but some files were not read, no known-malware list was given, some of its lines could not be used, one of the Defender conditions above was not met, or the snapshot predates these checks | 0 |
| Partial investigation | A source or the analysis was incomplete, or the file check was skipped | 3 |

Most Windows PCs have startup entries that cannot be traced to a file, so the middle outcome is common.

"Investigation complete" describes the checks, not the PC. A complete investigation can have high-severity findings.

## Microsoft Defender's detections

The reports show what Defender itself had on record: the malware name, its status, the files or locations, the program involved, the times and whether it ran. Each malware name is one finding, or two when some of its detections were removed and others were not. See the [Defender rules](rules.md#microsoft-defender-rules) and [how the records are collected](collection.md#microsoft-defenders-records).

Threats that Defender is set to allow are listed together in one finding, with the action that is set for them. A detection can say "removed" while the same malware is allowed now, and its finding then says so.

The console shows a limited number of detections, files and characters. The HTML report has every collected detection, and `analysis.json` also has the codes Defender reported.

If a file was blocked by antivirus software during the file check, that detection is not in the report yet, because Defender's records are read first. The report then says to run IRSnapshot again.

## Compare files with a known-malware list

```powershell
irsnapshot run --output investigation/ --hash-list known-malware.txt
irsnapshot analyze snapshot.json --hash-list newer-list.txt
```

`analyze`, `report` and `run` accept `--hash-list`. The SHA-256 of each file that was read is compared with the list, and each match is an [IRS-F001](rules.md#file-rules) finding. Because matching happens during analysis, a saved snapshot can be checked again with a newer list. The comparison is offline: IRSnapshot does not include, download or send a list.

The list is a text file with one SHA-256 per line:

```text
# lines that start with # are ignored
0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
```

- UTF-8, or UTF-16 with a byte-order mark, up to 128 MiB (about two million values). Use one encoding for the whole file.
- Other lines, such as MD5 values or CSV rows, are not used. The report counts them, and the outcome is then "Finished, some checks not run". The SHA-256 of an empty file is not used either, because harmless empty files would match.
- A list without any usable line stops the command with exit code 2, before anything is collected or written. So does `--hash-list` together with `--skip-file-check`.
- The report shows the list's file name, SHA-256 and line counts. It cannot tell how old or complete the list is, so compare the SHA-256 with a copy you trust. To avoid relying on a list stored on the PC under investigation, copy the snapshot and run `analyze` elsewhere.

[MalwareBazaar](https://bazaar.abuse.ch/export/) from abuse.ch is one source of such lists. When checked in December 2026, downloads needed a free account key, use was meant to be non-profit, and commercial use could need a paid plan. Read its [terms](https://abuse.ch/terms-of-use/) first.

No match does not mean a file is safe. Any change to a file gives it a different SHA-256, and a list only has malware that someone already reported. For a program such as `rundll32.exe`, only the program itself is compared, not the file it loads. A snapshot without file hashes is reported as "not compared".

If a report cannot be saved after the analysis, for example because it is too large, the command still prints any match, any Defender detection that is not confirmed as removed, and the threats that Defender is set to allow.

## Reading a report

Each finding shows its ATT&CK tag, if it has one, and numbered next steps, called "What to check next" in the console and "Recommended actions" in the HTML report. The console prints both, and `analysis.json` carries them in `mitre_technique` and `next_steps`. See [tags and next steps](rules.md#attck-tags-and-next-steps).

In the HTML summary, list of findings and evidence tables, names, paths and commands taken from the computer are shown in a code font, to set them apart from the report's own text. A command line is put together from the captured list of arguments, so its quotes can differ from the same command in a log. Long names are cut in the list of findings and shown in full inside the finding. Long lists show the first entries and an "N more" line that opens the rest. "Record references" holds the rule's explanation of each value and the record IDs. In Chrome, following a link to a finding or a source record opens it. If a browser does not do that, open the row by hand.

To print the report or save it as a PDF, use Chrome. It prints the description, recommended actions, evidence and related records of every finding, also of those that are closed on the screen. Record references, source records and the rest of long lists stay in the HTML file, and the printed pages say so. Printing was checked in Chrome on macOS only. Other browsers may print only the findings that were open, and the page then says so.

For IRS-P001, the HTML report shows [decoded PowerShell](rules.md#decoded-encoded-commands) in an open block with its line breaks kept, next to a "Do not paste into PowerShell" warning. The console and HTML reports show hidden, control and direction-changing characters as visible codes such as `\u202e`. Text that literally contains those characters looks the same there; `analysis.json` keeps the difference. The console prints at most 200 rows of one decoded command; the JSON and HTML reports have all of it. `analysis.json` stores captured and decoded values as they are, apart from normal JSON escaping, so handle it with the same care. A report that contains a readable script may be flagged by antivirus software.

Console output includes collection coverage, analysis status, prioritized findings, original evidence, process context, network associations, Defender's state, files and the UTC timeline. Files without a path appear there as counts only. Characters the terminal's encoding lacks are escaped. A row marked with `>` continues the line above it. The process tree stops indenting after 10 levels, or fewer in a narrow window, and shows deeper processes as `[level 12; parent PID 340]` before the name. Finding IDs and ordering are reproducible for the same snapshot and ruleset. A rule that fails produces an issue and an incomplete analysis while the other rules continue.

In captured text, characters outside ASCII are counted as two columns. Rows with many of them end earlier, so they also fit in consoles that draw them wide.

An empty or zero-finding section is not proof of a clean endpoint. Check coverage first: a failed source is different from a successful query that returned no records. A PID match does not establish historical process ownership; scheduled trigger boundaries do not establish actual execution.

Existing output is refused unless `--overwrite` is supplied. The input snapshot and the known-malware list cannot be the output, including through an existing symlink or hard-link alias. The output's parent directory must already exist. Publication uses a temporary sibling file, flush/sync, and atomic publication. New-file publication requires hard-link support. HTML and JSON reports each have a 128 MiB output limit.

## Complete a Windows investigation

```powershell
irsnapshot run --output investigation/
$LASTEXITCODE
```

Use a new or empty directory. A successful run produces:

| File | Contents |
|---|---|
| `snapshot.json` | Validated collected evidence and all nine coverage records |
| `analysis.json` | `InvestigationReport`, containing the original snapshot and derived analysis |
| `report.html` | Standalone human-readable presentation of that same report |
| `irsnapshot.log` | UTC progress and diagnostic messages, with controls escaped |

The order is collection, snapshot publication, analysis, JSON publication, then HTML publication. Source-level failures remain in the snapshot and do not prevent useful partial reporting. Fatal downstream failures stop the operation; any already-published snapshot remains available. The CLI does not print arbitrary raw exception messages; detailed diagnostics belong in the local log.

Logging is scoped to the operation and handlers are closed afterward. The log is initially published safely, then written incrementally as work proceeds. It is not a completed immutable evidence file while the investigation is running. There is no all-or-nothing transaction spanning the four files, and filesystem atomicity is not a power-loss or chain-of-custody guarantee.

### Reusing an output directory

Prefer a separate folder for each investigation. To intentionally reuse one:

```powershell
irsnapshot run --output investigation/ --overwrite
```

Only the four known output names are managed; unrelated files remain. Directories or symlinks occupying those reserved names are rejected before collection. Explicit overwrite replaces the log and, after successful collection, the snapshot. Old `analysis.json` and `report.html` are removed only after the new snapshot is saved, before deriving new output. If collection fails before a new snapshot is saved, earlier evidence/reports remain; the new log records the failed attempt. After stale-output cleanup succeeds, analysis or reporting failure cannot leave an earlier report in place.

A filesystem failure during stale-output cleanup stops the run and can leave an old report beside the new snapshot. Treat any failed investigation folder as incomplete: check the reported failed stage and snapshot IDs, then use the recovery commands below. The workflow does not promise an atomic transaction across multiple files.

### Recover after downstream failure

If `snapshot.json` was saved, retry the offline steps without recollecting:

```powershell
irsnapshot analyze investigation/snapshot.json --output investigation/analysis.json --overwrite
irsnapshot report investigation/snapshot.json --output investigation/report.html --overwrite
```

Inspect `irsnapshot.log` and coverage records to understand what succeeded. These recovery commands re-run the currently installed ruleset and do not append to the earlier run's log. If no snapshot was saved, resolve the collection/output failure and repeat `run` using a suitable output folder.

## Exit status

| Code | Meaning |
|---|---|
| `0` | Requested output completed and no source or analysis step failed; some files may still not have been read |
| `1` | Fatal I/O, platform, or runtime failure; inspect available outputs/log |
| `2` | Usage, snapshot validation, schema failure, or an unusable known-malware list |
| `3` | Output completed with partial/failed/skipped collection or incomplete analysis |
| `130` | Interrupted; already-published evidence remains. Ctrl+C during the file check gives `3` instead, see [file fingerprints](collection.md#file-fingerprints) |

Findings alone do not change a successful exit code. The review sample produces thirteen findings and exit 0. The partial sample produces eleven findings and exit 3 because its evidence coverage is incomplete. The malware sample, used with its list, produces four findings and exit 0.

Reports contain the original evidence and can expose usernames, paths, addresses, command arguments, web addresses, and diagnostic context. Keep real investigation folders local and review content before sharing. See [operational limits](limitations.md) and [verification evidence](testing.md); native collection has recorded Windows Server coverage, while Windows 10/11 desktop validation is deferred.
