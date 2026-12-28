# Changelog

## 1.2.0 — 2026-12-27

- Add SHA-256, size and path for the program files behind running processes, Run keys, Startup folders, services and scheduled tasks. Files are read, never run or changed. Each file that was not read has a reason.
- Add `--skip-file-check` to `collect` and `run`. Without it, both commands first print that reading program files can make antivirus software react.
- Ctrl+C while files are being read stops that step only. Everything collected is saved, `run` still writes its reports, and the exit code is 3. Pressing it again quits.
- Add `--hash-list FILE` to `analyze`, `report` and `run`. It compares the files that were read with your own list of known-malware SHA-256 values. Nothing is downloaded or sent. A match is a new high-severity finding, IRS-F001.
- Add the list's file name, SHA-256 and line counts to the reports, with a line that says when no list was given. If a report cannot be saved, a match is still printed.
- Collect Microsoft Defender's state, its earlier detections and the threats it is set to allow, before any program file is read. Defender is only asked for this data. No scan is started and no setting is changed.
- Add two findings, one per malware name: IRS-D001 (high) when Defender's records do not confirm that a detection was removed, and IRS-D002 (low) when they do.
- Add IRS-D003 (high), one finding that lists every threat and threat level Defender is set to allow. Defender's detections can still say that such a threat was removed. The ruleset now has seventeen rules.
- Add a Defender line and section to the reports. "Investigation complete" now also needs Defender to be on, its records and allowed threats read as administrator and its definitions at most seven days old.
- Shorten very long lists of artifacts, PIDs, processes and connections in the console and HTML findings. The JSON report has all of them.
- Change the ruleset version to `1.2.0`. Finding IDs stay the same for the same evidence.
- Add a coverage line, a Files section and the SHA-256 of referenced processes to the reports. The outcome "finished, some checks not run" is new, for investigations where nothing failed but not every check was run.
- Change what exit codes 0 and 3 cover. `3` is now also returned when the file check is skipped or stopped, when an error kept a program file from being read, and when Defender's records could not be read. `0` means that nothing failed; the report says if some checks were not run.
- Change the snapshot schema to `1.1` and the analysis schema to `1.2`. Older snapshots and analysis reports still validate. Reports on older snapshots say that files were not checked and Defender's records were not read.
- Mark wrapped console rows with `>`, in the process tree too, so continued text is easy to tell from a new report line.
- Show control and invisible characters as codes everywhere in the HTML report, as the console and JSON evidence blocks already do.
- Fix process names missing from deep console trees. The indent stops at 10 levels, or fewer in a narrow window, and deeper processes show their level and parent PID.
- Change the layout of the HTML report. It now reads as a document: a summary, a list of findings that open one by one, scope and limitations, and appendices. The analysis it shows is the same.
- Name every check that was not run in the HTML summary, instead of a general "some checks not run".
- Reword the descriptions of the rules, the collected sources and the reasons for a folder match in plainer language. These texts are also in the console and JSON reports.
- Change the titles of seven findings to plainer ones (IRS-P003, IRS-P004, IRS-P005, IRS-P008, IRS-P009, IRS-P010 and IRS-R001), for example "Certutil used with a download command". Their IDs, severities and MITRE ATT&CK tags stay the same.
- Print the findings from Chrome with page numbers, including those that are closed on the screen.
- Speed up analysis of snapshots with thousands of findings.
- Add a fourth sample, `malware.snapshot.json`, with an invented hash list. It shows the known-malware and Defender findings.
- Mark wrapped rows with `>` in the example script too, as the console reports do.
- Break console rows with characters outside ASCII earlier, because consoles do not agree on their width.

## 1.1.0 — 2026-12-26

- Add the decoded text of PowerShell `-EncodedCommand` values for running processes to IRS-P001 findings, limited to 32,767 characters per value and 1,000,000 encoded characters per report. The text is shown, never run.
- Add MITRE ATT&CK tags to 11 of the 13 rules and "what to check next" steps to all 13, in console, JSON and HTML reports.
- Add the child process's command line to the three Office findings (IRS-P003 to IRS-P005).
- Add the MIT license.
- Change the analysis schema to `1.1`; 1.0 analysis reports still validate. The snapshot schema stays `1.0`.
- Change the ruleset version to `1.1.0`. Finding IDs stay the same for the same evidence.
- Change the `--help` text to describe the tool.
- Fix `-EncodedCommand` handling so that all valid encoded values are accepted.
- Fix collection so a snapshot is still saved when captured text contains invalid Unicode. The invalid characters are replaced and the source is marked partial.
- Fix console output so it no longer stops on characters the terminal's encoding lacks.

## 1.0.0 — 2026-10-28

- Add a Windows CI matrix for Python 3.12 and the latest stable Python, with portable tests, wheel building, clean installation, and explicit live smoke selection.
- Add a reusable synthetic installed-package check for command entry points, packaged HTML, analysis results, output protection, and investigation orchestration.
- Add a Windows desktop release checklist and distinguish hosted administrator-runner checks from unelevated desktop coverage.
- Execute the Windows CI matrix successfully on Python 3.12.10 and 3.15.0; fix ANSI-sensitive help assertions and Windows-invalid fixture filenames.
- Extend installed-wheel live validation to all four commands, report replacement, snapshot preservation, and privacy-safe collection summaries.
- Fix local-user and administrator-member collection when Windows installs the LocalAccounts manifest in a version subdirectory; retain trusted absolute module discovery and add a native Windows regression.

Finalize the four-command triage workflow as version `1.0.0`. Snapshot and analysis schemas remain `1.0`; the ruleset remains `1.0.0`. Recorded native Windows validation passed 562 portable and 3 installed-wheel live tests per Python version. Windows 10/11 x64 ordinary/elevated desktop validation is deferred and remains outside the verified environment. Follow-up tasks are tracked in repository issues.

## 0.5.0 — Milestone 5

- Add a packaged Jinja2 HTML report with escaped evidence, inline styles, print support, and no scripts or external assets.
- Present collection and analysis completeness, prioritized findings, process ancestry, network ownership, persistence inventory, factual UTC timeline, and raw evidence.
- Add `report SNAPSHOT --output PATH [--overwrite]` for offline HTML generation with input preservation.
- Add `run --output DIRECTORY [--overwrite]` for snapshot, JSON analysis, HTML report, and a scoped diagnostic log.
- Save the snapshot before downstream work; preserve it after analysis/reporting failure and prevent stale reports from representing a new run.
- Add HTML, CLI, output-safety, recovery, and logging regression tests plus a reporting guide.

Snapshot and analysis schemas remain `1.0`; ruleset remains `1.0.0`. Actual Windows integration remains unverified on the macOS development host.

## 0.4.0 — Milestone 4

- Add Windows system, process, network, user, service, scheduled-task, and persistence collectors.
- Add typed Windows source responses, fixed read-only PowerShell queries, native path/identity discovery, and explicit registry views.
- Preserve partial records, unavailable fields, and source failures in the existing coverage model.
- Add failure-isolated collection orchestration and `collect --output PATH [--overwrite]` with atomic snapshot publication.
- Add injected adapter/collector/pipeline tests, opt-in Windows smoke coverage, and collection documentation.

Snapshot and analysis schemas remain `1.0`; ruleset remains `1.0.0`. Actual Windows integration remains unverified on the macOS development host. HTML reporting and `report`/`run` remain planned.

## 0.3.0 — Milestone 3

- Implement ten process rules and three persistence rules with fixed severity, deterministic finding IDs, original evidence, and benign explanations.
- Extract direct executable and supported interpreter/file persistence targets conservatively; aggregate multiple matching task actions without duplicate projection findings.
- Add the analysis engine with per-rule failure isolation, stable ordering, preserved evidence, and separate collection/analysis completeness.
- Add literal-text console reporting and atomic JSON investigation-report publication.
- Add `irsnapshot analyze SNAPSHOT [--output PATH] [--overwrite]` with explicit outcomes for partial collection and invalid input.
- Include synthetic review/partial walkthroughs, rule documentation, and positive/near-miss regression tests.

Snapshot and analysis schemas remain `1.0`; bundled ruleset version is `1.0.0`. Live collection and HTML reporting remain planned.

## 0.2.0 — Milestone 2

- Build stable process forests, preserve missing parents and uncertain times, and break cycles deterministically.
- Interpret Windows paths using captured roots and scoped environment values; retain unsupported, conflicting, or excessive expansions as unresolved.
- Extract a conservative subset of PowerShell host options and explicit service/Run executable targets without decoding or executing payloads.
- Associate network records and finding evidence with processes without propagating severity.
- Construct factual timelines using reported event times and observed collection boundaries.
- Render process trees as literal, control-safe Rich text; add a read-only example and interpretation documentation.
- Add fixture and subprocess regression tests, including ambiguous paths, UUID collisions, partial snapshots, and command/payload boundaries.

Snapshot schema remains `1.0`. Live collection, detection rules, and full reports remain planned.

## 0.1.0 — Milestone 1

- Define versioned evidence and analysis contracts using Pydantic.
- Validate coverage, references, strict scalar fields, and UTC-aware timestamps.
- Add snapshot JSON loading and atomic writes with explicit overwrite control.
- Add the help/version CLI and Python module entry point.
- Include a synthetic sample and meaningful model, storage, and CLI tests.

Live collection and behavioral analysis are not part of this milestone.
