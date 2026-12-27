# Windows collection

`irsnapshot collect --output snapshot.json` reads the local Windows endpoint once and saves the existing versioned `SystemSnapshot`. It does not analyze the snapshot automatically. Use `irsnapshot analyze snapshot.json` afterward; saved evidence survives a later analysis failure.

The target baseline is Windows 10/11 x64 with 64-bit Python 3.12+ and Windows PowerShell 5.1. Other live platforms and unsupported architectures are rejected before collection. Windows Server behavior is best effort until exercised. Importing the package and offline analysis do not require Windows APIs.

## What is collected

| Source | Evidence and declared scope | Important limits |
|---|---|---|
| System | Host/version/architecture, endpoint time and boot time, collecting identity/SID/elevation, captured path roots | Unavailable fields have explicit issues; elevation is recorded, never requested |
| Processes | PID/PPID, name, executable, argument list, username, creation time | Denied fields remain null; disappearing processes can retain their other readable fields |
| Network | Local IPv4/IPv6 TCP/UDP endpoints, remote endpoint when available, TCP state and reported owner PID | No packet capture or historical connections; UDP has no fabricated TCP state |
| Users | Current token, logged-in sessions, local accounts, direct built-in Administrators members | Separate provenance; membership may be a group or domain principal; no recursive expansion |
| Services | Service name/display name, state, raw command, startup type, account and PID | Configured command is evidence, not proof of execution or successful executable resolution |
| Scheduled tasks | Namespace/name, state/enabled flag/principal, every projected action and trigger | COM/other actions remain inventory; raw schedule boundaries are not execution timestamps |
| Persistence | Current identity's HKCU and machine HKLM Run values, current/common Startup files, task/service projections | No offline hive loading or other users' HKCU; task/service source records are reused |
| Microsoft Defender | Its state, the date of its definitions, up to 200 of its earlier detections, and up to 200 threats it is set to allow | Only Defender's own records and this one setting; see [Defender's records](#microsoft-defenders-records) |
| Files | SHA-256, size and path of the files behind the collected processes and persistence entries | Local disks only; not DLLs or drivers; see [file fingerprints](#file-fingerprints) |

The inventory spans an interval rather than an atomic point in time. The collector and its inventory subprocesses may appear in evidence. Parent/owner associations remain subject to races and PID reuse; the analysis layer preserves uncertainty.

Process and service fields use per-field error handling. A denied executable path does not discard a readable PID, name, or command line. Missing observations and malformed source data produce issues rather than guessed values. A failed collector does not stop the remaining collectors. Each snapshot records exactly nine collector runs, including failed/skipped sources.

Captured text that is not valid Unicode has the invalid characters replaced with U+FFFD. The source is marked partial with an `invalid_data` issue, and the snapshot can still be saved. Loading a snapshot file that contains such text fails with exit 2.

## Identity, paths, registry views, and shortcuts

HKCU and per-user Startup mean the identity running IRSnapshot. An elevated process launched with different credentials may therefore collect a different user's scope. Current-token observations are separate from interactive sessions. Administrator membership uses the built-in SID `S-1-5-32-544`, avoiding a dependency on the group's display language. [Microsoft documents the SID parameter and the 64-bit host requirement](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.localaccounts/get-localgroupmember?view=powershell-5.1).

Run keys are queried with explicit 32-bit and 64-bit access flags, without manufacturing `Wow6432Node` paths. Exact identical observations from shared views are deduplicated with shared-view provenance; differing values remain separate. Missing keys are ordinary empty results. Access-denied keys are coverage failures. Non-string registry values retain their type and are not converted into executable command strings. [Microsoft registry-view guidance](https://learn.microsoft.com/en-us/windows/win32/winprog64/accessing-an-alternate-registry-view) explains why both views must be queried explicitly.

Captured native known-folder roots and a limited set of path environment values travel with the snapshot. Offline analysis uses this captured context; it never substitutes the analyst machine's environment. Paths describe locations, not ACLs or trust. Unavailable owner SIDs remain unknown rather than being inferred from a username.

Startup files remain inventory even when shortcut metadata is unavailable. Shortcut resolution reads metadata only; it does not launch the target. Target paths and arguments are evidence, not a request to execute them. Missing targets remain unresolved.

Service and Run commands retain their original source strings. Task and shortcut targets/arguments arrive as separate fields; any combined persistence command is a labelled reconstruction for display. Source task records and action indices preserve the original structure, so the analysis does not have to infer it from that reconstruction.

## PowerShell boundary

Queries use fixed source text and the trusted system Windows PowerShell executable. Invocation uses an argument vector with no shell, profiles, or interactive prompts. Collection does not alter execution policy, request elevation, download modules, or deliberately query remote endpoints. Windows account-name resolution can consult domain infrastructure internally, so live collection is not an air-gap guarantee. Shortcut paths cross the boundary as JSON input data, not interpolated PowerShell source.

Responses are projected into explicit JSON envelopes and validated into typed adapter records. Arrays preserve zero, one, and multiple results. UTF-8 handling preserves Unicode. Timeouts, nonzero process exits, malformed JSON, and invalid response shapes become visible collection failures. When a query can retain successful sub-scopes, their records remain available alongside issues.

PowerShell queries default to a 30-second timeout, with 120 seconds for Defender's detections, and reject captured stdout larger than 32 MiB before parsing. Output is buffered before this size check, so it is not a streaming memory bound. Native Windows calls have no separate timeout; operating-system stalls can delay collection. Local-drive and reparse checks reduce unintended traversal but cannot eliminate filesystem races between checking and reading a path.

Task schedules retain their raw boundaries. An offsetless date stays raw with no normalized timestamp; the collector never assigns the local timezone by guess. Task definitions come from the local [Get-ScheduledTask inventory](https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/get-scheduledtask?view=windowsserver2025-ps).

## Save behavior and exit codes

The output directory must already exist. Existing destinations are refused unless `--overwrite` is explicit. Publication uses the established validated temporary-file/no-clobber storage boundary. A platform failure does not create a snapshot. A completed attempt with source failures still saves the usable snapshot and reports incomplete coverage.

| Exit | Meaning |
|---|---|
| 0 | Snapshot saved; all declared collection scopes succeeded |
| 1 | Unsupported platform, fatal runtime failure, or output I/O failure |
| 2 | Invalid command-line usage |
| 3 | Snapshot saved with partial, failed, or skipped collection |
| 130 | Interrupted |

An `ok` run means the declared scope was queried successfully, not that the endpoint inventory is exhaustive. Coverage issues are separate from findings and severity. Snapshot contents can include sensitive command arguments and identity data; review the actual content before sharing it.

## Microsoft Defender's records

Microsoft Defender Antivirus is part of Windows and keeps a record of what it detected. IRSnapshot reads that record and Defender's state with the Windows commands [`Get-MpComputerStatus`](https://learn.microsoft.com/en-us/powershell/module/defender/get-mpcomputerstatus), [`Get-MpThreat`](https://learn.microsoft.com/en-us/powershell/module/defender/get-mpthreat), [`Get-MpThreatDetection`](https://learn.microsoft.com/en-us/powershell/module/defender/get-mpthreatdetection) and [`Get-MpPreference`](https://learn.microsoft.com/en-us/powershell/module/defender/get-mppreference). It does not start a scan, remove anything or change a setting. This happens before the first program file is read, so these records do not include a reaction to the file check.

Each detection keeps the values Defender reported: malware name and ID, status code, the result of the action, further actions needed, whether the threat is active, whether it ran, the program involved, the files or locations, and the times. The user name is left out, but paths can contain it.

From Defender's settings, only the actions set for threats are used. The threats and threat levels that Defender is set to allow are kept with their ID or level and the action. The name comes from a detection of the same threat, so a threat without a detection still on record has only its ID. Defender deletes old detections after a while. In the test on Windows 11, a threat that was allowed by a policy was listed in the same way as one that was allowed on the PC. Exclusions and all other settings are not included.

| Defender | Effect on the source |
|---|---|
| On, or a backup to another antivirus (passive mode), and its records read | `ok` |
| Turned off, or not installed | `ok`, with a note in the reports to check which antivirus protects the PC |
| State, date of the definitions, records or allowed threats unreadable or unclear | `partial`, exit code 3 |

Run IRSnapshot as administrator. On the one Windows 11 installation used for testing, a standard user saw the same Defender records as an administrator, but other versions and settings were not tested. Without administrator rights, the reports say so and the outcome is not "Investigation complete".

Limits: 200 detections, 200 allowed threats, 10 files or locations per detection and 1,024 characters per value. Detections that are not confirmed as removed come first, then the newest. Allowed threat levels come first, then allowed threats that were detected on the PC. Everything left out or shortened is marked. If the snapshot would be too large to save, the file records are left out first, and then the files and programs named in Defender's detections. The detections themselves stay, each is then judged on its own, and the source is marked partial. If even that is too large, all Defender records are left out, the source is marked failed and its issue gives their number. A threat that Defender lists as active without a detection record also marks the source partial.

The records can contain full command lines and web addresses. Review them before sharing a snapshot or report.

## File fingerprints

The last collection step reads the files that the other sources point to and records a SHA-256 for each. A SHA-256 identifies the exact contents of a file. It does not say if the file is good or bad, and it describes the file at that path during collection, which can differ from the one a process started from.

Each file is opened for reading only and never run. Other programs can still read, write and delete it while it is open. Reading can update a file's last-access time. It can also make antivirus software remove a file or upload it, so `collect` and `run` print a warning first. `--skip-file-check` leaves this step out; the source is then `skipped` and the exit code is 3.

| Source | Files recorded |
|---|---|
| Process | Its executable. Scripts named in its command line are not read. |
| Run key | The program in the command, and the script when the command names one clearly |
| Startup folder | The file itself, a shortcut's target, and the script when there is one |
| Service | The program in the command. The DLL behind a `svchost.exe` service is recorded as not read. |
| Scheduled task | The program of each action, and the script when there is one. COM tasks are recorded as not read. |

An unquoted path with spaces is not guessed. A path that several entries share is read once.

Limits: 2,000 files, 512 MiB per file, 30 seconds per file or less when little time is left, and 120 seconds in total. Files in temporary and profile folders come first. Stored path text is limited too. If the snapshot would still be too large to save, it is saved without the file records and the source is marked failed.

Pressing Ctrl+C while files are being read stops this step only. A message says so, the files already read are kept, and the snapshot is saved with exit code 3. `run` still writes its reports. Pressing Ctrl+C again quits. During the other sources, Ctrl+C ends the collection with exit code 130 and nothing is saved.

Every file that was not read has a reason:

| Effect on the source | Reasons |
|---|---|
| None: outside what is checked | No path from Windows, COM task, service DLL, no full path, unclear command, unsupported path, not on a local drive, link, stored online only, folder or device, not found |
| Marked `partial`, exit code 3 | Access denied, in use, read error, blocked by antivirus, changed while reading, too large, path too long, timed out, time limit, stopped with Ctrl+C |

Files stored only online are skipped, because reading one would download it. Files on network drives are skipped too.

## Verification on Windows

From the installed source checkout in PowerShell:

```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_windows_adapters.py tests/test_defender_queries.py tests/test_collectors.py tests/test_collection_pipeline.py tests/test_collect_cli.py -q
.\.venv\Scripts\python.exe -m pytest tests/test_windows_smoke.py -m windows_live -q
.\.venv\Scripts\irsnapshot.exe collect --output snapshot.json
$LASTEXITCODE
.\.venv\Scripts\irsnapshot.exe analyze snapshot.json --output analysis.json
```

Ordinary test runs exclude live collection. The explicitly selected smoke test validates evidence contracts and coverage rather than expecting fixed process counts or universal permissions. Run from a normal account first; elevated collection is optional and should be recorded separately. An incomplete result can be expected when permissions or Windows components restrict visibility; inspect the actual issues.

The current macOS development host can exercise injected native/transport boundaries and all pure normalizers. It cannot establish actual Windows PowerShell, COM, registry, permissions, or NTFS behavior. See the [verification record](testing.md) for actual results. No Windows-ready or live-integration claim follows from portable fixture tests.
