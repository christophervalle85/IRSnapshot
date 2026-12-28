# Rule reference — ruleset 1.2.0

IRSnapshot applies seventeen explicit predicates to saved evidence. Each finding identifies its rule, fixed severity, matching artifact UUIDs and original evidence fields. The finding or the tables below give plausible benign explanations. A match means the pattern warrants review; it does not establish malware, compromise, intent, or successful execution.

## Process rules

| ID | Severity | Matching evidence | Important exclusions and benign explanations |
|---|---|---|---|
| IRS-P001 | medium | Recognized PowerShell/pwsh host `EncodedCommand` option or supported alias | Script arguments and `EncodedArguments` do not match. The value is [decoded for reading](#decoded-encoded-commands). Legitimate automation uses encoding. |
| IRS-P002 | low | Recognized host `WindowStyle` option with value `Hidden` | Text inside a script is not a host option. Background automation commonly suppresses windows. |
| IRS-P003 | high | Direct Office child is PowerShell/pwsh, with a temporally consistent tree link | An ancestor several levels away, missing start times, or a newer parent does not match. Office automation can legitimately launch a shell. |
| IRS-P004 | medium | Same direct Office relationship, child is cmd | Same relationship safeguards. Approved document workflows may use command scripts. |
| IRS-P005 | high | Same direct Office relationship, child is wscript/cscript | Same relationship safeguards. Approved Office scripting can explain this pattern. |
| IRS-P006 | medium | Captured executable path classifies as TEMP | A command argument alone is insufficient. Installers and updaters often run from temporary directories. |
| IRS-P007 | low | Captured executable classifies as AppData, outside the conventional per-user Programs subtree | More-specific TEMP locations are handled by P006. Per-user applications are common; the exclusion reduces noise and establishes no trust. |
| IRS-P008 | medium | certutil arguments contain `-urlcache`, `-f`, and an HTTP(S) source in the supported argument form | Optional `-split` is supported. URL-free operations, cache inspection/deletion, certificate inspection, and URLs present only as unrelated data do not match. Administrative certificate workflows can fetch URLs. |
| IRS-P009 | high | rundll32's executable argument contains the supported JavaScript/mshtml `RunHTMLApplication` pattern | A normal DLL/export invocation or the pattern only in later data does not match. Specialized compatibility/testing workflows may explain it. |
| IRS-P010 | high | regsvr32 combines a remote HTTP(S) `/i:` value with scrobj.dll as the target | Ordinary local component registration and unrelated URL text do not match. Authorized administrative testing remains possible. |

Office recognition uses the fixed basename set `WINWORD.EXE`, `EXCEL.EXE`, `POWERPNT.EXE`, `OUTLOOK.EXE`, `MSACCESS.EXE`, `MSPUB.EXE`, and `ONENOTE.EXE`. Names are compared case-insensitively. Basenames are not signatures or publisher identity. Parent rules require both creation times and a `linked` direct parent; uncertain links remain in the tree for context.

P007's Programs exclusion applies to the conventional `Programs` child of a captured local AppData root, or the conventional `AppData\Local\Programs` subtree under a captured profile. Directory boundaries matter: `ProgramsElsewhere` is not `Programs`. A folder named Programs at an unrelated level is not exempt.

PowerShell process matching uses the [PowerShell host parser](interpretation.md). Its explicit prefix/alias table stops at command/file payload boundaries and retains parsing limitations. Findings describe recognized syntax, not whether the host accepted a command. Arbitrary inline code is never evaluated.

The certutil fetch requirement follows Microsoft's explanation that `-f` forces URL retrieval in the [certutil reference](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/certutil). The narrow script-oriented binary patterns are informed by MITRE's [Rundll32 technique](https://attack.mitre.org/techniques/T1218/011/) and [Regsvr32 technique](https://attack.mitre.org/techniques/T1218/010/). These references explain review patterns, not attribution of any particular finding.

P008 accepts a prefix containing exactly one `-urlcache`, required `-f`, and optional `-split` in any order, followed by the HTTP(S) source and at most one output token. Unknown options, extra operands, and a `delete` output token are excluded; a URL supplied as an unrelated option's value is not treated as a source. P009 checks only the first argument for `javascript:..\mshtml,RunHTMLApplication`, allowing a quote after the colon and an optional leading backslash before `..`. Normal DLL/export forms and longer function-name prefixes do not match. Malformed bracketed URLs remain non-matches for P008/P010.

## Persistence rules

| ID | Severity | Matching evidence | Important exclusions and benign explanations |
|---|---|---|---|
| IRS-R001 | medium | Run-key command executable or supported explicit script target classifies as TEMP, AppData, or profile | Owner-scoped variables require the captured owner SID. Unresolved targets do not become guessed paths. Legitimate startup applications can live in these directories. |
| IRS-R002 | medium | Scheduled-task execution action targets TEMP/AppData directly or through a supported interpreter/file argument | COM/other actions stay inventory. All matching actions are retained in one finding per task. Disabled tasks remain evidence with state/principal shown. Approved maintenance tasks can use these paths. |
| IRS-R003 | high | Service command's executable classifies as TEMP, AppData, or profile | Only the service executable is matched, not a script mentioned later in its arguments. Stopped services remain configured evidence. Legitimate vendor software can use per-user locations. |

R002 evaluates collected task artifacts; R003 evaluates collected service artifacts. Their projections in `snapshot.persistence` do not produce duplicate findings. Run-key entries are evaluated directly from persistence records. Startup-folder entries remain inventory in this initial ruleset.

The supported persistence grammar deliberately covers direct `.exe`/`.com` targets, explicit PowerShell/pwsh `-File` `.ps1` targets, and wscript/cscript script-file targets. Wholly double-quoted paths can contain spaces. A scheduled action's executable field is already a separate value and may contain spaces without surrounding quotes. Raw Run/service commands have different quoting requirements.

Before `-File`/`-f`, the persistence parser accepts `NoLogo`/`nol`, `NoProfile`/`nop`, `NonInteractive`/`noni`, `NoExit`/`noe`, `Sta`, and `Mta`; value-taking options are `ExecutionPolicy`/`ep`, `InputFormat`/`inp`/`if`, `OutputFormat`/`o`/`of`, and `ConfigurationName`/`config`. `WorkingDirectory`/`wd` is supported only for pwsh. Matching is case-insensitive; `-` and `/` introduce options, with `--` additionally supported for pwsh. Unknown or duplicate options and missing values stop script interpretation. Script-host parsing accepts `//B`, `//D`, `//I`, `//Logo`, `//Nologo`, `//S`, `//U`, `//X`, and nonempty inline `//E:`, `//H:`, `//Job:`, `//T:` values before a `.vbs`, `.vbe`, `.js`, `.jse`, `.wsf`, or `.wsh` target.

Unsupported or malformed quoting, ambiguous unquoted executable paths, missing values, inline `-Command`/`-EncodedCommand`, nested shells, relative locations without captured context, and unresolved variables do not become script findings. This is a lexical subset, not a general Windows shell parser. The analyzer never launches an interpreter, reads a script, resolves a shortcut, or checks path permissions.

## File rules

| ID | Severity | Matching evidence | Important exclusions and benign explanations |
|---|---|---|---|
| IRS-F001 | high | The SHA-256 of a file read during collection is on the [supplied known-malware list](reporting.md#compare-files-with-a-known-malware-list) | Runs only with `--hash-list`. Files that were not read cannot match. A wrong list can name a harmless file. The program can have started from an earlier file at the same path. |

There is one finding per SHA-256. It refers to every file with that value and to every running process and startup entry that points to those files.

## Microsoft Defender rules

These rules report what Microsoft Defender Antivirus recorded. IRSnapshot does not decide what is malware here.

| ID | Severity | Matching evidence | Important exclusions and benign explanations |
|---|---|---|---|
| IRS-D001 | high | A detection that Defender's records do not confirm as removed | Includes blocked, allowed and restored items, failed or unfinished actions, and records with missing or unknown values. Defender can be wrong about a harmless file, and a blocked download may never have been saved. |
| IRS-D002 | low | A detection that Defender recorded as removed | Shows that malware reached the PC. It does not show how, or if anything else was left behind. Defender can be wrong about a harmless file. |
| IRS-D003 | high | Threats that Defender is set to allow | One finding for all of them. Someone may have allowed a tool on purpose. The setting does not show whether the malware is on the PC. |

A detection counts as removed only when all of these are true: its status is cleaned, quarantined or removed (2, 3 or 4), the action succeeded, no further action is needed, and the threat is not active. A missing value does not count as true.

Detections of the same threat ID and the same files are judged by the newest one. If the newest one was removed, the earlier ones count as removed too, and the finding says how many were not removed at the time. If two have the same time, both must be removed. A detection with no files, shortened values or no threat ID is judged on its own. So is one of an allowed or restored file, because its time can be from before the file was let back.

A threat counts as allowed when the action set for it is one that Microsoft [documents](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/defender/msft-mppreference) as not removing it: Allow (6), NoAction (9) or None (11). The action can be set for one threat ID or for every threat of one level, such as severe. Defender keeps this setting apart from its detections, so a detection can say "removed" while the same malware is allowed now. IRS-D001 and IRS-D002 say when that is the case.

IRS-D001 and IRS-D002 have one finding per malware name and result. Detections without a name are grouped by threat ID instead, and one without either gets its own finding.

## Decoded encoded commands

An IRS-P001 finding adds a `decoded_command` evidence item holding the text of the `-EncodedCommand` value, decoded once as Base64 of UTF-16LE. The original value stays in the finding. No rule matches on the decoded text, and IRS-P002 does not repeat it.

Only the command lines of running processes are decoded. Run keys, scheduled tasks, services, `-EncodedArguments` and encodings nested inside the decoded text are not.

| Case | `decoded_command` value |
|---|---|
| Decoded | The text, with a note that IRSnapshot did not execute it |
| Some bytes are not valid text | Those bytes appear as U+FFFD, and the explanation says so |
| Hidden or non-ASCII characters | The text, with a warning that it may not read the way it looks |
| Not valid encoded text | Empty (null), with the reason |
| Value longer than 32,767 characters | Empty (null): too long |
| Value that would take the report past 1,000,000 encoded characters | Empty (null): report limit reached |

None of these cases removes the finding, changes the exit code or marks the analysis incomplete.

Before relying on or sharing decoded text:

- It does not prove the command ran, or that it is all that ran.
- It can contain passwords or other secrets. Nothing is redacted, so review reports before sharing them.
- Do not paste it into PowerShell.
- Antivirus software may flag a report that contains a readable script. The saved snapshot keeps the original evidence.

## ATT&CK tags and next steps

A tag means the matched pattern is associated with that technique. It never means the attack happened. Tags come from [MITRE ATT&CK](https://attack.mitre.org/) v20.2 and do not change what a rule matches or its severity.

| Rule | ATT&CK tag | What to check next |
|---|---|---|
| IRS-P001 | T1027.010 Command Obfuscation | 1. Read the decoded command and note any URLs, files or accounts. 2. Check the parent process and user. 3. Ask the owner whether a management tool or script runs it. |
| IRS-P002 | T1564.003 Hidden Window | 1. Read the full command line, and the decoded text under IRS-P001 if present. 2. Check what started it. 3. Look for a matching scheduled task or logon script. |
| IRS-P003 | T1059.001 PowerShell | 1. Ask the user which document was open and where it came from. 2. Read the PowerShell command line. 3. Review its child processes and connections. |
| IRS-P004 | T1059.003 Windows Command Shell | 1. Ask which document or add-in was in use. 2. Read the cmd command line. 3. Review what cmd started. |
| IRS-P005 | T1059 Command and Scripting Interpreter | 1. Ask which document was open. 2. Find the script path in the command line. 3. Review the script as text without running it. |
| IRS-P006 | none | 1. Check whether an install or update was running. 2. Check the file's signature and creation time. 3. Identify what started it. |
| IRS-P007 | none | 1. Identify the application and whether the user installed it. 2. Check the file's signature. 3. Look for a startup entry pointing to it. |
| IRS-P008 | T1105 Ingress Tool Transfer | 1. Check the source address against approved sites without opening it. 2. Locate the output file and record its hash. 3. Identify who ran the command. |
| IRS-P009 | T1218.011 Rundll32 | 1. Preserve the full command line. 2. Check the parent process. 3. Review connections and child processes. |
| IRS-P010 | T1218.010 Regsvr32 | 1. Record the remote address without opening it. 2. Check the parent process and user. 3. Search proxy or DNS logs for it. |
| IRS-R001 | T1547.001 Registry Run Keys / Startup Folder | 1. Confirm the program with the account owner. 2. Check the target's signature and creation time. 3. Check whether it is running now. |
| IRS-R002 | T1053.005 Scheduled Task | 1. Review the task's author, triggers and account. 2. Inspect the target file. 3. Check task history for past runs. |
| IRS-R003 | T1543.003 Windows Service | 1. Identify the product that installed it. 2. Check the file's signature and folder permissions. 3. Review the service account and start type. |
| IRS-F001 | none | 1. Take the PC off the network. 2. Keep the file and do not open it. 3. Check where the list came from. |
| IRS-D001 | none | 1. Open Windows Security and review Protection history. 2. If Defender is also set to allow this malware, undo that first, see IRS-D003. While it is allowed, a scan may not remove it. 3. Run a full scan or a Microsoft Defender Offline scan. 4. Check whether the listed files still exist. Do not open them. |
| IRS-D002 | none | 1. Find out how it arrived, for example a download, an email or a USB drive. 2. Check whether the same malware was detected more than once. 3. Review the startup entries for anything it left behind. |
| IRS-D003 | none | 1. Find out who allowed it and why. Event 5007 in the Defender event log shows when the setting changed. If there is no such event, check whether a policy sets it. 2. If nobody meant to allow it, undo the setting and run a full scan. 3. Check whether the malware is on this PC, even if the scan finds nothing. Do not open it. 4. If only an ID is shown, look up its name in PowerShell with Get-MpThreatCatalog -ThreatID and that number. |

IRS-P006 and IRS-P007 have no tag because a folder location alone does not show a technique. IRS-F001 has none because a hash identifies a file, not what it did. IRS-D001 and IRS-D002 have none because Defender's records name the malware, not the technique. IRS-D003 has none because threats are also allowed on purpose. IRS-P005 uses the parent technique because the rule does not check which script language ran.

ATT&CK is a registered trademark of The MITRE Corporation, used under the [ATT&CK terms of use](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/):

> The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for research, development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy.

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

## Evidence, identity, and completeness

Finding IDs use UUIDv5 with the snapshot UUID as namespace and the rule ID plus sorted matched artifact UUIDs as the name. Reordering evidence does not create new finding identities. Findings sort by severity (highest first), rule ID, then finding ID. Several actions matching one task retain their distinct evidence in the same finding. Related findings never increase one another's severity.

A rule failure produces an `AnalysisIssue` and `complete=false`; successful rules retain their findings. Collection failures stay in `snapshot.collector_runs`. An analysis can be complete while its evidence collection is partial. Missing fields and unsupported syntax limit the rules' ability to match; the original evidence and coverage records remain in the JSON report.

No findings means no supported predicate matched the available evidence. It does not mean the host is clean, the inventory is complete, or a command was harmless. Initial rules do not assign critical severity. ATT&CK tags do not affect any predicate or severity.

## Fixture walkthrough and tests

`samples/review.snapshot.json` produces thirteen findings, one for each process and persistence rule. `samples/partial.snapshot.json` produces eleven because its PowerShell command line is unavailable; the corresponding two host-option rules cannot match. `samples/benign.snapshot.json` produces none. `samples/malware.snapshot.json` produces one finding for each Defender rule, and one for IRS-F001 with `--hash-list samples/known-malware-list.txt`. All fixtures are invented, and no fixture string is executed.

From the repository after installation:

```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_process_rules.py tests/test_persistence_rules.py tests/test_engine.py tests/test_sample_analysis.py -q
.\.venv\Scripts\irsnapshot.exe analyze samples/review.snapshot.json --output analysis.json
```
