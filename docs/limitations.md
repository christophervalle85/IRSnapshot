# Interpretation and operational limits

IRSnapshot implements local Windows evidence collection, offline analysis, standalone HTML reports, and investigation orchestration. It is a point-in-time triage tool, not an EDR, antivirus, continuous monitor, remediation tool, or forensic acquisition system. Windows collectors have fixture tests and passing hosted Windows Server live validation; Windows 10/11 x64 ordinary/elevated desktop validation is deferred and is not part of the verified environment for any version so far. Validation of 1.2.0 is pending.

## Snapshot scope

A snapshot covers a collection interval rather than one atomic instant. It cannot reconstruct exited processes, historical network ownership, past connections, deleted persistence, or events that were never captured. A missing parent or owner is retained as unresolved. PID matches are associations, not verified historical identity.

All nine collector records describe declared scope and failures. Successful collection means that scope was queried; it cannot promise visibility into every endpoint behavior. Failed/skipped sources are distinct from successfully empty sources. A denied field stays null and carries its collection issue. An analysis can finish successfully using incomplete evidence; the CLI still returns 3 when collection was partial, failed, or skipped.

Live collection targets Windows 10/11 x64 with 64-bit Python and Windows PowerShell 5.1. Current-user registry and Startup scope follow the collecting identity. Other users' offline hives, recursive domain membership, historical events, and packet capture are outside the collection scope. [Collection details](collection.md) describe the individual sources and their limitations.

## File fingerprints

A SHA-256 is recorded for the file at a path during collection. The program in memory can come from an earlier version of that file. A recorded SHA-256 is not a check of the publisher, and the reports do not judge any file by it. When a launcher such as `rundll32.exe` or `powershell.exe` was read, what it ran was not.

DLLs, drivers, scripts started by running processes, files on network drives and files stored only online are not read. A file that changes during collection may not always be detected. Links are refused when found, but the path can still change between that check and opening the file. [Collection](collection.md#file-fingerprints) lists the limits and the reasons.

## Known-malware list

A match means that the file has a SHA-256 on the list that was supplied. It is only as reliable as that list. No match says nothing about whether a file is safe: a changed copy has another SHA-256, and only files that were read are compared. The report records which list was used. The list's folder is left out of that record, but `run` can capture its own command line, which contains the path as it was typed.

## Microsoft Defender's records

The reports repeat what Defender recorded. They do not check it, and IRSnapshot does not scan anything itself. Defender's history can be incomplete: old records are deleted, and malware it did not recognize has none. An empty history is not proof that the PC is safe, and neither is a detection recorded as removed. Someone with administrator rights can change what Defender reports.

A detection counts as removed only when Defender reports it as cleaned, quarantined or deleted, the action succeeded, nothing more is needed and the threat is not active. Any other value, including a missing one, is reported as not confirmed as removed, so a blocked download is reported there too. When several records name the same threat and the same files, the newest one decides. Records of an allowed or restored file are an exception. IRSnapshot always reports them as not confirmed as removed, even if Defender removed the file again later. In the test on Windows 11, a file restored with Defender's command-line tool got status 7, which Microsoft does not document, and its record kept the time from before the restore.

IRS-D003 lists the threats that Defender is set to allow when the snapshot is taken. It does not show what was allowed before, or whether an allowed file is on the PC. Defender's exclusions and its other settings are not read, so a report without IRS-D003 does not mean that Defender checks everything.

Records of other antivirus products are not read. When Defender is turned off or not installed, or runs as a backup to another product, check the records of that product.

## Matching limits

Rules are a transparent fixed set of heuristics with both false positives and false negatives. Legitimate installers, updaters, Office integrations, administrative scripts, and per-user applications can match. Conversely, an unsupported command form or absent field may hide a relevant behavior from these predicates. A zero-finding report is not a clean-host attestation.

Executable basenames do not prove file identity or publisher. The parser does not implement every PowerShell/Windows grammar variant, recursively inspect nested shells, deobfuscate scripts, evaluate inline code, or resolve commands through PATH. Persistence interpretation only supports the explicit forms documented in the [rule reference](rules.md).

Directory categories come from Windows lexical rules and captured path context. They do not measure ACLs, prove writability, establish trusted directories, authenticate binaries, or resolve aliases, links, junctions, or 8.3 names. Owner-specific environment values need an explicit SID; a username or task principal string does not establish one. Bounded variable expansion returns unresolved results when input exceeds its budgets.

The factual timeline uses captured boot, process-start, and session-logon times, plus labelled collection boundaries. Observation timestamps are not substitutes for missing event times. A scheduled trigger is a planned boundary, not proof that its action ran.

## Encoded commands

IRS-P001 decodes `-EncodedCommand` values from running processes only. Encoded values in Run keys, scheduled tasks and services, `-EncodedArguments` values and nested encodings are not decoded. A value over 32,767 characters is not decoded, and neither is one that would take the report past 1,000,000 encoded characters.

Decoded text is never run. It does not prove the command executed, and it can contain passwords. Review it before sharing and do not paste it into PowerShell. Antivirus software may flag a report that contains a readable script. See [decoded encoded commands](rules.md#decoded-encoded-commands).

## Text that is not valid Unicode

During collection, invalid characters are replaced with U+FFFD and the source is marked partial with an `invalid_data` issue, so the snapshot can still be saved. The saved text therefore can differ from what Windows returned. A snapshot file that contains invalid Unicode is rejected with exit 2.

## Local files and output

Analysis and offline reporting perform no network requests or endpoint queries and never execute captured commands. Console evidence is rendered as literal text with control characters visible. HTML escapes source evidence, has no scripts or external assets, and never turns artifact strings into active links. JSON and HTML retain evidence including command lines, usernames, addresses, and collection errors; those fields may contain sensitive information in real snapshots. Defender's records can add command lines and web addresses. Review the actual content before sharing a report.

The JSON report is a separate envelope containing `snapshot` and `analysis`; it is not itself a snapshot input to `analyze`. The output destination cannot alias the input snapshot, even when overwrite is requested. Other existing reports are preserved unless `--overwrite` is supplied. Atomic publication requires filesystem support: new-file no-clobber publication uses a hard link, and replacement uses an atomic rename. This is not chain-of-custody tooling or a power-loss durability guarantee.

The investigation folder is not a transactional database. Each evidence/report file is published atomically, but the complete set is not a single atomic operation. A failed downstream stage can leave a saved snapshot and log without a complete report. Under explicit overwrite, old derived reports are removed after the new snapshot is published and before analysis. If that cleanup itself fails, the run stops; earlier reports may remain, so check snapshot IDs before using outputs from a failed folder. The local log is written incrementally after its initial publication. Use a separate folder per investigation when retaining prior output matters; see [recovery behavior](reporting.md).

Snapshot input is bounded at 64 MiB. JSON and HTML investigation-report output are bounded at 128 MiB each; oversized reports fail before publication. This limit accommodates derived evidence while keeping output behavior explicit. Very large trees or findings can still produce substantial output and use memory before the output-size check. There is no streaming analysis or performance guarantee for every endpoint size.

## Verification scope

Portable tests and clean-install checks passed on macOS and hosted Windows Server 2025 x64. The Windows runs exercise native file publication, installed command entry points and real collection in an administrator context. They do not establish every desktop permission, filesystem or endpoint configuration. No captured fixture command is executed on any platform. The [verification record](testing.md) reports actual versions, results and collection limitations.

The recorded Windows Server workflow passed in an administrator context. Windows 10/11 desktop permissions, ordinary-user behavior, and ARM64 Windows collection are not verified. During development, Defender's records were also read on one Windows 11 ARM64 installation with test detections, by running only that part of the collection. No complete run was made on a PC with a Defender detection. This release does not extend the supported collection architecture to ARM64. See [release verification](release-validation.md) for exact execution scope; ongoing follow-ups are tracked in [repository issues](https://github.com/christophervalle85/IRSnapshot/issues).

Hosted captures encountered process-access denials and occasional 30-second PowerShell query timeouts, including scheduled-task enumeration. Such sources remain partial or failed with explicit issues; dependent persistence coverage is also reduced. A successful investigation means the available evidence was preserved and analyzed, not that every source was readable. Native regression work also identified and corrected LocalAccounts module discovery for versioned Windows installations.
