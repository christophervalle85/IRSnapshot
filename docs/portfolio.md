# My IRSnapshot design decisions and walkthrough

I built IRSnapshot around a saved Windows triage snapshot so I could separate collection from analysis and reporting. The implementation includes four CLI commands, nine collection categories, seventeen rules, a comparison with a known-malware list, Microsoft Defender's records, process and network correlation, and JSON/HTML reporting.

## Why I chose this design

| Decision | My reasoning |
|---|---|
| Typed evidence and explicit collection coverage | I wanted unavailable evidence to remain distinct from a successful empty result. |
| Deterministic rules and finding identifiers | I wanted each finding to be reproducible and traceable to its source artifacts. |
| Separate collection, analysis, correlation, and reporting | I kept these stages separate so saved snapshots can be analyzed offline and components can be tested independently. |
| Save the snapshot before generating reports | I save the snapshot first so a later failure leaves collected evidence available for recovery. |
| Decode `-EncodedCommand` for reading only | I wanted a flagged command to be readable without running it, so the text is shown as evidence and no rule matches on it. |
| The malware list is supplied by the user, and nothing is looked up online | I did not want evidence from a PC under investigation to leave it. The report says which list was used, or that there was none. |
| Defender's findings are repeated, not judged | IRSnapshot does not decide what is malware. It shows what Defender recorded and what its records do not confirm as removed. |
| Fixed Windows queries and escaped report content | I keep captured evidence separate from executable code and presentation markup. |
| Atomic publication and explicit overwrite protection | I preserve existing files when publication fails or a destination is already occupied. |

## Example investigation

The [demo directory](../portfolio-demo/README.md) contains ready-to-open reports and their original synthetic snapshots. After downloading or cloning the repository:

1. Open `portfolio-demo/review.html`. Inspect a finding's rule, evidence, explanation, and process context. This sample produces 13 findings, one for each process and persistence rule. The IRS-P001 finding shows the decoded text of an encoded PowerShell command.
2. Open `portfolio-demo/partial.html`. Review the 11 retained findings alongside failed collection sources. Partial coverage remains visible throughout the report.
3. Open `portfolio-demo/benign.html`. It produces no findings; that result applies only to the available evidence and implemented rules.
4. Open `portfolio-demo/malware.html`. It has four findings: a file on the supplied known-malware list, and what Microsoft Defender detected, removed or was set to allow. The names and hashes are invented.

Each HTML report has a matching analysis JSON file. The JSON retains the original snapshot, derived findings, relationships, available timeline events, and collection issues. No captured command is executed. See the [rule reference](rules.md) for matching boundaries and benign explanations.

To regenerate a report from the checkout after installation:

```powershell
.\.venv\Scripts\irsnapshot.exe report samples/review.snapshot.json --output review.html
.\.venv\Scripts\irsnapshot.exe report samples/malware.snapshot.json --hash-list samples/known-malware-list.txt --output malware.html
.\.venv\Scripts\irsnapshot.exe report samples/partial.snapshot.json --output partial.html
$LASTEXITCODE # Expected: 3 for the partial-coverage sample.
```

Use a new output path, or explicitly pass `--overwrite` to replace an existing report.

## Validation status

These results are for version 1.2.0.

| Area | Recorded result |
|---|---|
| Portable behavior | 1517 tests passed on macOS, and 31 were skipped because they need Windows PowerShell. On Windows Server, 1546 passed and 2 were skipped because they need setuptools. |
| Installed Windows commands | Clean-wheel installation and 7 live tests passed per Python version, including all four commands. |
| Native Windows environment | Elevated Windows Server 2025 x64; Python 3.12.10 and 3.15.3. |
| Synthetic reports | Benign/review/partial/malware samples produce 0/13/11/4 findings. |
| Windows 10/11 x64 desktop sessions | Ordinary and elevated desktop sessions are deferred and remain unverified. |

During 1.0.0 validation, native execution exposed a LocalAccounts module-import defect. A failing regression established the cause before correction; the final Windows matrix passed after the query switched to the trusted absolute module directory. In those reported CLI captures, system, network, users, services, scheduled tasks, and persistence succeeded. Four process-access denials remained explicitly partial.

The [verification record](testing.md) contains exact environments, source revisions, and test results. Version 1.0.0 completed the four-command workflow and its release packaging. The [release verification record](release-validation.md) distinguishes the tested Windows Server environment from deferred Windows 10/11 desktop validation. Ongoing work is tracked in [repository issues](https://github.com/christophervalle85/IRSnapshot/issues).

## Interpretation limits

Findings identify behaviors that warrant review, with possible benign explanations. Synthetic expected results verify functionality rather than detection accuracy. A PID association does not prove historical ownership, a path category does not establish filesystem permissions, and a zero-finding report does not establish that an endpoint is clean. See [limitations](limitations.md) for collection and analysis boundaries.
