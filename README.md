# IRSnapshot

IRSnapshot is a Python command-line tool that collects a Windows triage snapshot and turns it into findings an analyst can trace back to the captured evidence.

![A finding in the HTML report: an encoded PowerShell command with its ATT&CK technique, three recommended actions, and the decoded text](docs/images/decoded-command.png)

*One of the 13 findings in the sample report. The data is invented.*

- Collects nine sources: system details, processes, network connections, users, services, scheduled tasks, persistence, Microsoft Defender's records and program files. A source it could not read is marked as such, so it doesn't pass for an empty one.
- Seventeen fixed rules show the original evidence behind each finding and what to check next. Findings are tagged with MITRE ATT&CK techniques where one fits (11 of 17 rules).
- Compares the programs that run or start by themselves with a list of known-malware SHA-256 values that you supply. IRSnapshot looks up nothing online and uploads nothing.
- Shows what Microsoft Defender already detected, what it did not confirm as removed, and which threats it is set to allow.
- For running processes, the text behind PowerShell's `-EncodedCommand` is decoded for reading. It is never run.
- The snapshot is saved before analysis, so it can be analyzed later or on another machine. Reports come as console, JSON and HTML, and the HTML has no scripts or external assets.

## Try it

The sample snapshots are invented data, so no Windows machine is needed. You need Git and Python 3.12 or newer; if yours is newer, change `3.12` in the commands. IRSnapshot has been run on macOS and Windows, not on Linux.

macOS or Linux:

```bash
git clone https://github.com/christophervalle85/IRSnapshot.git
cd IRSnapshot
python3.12 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/irsnapshot report samples/review.snapshot.json --output review.html
```

Windows PowerShell:

```powershell
git clone https://github.com/christophervalle85/IRSnapshot.git
cd IRSnapshot
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\irsnapshot.exe report samples/review.snapshot.json --output review.html
```

Open `review.html` in a browser to see 13 findings. Use `analyze` in place of `report ... --output review.html` to print them in the terminal. `samples/benign.snapshot.json` gives no findings. `samples/partial.snapshot.json` gives 11 and exits with code 3 because its collection was incomplete.

To see the malware checks, use the malware sample with its list. The malware names and hashes in both files are invented.

macOS or Linux:

```bash
.venv/bin/irsnapshot report samples/malware.snapshot.json --hash-list samples/known-malware-list.txt --output malware.html
```

Windows PowerShell:

```powershell
.\.venv\Scripts\irsnapshot.exe report samples/malware.snapshot.json --hash-list samples/known-malware-list.txt --output malware.html
```

`malware.html` has four findings: a file on the list, a detection that Defender did not confirm as removed, a threat that Defender is set to allow, and one that it removed.

![A finding in the HTML report: a file that matches the supplied malware list, with three recommended actions, its path, SHA-256 and size, and the process and Run key that use it](docs/images/known-malware-match.png)

*The known-malware match in the malware sample. The file and its hash are invented.*

## Limits

- IRSnapshot is a triage tool, not an EDR, antivirus or background agent. A finding is a reason to look, not a malware verdict, and no findings does not mean a host is clean.
- The malware checks only know what your list and Defender know. A changed copy of a file has another SHA-256, so no match does not mean a file is safe. DLLs, drivers, the memory of running programs and other accounts' startup entries are not checked.
- Collection targets Windows 10/11 x64 with 64-bit Python and Windows PowerShell 5.1. The recorded Windows runs are on Windows Server 2025 x64 with administrator rights. The [testing record](docs/testing.md) has the results. Windows 10/11 x64 desktop sessions and ordinary-user behavior have not been verified, and neither has a complete run on a PC with a real Defender detection.
- Real snapshots and reports can contain usernames, paths, addresses, command lines and startup commands. Decoded PowerShell can contain passwords. Review them before sharing.
- Samples check that the rules behave as written. They do not measure detection accuracy.

See [known limitations](docs/limitations.md) and the [verification record](docs/testing.md).

## Run it on Windows

Install 64-bit Python 3.12 or newer, then install IRSnapshot with the Windows steps above. You don't need to activate the environment.

```powershell
.\.venv\Scripts\irsnapshot.exe run --output investigation/
$LASTEXITCODE
```

`run` collects once and writes `snapshot.json`, `analysis.json`, `report.html` and `irsnapshot.log` to a new or empty folder. The snapshot is saved before analysis, so a later failure keeps the evidence. Run it from an administrator window if you can. Without those rights, the report says so and does not count as complete. If that window uses another account, the startup entries of that account are read instead of yours.

Add `--hash-list FILE` to compare program files with your own list, a text file with one SHA-256 per line; [the report guide](docs/reporting.md#compare-files-with-a-known-malware-list) says where to get one. Program files are read, never run, but reading them can make antivirus software remove a file or upload it, so a warning is printed first. `--skip-file-check` leaves that step out and gives exit code 3.

To do the steps separately:

```powershell
.\.venv\Scripts\irsnapshot.exe collect --output snapshot.json
.\.venv\Scripts\irsnapshot.exe analyze snapshot.json --output analysis.json
.\.venv\Scripts\irsnapshot.exe report snapshot.json --output report.html
```

Collection is read-only and never asks for elevation. It reads the machine-wide Run keys and shared Startup folder, plus those of the account running it. Other accounts' entries are not read. Existing files are not replaced unless you pass `--overwrite`.

| Exit | Meaning |
|---|---|
| `0` | Finished, and no source or analysis step failed. The report says if some checks were not run. Findings alone do not fail the command |
| `1` | I/O, unsupported live platform or fatal runtime failure |
| `2` | Invalid arguments, unsupported schema, invalid snapshot or unusable known-malware list |
| `3` | Output written, but collection or analysis was incomplete, or the file check was skipped |
| `130` | Interrupted |

## Download

The latest release is [v1.1.0](https://github.com/christophervalle85/IRSnapshot/releases/tag/v1.1.0): a wheel, a source archive and a sample-report demo. Verify downloads with the supplied `SHA256SUMS.txt`. It does not have the malware checks or the current report layout; for those, install from the repository as shown above.

To install the downloaded wheel with Python 3.12 or newer:

```powershell
py -3.12 -m pip install .\irsnapshot-1.1.0-py3-none-any.whl
irsnapshot --version
```

The wheel contains the application and HTML template. The source archive also has tests, documentation, examples and synthetic snapshots. Neither contains real endpoint captures.

You can also browse the [sample reports](portfolio-demo/README.md) or download the [demo ZIP](portfolio-demo.zip), both generated with 1.2.0. The HTML files open without installing Python.

## Development

Runtime dependencies are Typer, Rich, Pydantic, psutil and Jinja2. Tests use pytest and synthetic data.

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m pytest -q
```

On macOS or Linux, use `.venv/bin/python`. More commands are in [testing](docs/testing.md). Follow-up work is tracked in [repository issues](https://github.com/christophervalle85/IRSnapshot/issues).

## Documentation

- [Rules, ATT&CK tags and decoded commands](docs/rules.md)
- [Reports, investigation folders and recovery](docs/reporting.md)
- [Windows collection sources](docs/collection.md)
- [Operational and interpretation limits](docs/limitations.md)
- [Data model and storage API](docs/data-model.md) and the [snapshot JSON Schema](docs/snapshot.schema.json)
- [Interpretation API and example script](docs/interpretation.md)
- [Architecture](docs/architecture.md)
- [Verification record](docs/testing.md) and [release checks](docs/release-validation.md)
- [Project walkthrough and design decisions](docs/portfolio.md)
- [Sample data](samples/README.md)

## License

[MIT](LICENSE)
