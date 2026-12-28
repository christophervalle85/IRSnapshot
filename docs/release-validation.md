# Release validation

Version `1.0.0` completed the four-command triage workflow and release packaging. Version `1.1.0` adds decoded PowerShell text, ATT&CK tags and next steps. Version `1.2.0` adds file fingerprints, comparison with a known-malware list, Microsoft Defender's records and a new report layout. Native verification covers elevated Windows Server 2025 x64. Windows 10/11 x64 desktop checks are deferred and do not block these releases. The [testing record](testing.md) contains observed results. A workflow file or a checklist alone is not evidence that a platform passed.

## Automated Windows checks

`.github/workflows/windows.yml` runs on pushes to `main`, pull requests, or manual dispatch in the repository. It uses Windows Server 2025 x64 and Python `3.12` plus `3.x`, which selects the latest stable Python 3. Each job records its resolved Python and runner context. [setup-python documents version ranges](https://github.com/actions/setup-python/blob/v6/docs/advanced-usage.md#specifying-a-python-version).

The workflow runs the portable suite, builds a wheel, installs it into a fresh environment, checks dependencies, and exercises the installed command entry points and template with synthetic samples. It then adds pytest to that environment and explicitly selects the live Windows tests using isolated Python. These cover trusted LocalAccounts discovery, snapshot round trips and all four CLI commands, JSON snapshot equality and matching HTML snapshot identifiers, partial exit codes, overwrite refusal, deterministic report replacement and investigation artifacts. The account-discovery regression requires elevation and allows 120 seconds to isolate module loading from timeouts; the real CLI uses the production limits, 30 seconds per query and 120 for Defender's detections. Other live tests read real files and check their SHA-256 and the reasons for files that cannot be read. The workflow tests require basic system/process evidence and all nine collector records, while allowing partial sources. Source-level limitations still need review before a release.

GitHub's Windows runners use administrator accounts with UAC disabled. Successful CI therefore provides hosted Server integration evidence, not ordinary-user or Windows 10/11 desktop evidence. [GitHub documents the privilege context](https://docs.github.com/en/actions/reference/runners/github-hosted-runners#administrative-privileges). Live test tracebacks, failure summaries, warnings and captured logs are suppressed in CI. Only typed collector names, statuses, counts, issue categories, elevation and exit codes are printed; the workflow uploads no endpoint snapshots, reports, or logs.

The first successful Windows run verified commit `5edb58b15088ca0d64ee94f97e0ed8178db10c7a` on Python 3.12.10 and 3.15.0, Windows Server 2025 build 26100, x64, elevated. Each job passed 562 portable cases, clean-wheel checks and the original live snapshot test. Expanded live-command results are recorded in [testing.md](testing.md).

The final corrected-source run verified `de3566d7bce357e9e153ae35f50dabf29e9a8422`: each Python version passed 562 portable cases, clean-wheel validation and all 3 live tests. LocalAccounts discovery and all four installed CLI commands passed. Six collection sources were fully available in the reported captures; process-access denials correctly produced partial process coverage and exit 3. The optional desktop checks below describe additional platform verification beyond this release scope.

A later run, on December 26, 2026, verified `8ae3c666bc56fbfcacdd81e06ee4f6a861ee6e33` on Python 3.12.10 and 3.15.3. Its application code is identical to version 1.0.0. Each job passed 563 portable cases with 1 skipped, clean-wheel validation and all 3 live tests, with the same partial process coverage and exit 3.

The version 1.1.0 run, also on December 26, 2026, verified `fecfb13ddc9a4e800c75644cb5e228ced3a09629` on the same Python versions. Each job passed 714 portable cases with 2 skipped, clean-wheel validation and all 3 live tests, with the same partial process coverage and exit 3. Results are in [testing.md](testing.md).

The version 1.2.0 run, on December 27, 2026, verified `7986847ce3bfec10c80a756e4d7ecb87c671aae6` on the same Python versions. Each job passed 1546 portable cases with 2 skipped, clean-wheel validation with all four samples and all 7 live tests, again with partial process coverage and exit 3.

## Reproduce a clean wheel check

From the source checkout with a development `.venv` installed, run in PowerShell. Stop on any failure; the checks below deliberately fail when the wheel is missing or ambiguous. A unique temporary directory keeps previous release files intact.

```powershell
$source = (Get-Location).Path
$stage = Join-Path ([IO.Path]::GetTempPath()) ("irsnapshot-release-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $stage | Out-Null
.\.venv\Scripts\python.exe -m pip wheel --no-deps --wheel-dir "$stage\wheels" .
if ($LASTEXITCODE -ne 0) { throw "Wheel build failed" }
.\.venv\Scripts\python.exe -m venv "$stage\venv"
if ($LASTEXITCODE -ne 0) { throw "Environment creation failed" }
$python = Join-Path $stage "venv\Scripts\python.exe"
$wheels = @(Get-ChildItem "$stage\wheels\irsnapshot-*.whl")
if ($wheels.Count -ne 1) { throw "Expected exactly one IRSnapshot wheel" }
$wheelPath = $wheels[0].FullName
& $python -m pip install $wheelPath
if ($LASTEXITCODE -ne 0) { throw "Wheel installation failed" }
& $python -m pip check
if ($LASTEXITCODE -ne 0) { throw "Dependency check failed" }
& $python -I "$source\scripts\verify_install.py" --samples "$source\samples"
if ($LASTEXITCODE -ne 0) { throw "Installed-package validation failed" }
```

On macOS/Linux, create an equivalent fresh virtual environment and use its `bin/python` path. The validator is portable; invoke it with `-I` to prevent the working directory or `PYTHONPATH` from shadowing the installed package. It refuses editable/source imports, verifies distribution/version/template consistency, uses a temporary working directory, and leaves samples unchanged. Keep the script with its source checkout; it is release tooling, not part of the installed application.

Expected synthetic results:

| Sample | Findings | Analyze/report exit |
|---|---:|---:|
| benign | 0 | 0 |
| review | 13 | 0 |
| partial | 11 | 3 |
| malware, with its list | 4 | 0 |

The validator also checks overwrite refusal, deterministic explicit replacement, offline HTML links, and all four investigation files with collection replaced by synthetic input. It never executes captured commands or performs live collection. Exit `3` for the partial sample is expected; the validator itself returns `0` only after every check passes.

## Optional Windows desktop verification

Use a Windows 10/11 x64 test endpoint you control, 64-bit Python 3.12 or newer, and Windows PowerShell 5.1. Run first in an ordinary PowerShell session, then repeat in a separately opened elevated session. The tool never requests elevation. Record whether elevation changes the collecting identity, because HKCU and Startup scope follow that identity.

Use a fresh wheel environment as above for the CLI walkthrough. Use a development environment for the opt-in test:

```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_windows_smoke.py -m windows_live -q
```

For each privilege context, set `$python` to the fresh wheel interpreter and choose a unique local output folder. These commands intentionally collect real endpoint data:

```powershell
$case = Join-Path $env:LOCALAPPDATA ("IRSnapshot-validation-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $case | Out-Null
& $python -I -m irsnapshot collect --output "$case\snapshot.json"
$collectExit = $LASTEXITCODE
if ($collectExit -notin @(0, 3)) { throw "Collection failed: $collectExit" }
& $python -I -m irsnapshot analyze "$case\snapshot.json" --output "$case\analysis.json"
$analyzeExit = $LASTEXITCODE
if ($analyzeExit -notin @(0, 3)) { throw "Analysis failed: $analyzeExit" }
& $python -I -m irsnapshot report "$case\snapshot.json" --output "$case\report.html"
$reportExit = $LASTEXITCODE
if ($reportExit -notin @(0, 3)) { throw "Reporting failed: $reportExit" }
& $python -I -m irsnapshot run --output "$case\investigation"
$runExit = $LASTEXITCODE
if ($runExit -notin @(0, 3)) { throw "Investigation failed: $runExit" }
@{ collect = $collectExit; analyze = $analyzeExit; report = $reportExit; run = $runExit }
```

Inspect all nine coverage rows and issues in both reports. An exit of `3` can be appropriate for denied fields, but unexplained failures or systematic missing sources are release defects to investigate, not automatic passes. Confirm the saved snapshot reloads, JSON and HTML refer to the matching snapshot, the log exists, and re-running without `--overwrite` refuses existing output without changing its bytes. The separate `run` command performs a new collection, so its snapshot ID and ambient inventory will differ from the preceding `collect`.

Record locally for every run: date, source commit, wheel version/hash, Windows edition/build, Python version/bitness, PowerShell version, actual captured elevation, whether the collecting identity changed, command exits, nine collector statuses/counts, and reviewed limitations. Share only a reviewed summary; real evidence contains identity and command data.

| Environment | Recorded coverage |
|---|---|
| Hosted Windows matrix, Python 3.12 and latest stable | Passed on Python 3.12.10 / 3.15.0 / 3.15.3; see execution record |
| Windows 10 x64, ordinary session | Deferred; ordinary/elevated desktop behavior remains unverified |
| Windows 10 x64, elevated session | Deferred; ordinary/elevated desktop behavior remains unverified |
| Windows 11 x64, ordinary session | Deferred; ordinary/elevated desktop behavior remains unverified |
| Windows 11 x64, elevated session | Deferred; ordinary/elevated desktop behavior remains unverified |

## Release artifacts

Versions `1.0.0` and `1.1.0` each ship an installable wheel, a source ZIP, and a synthetic demonstration ZIP with SHA-256 checksums. The source archive includes tests, examples, documentation, and snapshots. The wheel includes the HTML template. Real endpoint evidence is excluded.

Release verification includes the portable test suite, a fresh wheel installation, dependency integrity, isolated installed-command checks, synthetic output validation, and archive/source comparisons. Historical native Windows evidence is dated in [testing.md](testing.md); it is not relabeled as a new Windows execution when version metadata or documentation changes.

Follow-up work is tracked in [repository issues](https://github.com/christophervalle85/IRSnapshot/issues). The earlier `0.5.0` artifacts remain historical releases.
