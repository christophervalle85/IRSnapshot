"""Command-line interface for IRSnapshot."""

import os
from pathlib import Path
import sys
from typing import Annotated

import typer
from rich.console import Console

from irsnapshot.analyzers.engine import analyze_snapshot
from irsnapshot.pipeline import collect_snapshot
from irsnapshot.investigation import (RESERVED_NAMES, InvestigationError, InvestigationInterrupted,
                                      run_investigation)
from irsnapshot.malware_list import MalwareList, MalwareListError, load_malware_list
from irsnapshot.reporting.html_report import write_html_report
from irsnapshot.models import AnalysisResult, CollectionStatus, InvestigationReport, summarize_defender, summarize_files
from irsnapshot.reporting.console import render_console
from irsnapshot.reporting.coverage import (FILE_CHECK_WARNING, coverage_text, defender_result_text, defender_text,
                                           malware_list_text, report_outcome)
from irsnapshot.reporting.json_report import write_json_report
from irsnapshot.reporting.process_tree import safe_text
from irsnapshot.storage import SnapshotValidationError, load_snapshot, write_snapshot

from irsnapshot import __version__


app = typer.Typer(
    name="irsnapshot",
    help="Collect a Windows triage snapshot and turn it into findings linked to the captured evidence.",
    add_completion=False,
    invoke_without_command=True,
    no_args_is_help=False,
)


def _stdout_text(value: str) -> str:
    return safe_text(value, getattr(sys.stdout, 'encoding', None) or 'utf-8')


def _show_version(value: bool) -> None:
    if value:
        typer.echo(f"IRSnapshot {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    context: typer.Context,
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_show_version,
            is_eager=True,
            help="Show the IRSnapshot version and exit.",
        ),
    ] = False,
) -> None:
    """Show the available commands and options."""
    if context.invoked_subcommand is None and not version:
        typer.echo(context.get_help())


class _InputAliasError(ValueError):
    pass


_SkipFileCheck = Annotated[bool, typer.Option(
    '--skip-file-check', help='Do not read program files. The result is then marked as partial.')]
_HashList = Annotated[Path | None, typer.Option(
    '--hash-list', help='Compare files with a list of known-malware SHA-256 values, one per line.')]
_OUTCOMES = {'partial': 'partial investigation', 'limited': 'finished, some checks not run',
             'complete': 'complete investigation'}


def _files_stopped() -> None:
    typer.echo('Stopped reading files. Finishing with what was collected. Press Ctrl+C again to quit.', err=True)


def _guard_input(source: Path, output: Path, what: str = 'snapshot') -> None:
    # resolve also catches aliases through directory symlinks and relative paths.
    if source.resolve() == output.resolve() or (output.exists() and source.samefile(output)):
        raise _InputAliasError(f'Report output must not overwrite the input {what}, including aliases.')


def _load_list(source: Path | None, *outputs: Path | None) -> MalwareList | None:
    """Read the list before anything else, so that a bad one stops the command at once."""
    if source is None:
        return None
    try:
        loaded = load_malware_list(source)
    except KeyboardInterrupt:
        typer.echo('Interrupted while reading the known-malware list.', err=True)
        raise typer.Exit(130)
    except MalwareListError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2)
    except (OSError, MemoryError) as exc:
        typer.echo(f'The known-malware list could not be read ({type(exc).__name__}).', err=True)
        raise typer.Exit(1)
    try:
        _guard_list(source, *outputs)
    except _InputAliasError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2)
    except (OSError, RuntimeError) as exc:  # Python 3.12 reports a loop of links as RuntimeError.
        typer.echo(f'The output path could not be checked ({type(exc).__name__}).', err=True)
        raise typer.Exit(1)
    return loaded


def _guard_list(source: Path | None, *outputs: Path | None) -> None:
    for output in outputs:
        if source is not None and output is not None:
            _guard_input(source, output, 'known-malware list')


def _keep_match(analysis: AnalysisResult | None) -> None:
    """Still tell about malware when the report that would show it was not finished."""
    if analysis is not None and analysis.malware_list is not None and analysis.malware_list.files_matched:
        typer.echo(malware_list_text(analysis), err=True)
    check = analysis.defender_check if analysis is not None else None
    if check is not None and (check.not_removed or check.allowed_threats or check.allowed_levels):
        typer.echo(defender_result_text(analysis), err=True)


@app.command()
def collect(
    output: Annotated[Path, typer.Option('--output', help='Save the collected snapshot as UTF-8 JSON.')],
    overwrite: Annotated[bool, typer.Option('--overwrite', help='Replace an existing snapshot destination.')] = False,
    skip_file_check: _SkipFileCheck = False,
) -> None:
    """Collect local Windows evidence and save one validated snapshot."""
    # This early guard avoids endpoint calls for an already occupied destination.
    # write_snapshot repeats the no-clobber check atomically at publication time.
    if os.path.lexists(output):
        if not overwrite:
            typer.echo(f'Output already exists: {safe_text(str(output))}. Use --overwrite to replace it.', err=True)
            raise typer.Exit(1)
    if not skip_file_check:
        typer.echo(FILE_CHECK_WARNING, err=True)
    try:
        snapshot = collect_snapshot(check_files=not skip_file_check, on_files_stopped=_files_stopped)
        write_snapshot(snapshot, output, overwrite=overwrite)
    except KeyboardInterrupt:
        typer.echo('Collection interrupted.', err=True)
        raise typer.Exit(130)
    except Exception as exc:
        from irsnapshot.collectors.windows import UnsupportedPlatformError
        if isinstance(exc, UnsupportedPlatformError):
            typer.echo(safe_text(str(exc)), err=True)
        else:
            typer.echo(f'Collection failed ({type(exc).__name__}). Check the platform and output path.', err=True)
        raise typer.Exit(1)
    typer.echo(f'Collection {snapshot.snapshot_id} saved to {_stdout_text(str(output))}')
    system_info = snapshot.system
    username = _stdout_text(system_info.collector_username) if system_info and system_info.collector_username else 'unavailable'
    sid = _stdout_text(system_info.collector_sid) if system_info and system_info.collector_sid else 'unavailable'
    elevated = ('unavailable' if system_info is None or system_info.elevated is None
                else 'yes' if system_info.elevated else 'no')
    typer.echo(f'Collector identity: {username}; SID: {sid}; elevated: {elevated}')
    typer.echo('Coverage: ' + '; '.join(
        f'{run.collector.value} {run.status.value} '
        f'({run.item_count} item{"s" if run.item_count != 1 else ""}, '
        f'{len(run.issues)} issue{"s" if len(run.issues) != 1 else ""})'
        for run in snapshot.collector_runs))
    typer.echo(coverage_text(summarize_files(snapshot)))
    typer.echo(defender_text(summarize_defender(snapshot)))
    partial = any(run.status != CollectionStatus.OK for run in snapshot.collector_runs)
    if partial:
        typer.echo('Analyze saved snapshot to inspect issues.')
    raise typer.Exit(3 if partial else 0)


@app.command()
def analyze(
    snapshot: Annotated[Path, typer.Argument(help='Existing UTF-8 snapshot JSON to analyze offline.')],
    output: Annotated[Path | None, typer.Option('--output', help='Save the original snapshot and analysis as JSON.')] = None,
    overwrite: Annotated[bool, typer.Option('--overwrite', help='Replace an existing report destination; never the input snapshot.')] = False,
    hash_list: _HashList = None,
) -> None:
    """Analyze captured evidence and print findings, coverage, and relationships."""
    if overwrite and output is None:
        raise typer.BadParameter('--overwrite requires --output')
    malware_list = _load_list(hash_list, output)
    result = None
    try:
        original = load_snapshot(snapshot)
        if output is not None:
            _guard_input(snapshot, output)
        result = analyze_snapshot(original, malware_list=malware_list)
        report = InvestigationReport(snapshot=original, analysis=result)
        if output is not None:
            _guard_input(snapshot, output)
            _guard_list(hash_list, output)
            write_json_report(report, output, overwrite=overwrite)
        render_console(report, Console())
    except KeyboardInterrupt:
        typer.echo('Analysis interrupted.', err=True)
        _keep_match(result)
        raise typer.Exit(130)
    except (SnapshotValidationError, _InputAliasError) as exc:
        typer.echo(safe_text(str(exc)), err=True)
        _keep_match(result)
        raise typer.Exit(2)
    except Exception as exc:
        # Do not echo raw validation values or exception text from evidence.
        typer.echo(f'Analysis failed ({type(exc).__name__}). Check the input and output paths and available storage.', err=True)
        _keep_match(result)
        raise typer.Exit(1)
    partial = not result.complete or any(run.status != CollectionStatus.OK for run in original.collector_runs)
    raise typer.Exit(3 if partial else 0)


def _report_summary(report: InvestigationReport, output: Path) -> None:
    typer.echo(f'Investigation {report.snapshot.snapshot_id}; output: {_stdout_text(str(output))}')
    typer.echo('Outcome: ' + _OUTCOMES[report_outcome(report)]
               + f'; {len(report.analysis.findings)} findings; analysis '
               + ('complete' if report.analysis.complete else 'incomplete'))
    typer.echo('Coverage: ' + '; '.join(
        f'{run.collector.value} {run.status.value} ({run.item_count} items, {len(run.issues)} issues)'
        for run in report.snapshot.collector_runs))
    typer.echo(coverage_text(report.analysis.file_check))
    typer.echo(defender_result_text(report.analysis))
    typer.echo(malware_list_text(report.analysis))
    if not report.analysis.findings:
        typer.echo('No findings from supported rules and available evidence; this is not malware clearance.')


@app.command()
def report(
    snapshot: Annotated[Path, typer.Argument(help='Existing UTF-8 snapshot JSON to report offline.')],
    output: Annotated[Path, typer.Option('--output', help='Save a standalone HTML analyst report.')],
    overwrite: Annotated[bool, typer.Option('--overwrite', help='Replace an existing report; never the input snapshot.')] = False,
    hash_list: _HashList = None,
) -> None:
    """Analyze a saved snapshot and publish standalone HTML without collection."""
    malware_list = _load_list(hash_list, output)
    analysis = None
    try:
        original = load_snapshot(snapshot)
        _guard_input(snapshot, output)
        analysis = analyze_snapshot(original, malware_list=malware_list)
        result = InvestigationReport(snapshot=original, analysis=analysis)
        _guard_input(snapshot, output)
        _guard_list(hash_list, output)
        write_html_report(result, output, overwrite=overwrite)
        _report_summary(result, output)
    except KeyboardInterrupt:
        typer.echo('Report interrupted.', err=True)
        _keep_match(analysis)
        raise typer.Exit(130)
    except (SnapshotValidationError, _InputAliasError) as exc:
        typer.echo(safe_text(str(exc)), err=True)
        _keep_match(analysis)
        raise typer.Exit(2)
    except Exception as exc:
        typer.echo(f'Report failed ({type(exc).__name__}). Check the input and output paths and available storage.', err=True)
        _keep_match(analysis)
        raise typer.Exit(1)
    raise typer.Exit(3 if report_outcome(result) == 'partial' else 0)


def _show_kept(stopped: InvestigationError | InvestigationInterrupted) -> None:
    """Say what a run that did not finish has saved, and whether the list matched."""
    for label, path in (('Snapshot', stopped.snapshot_path), ('JSON report', stopped.analysis_path)):
        if path is not None:
            typer.echo(f'{label} preserved: {safe_text(str(path))}', err=True)
    _keep_match(stopped.analysis)


@app.command()
def run(
    output: Annotated[Path, typer.Option('--output', help='Save snapshot, JSON analysis, HTML report and local log in this directory.')],
    overwrite: Annotated[bool, typer.Option('--overwrite', help='Replace reserved artifacts while preserving unrelated files.')] = False,
    skip_file_check: _SkipFileCheck = False,
    hash_list: _HashList = None,
) -> None:
    """Collect local Windows evidence, preserve the snapshot and publish reports."""
    if hash_list is not None and skip_file_check:
        raise typer.BadParameter('--hash-list cannot be used with --skip-file-check: there would be nothing to compare')
    malware_list = _load_list(hash_list, *(output / name for name in RESERVED_NAMES))
    if not skip_file_check:
        typer.echo(FILE_CHECK_WARNING, err=True)
    try:
        result = run_investigation(output, overwrite=overwrite, check_files=not skip_file_check,
                                   on_files_stopped=_files_stopped, malware_list=malware_list)
        _report_summary(result, output)
    except KeyboardInterrupt as exc:
        typer.echo('Investigation interrupted.', err=True)
        if isinstance(exc, InvestigationInterrupted):
            _show_kept(exc)
        raise typer.Exit(130)
    except Exception as exc:
        from irsnapshot.collectors.windows import UnsupportedPlatformError
        cause = exc.__cause__ if isinstance(exc, InvestigationError) else exc
        if isinstance(cause, UnsupportedPlatformError):
            typer.echo('Live collection requires Windows 10/11 x64 and 64-bit Python. Use analyze or report with a saved snapshot on this host.', err=True)
        elif isinstance(exc, InvestigationError):
            typer.echo(f'Investigation failed during {exc.stage}. Check irsnapshot.log and available storage.', err=True)
        else:
            typer.echo('Investigation could not start. Use a new or empty output directory, or --overwrite; check reserved artifact names and available storage.', err=True)
        if isinstance(exc, InvestigationError):
            _show_kept(exc)
        raise typer.Exit(1)
    raise typer.Exit(3 if report_outcome(result) == 'partial' else 0)
