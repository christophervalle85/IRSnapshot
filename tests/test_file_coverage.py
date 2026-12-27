"""File evidence from the model through storage, analysis, wording and commands."""
from dataclasses import replace
import json
from pathlib import Path
import re
from typing import get_args
from uuid import UUID

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from defender_data import add_defender
from irsnapshot.analyzers.engine import analyze_snapshot
from irsnapshot.cli import app
from irsnapshot.models import (INCOMPLETE_FILE_REASONS, AnalysisIssue, FileArtifact, FileCheckSummary,
                               FileReason, InvestigationReport, SystemSnapshot, summarize_files)
from irsnapshot.reporting.coverage import (FILE_CHECK_WARNING, LAUNCHER_NOTE, REASON_TEXT, coverage_text,
                                           launcher_note, malware_list_text, report_outcome)
from irsnapshot.storage import SnapshotValidationError, load_snapshot, write_snapshot

ROOT = Path(__file__).resolve().parents[1]
REASONS = get_args(FileReason)
runner = CliRunner()


def file_record(number, sources, **fields):
    base = dict(artifact_id=str(UUID(int=number)), observed_at='2026-09-17T14:05:10Z', source_artifact_ids=sources,
                state='read', path=f'C:\\{number}.exe', size=1, sha256='ab' * 32)
    base.update(fields)
    return base


def not_read(number, sources, reason, **fields):
    return file_record(number, sources, state='not_read', reason=reason, size=None, sha256=None, path=None, **fields)


@pytest.fixture
def data(snapshot_data):
    """The benign sample as schema 1.1, with every source covered by one read file."""
    sources = [item['artifact_id'] for name in ('processes', 'persistence') for item in snapshot_data[name]]
    return with_files(snapshot_data, [file_record(9001, sources)])


def with_files(data, files, status='ok', issues=()):
    end = data['finished_at']
    data = {**data, 'schema_version': '1.1', 'files': [{**item, 'observed_at': end} for item in files]}
    data['collector_runs'] = [run for run in data['collector_runs'] if run['collector'] != 'files'] + [{
        'collector': 'files', 'status': status, 'started_at': end, 'finished_at': end, 'item_count': len(files),
        'scope': ['fixture'], 'issues': [{'collector': 'files', 'category': 'unavailable', 'message': text,
                                          'observed_at': end} for text in issues]}]
    return data if 'defender' in data else add_defender(data)


def sources_of(data):
    return [item['artifact_id'] for name in ('processes', 'persistence') for item in data[name]]


def report_for(data, malware_list=None):
    snapshot = SystemSnapshot.model_validate(data)
    return InvestigationReport(snapshot=snapshot, analysis=analyze_snapshot(snapshot, malware_list=malware_list))


@pytest.mark.parametrize('change', [
    dict(state=None), dict(sha256=None), dict(size=None), dict(path=None), dict(path=''), dict(reason='in_use'),
    dict(sha256='AB' * 32), dict(sha256='ab' * 31), dict(sha256='ab' * 32 + '\n'), dict(size=-1),
    dict(source_artifact_ids=[]), dict(source_artifact_ids=[str(UUID(int=5))] * 2), dict(opened_path='c:\\1.EXE'),
    dict(state='not_read'), dict(state='not_read', reason='in_use'), dict(state='not_read', sha256=None),
    dict(state='not_read', sha256=None, reason='clean'), dict(state='not_read', sha256=None, reason='link', path=None, opened_path='C:\\x'),
])
def test_file_record_rejects_a_dishonest_reading(change):
    valid = file_record(1, [str(UUID(int=5))])
    FileArtifact.model_validate(valid)
    with pytest.raises(ValidationError):
        FileArtifact.model_validate({**valid, **change})


def test_file_record_requires_a_state():
    record = file_record(1, [str(UUID(int=5))])
    del record['state']
    with pytest.raises(ValidationError):
        FileArtifact.model_validate(record)


def test_schema_1_1_round_trips_with_files(data, tmp_path):
    snapshot = SystemSnapshot.model_validate(data)
    write_snapshot(snapshot, tmp_path / 'snapshot.json')
    assert load_snapshot(tmp_path / 'snapshot.json') == snapshot
    assert snapshot.files[0].artifact_id in {item.artifact_id for item in snapshot.artifacts()}


def test_schema_1_0_is_saved_without_a_files_field(snapshot_data, tmp_path):
    snapshot = SystemSnapshot.model_validate(snapshot_data)
    write_snapshot(snapshot, tmp_path / 'snapshot.json')
    saved = json.loads((tmp_path / 'snapshot.json').read_text())
    assert 'files' not in saved and saved['schema_version'] == '1.0'
    assert load_snapshot(tmp_path / 'snapshot.json') == snapshot


def test_each_schema_requires_its_own_file_evidence(data, snapshot_data):
    for broken in ({**data, 'files': None}, {**data, 'schema_version': '1.0'}, {**snapshot_data, 'schema_version': '1.1'},
                   {**snapshot_data, 'files': []}, {**data, 'collector_runs': data['collector_runs'][:-1]},
                   {**snapshot_data, 'collector_runs': data['collector_runs']}):
        with pytest.raises(ValidationError):
            SystemSnapshot.model_validate(broken)


def test_unsupported_schema_message_names_both_versions(data, tmp_path):
    (tmp_path / 'x.json').write_text(json.dumps({**data, 'schema_version': '1.2'}))
    with pytest.raises(SnapshotValidationError, match="'1.0' or '1.1'"):
        load_snapshot(tmp_path / 'x.json')


def test_file_sources_must_be_collected_processes_or_startup_entries(data):
    for source in (str(UUID(int=77777)), data['services'][0]['artifact_id']):
        with pytest.raises(ValidationError):
            SystemSnapshot.model_validate(with_files(data, [file_record(9001, [source])]))


@pytest.mark.parametrize('reason', REASONS)
def test_an_ok_file_check_has_no_reason_that_leaves_it_incomplete(data, reason):
    documented = {'no_path', 'com_task', 'service_dll', 'no_full_path', 'unclear_command', 'unsupported_path',
                  'not_local', 'link', 'cloud_only', 'not_a_file', 'not_found'}
    records = [not_read(9001, sources_of(data)[:1], reason)]
    SystemSnapshot.model_validate(with_files(data, records, 'partial', ['x']))
    if reason in documented:
        SystemSnapshot.model_validate(with_files(data, records))
    else:
        with pytest.raises(ValidationError, match='leave it incomplete'):
            SystemSnapshot.model_validate(with_files(data, records))


def test_two_records_cannot_show_the_same_path(data):
    source = sources_of(data)[:1]
    records = [file_record(9001, source, path='C:\\A.exe'), file_record(9002, source, path='c:\\a.EXE')]
    with pytest.raises(ValidationError):
        SystemSnapshot.model_validate(with_files(data, records))
    SystemSnapshot.model_validate(with_files(data, [not_read(9001, source, 'link'), not_read(9002, source, 'link')]))


def test_published_schema_matches_the_models():
    published = json.loads((ROOT / 'docs/snapshot.schema.json').read_text(encoding='utf-8'))
    assert published.pop('$schema') and published.pop('description')
    assert published == SystemSnapshot.model_json_schema()


def test_summary_counts_reasons_and_uncovered_sources(data):
    sources = sources_of(data)
    snapshot = SystemSnapshot.model_validate(with_files(data, [
        file_record(9001, sources[:1]), not_read(9002, sources[:1], 'com_task'), not_read(9003, sources[:1], 'com_task'),
        not_read(9004, sources[:1], 'access_denied')], 'partial', ['x']))
    assert summarize_files(snapshot) == FileCheckSummary(
        state='checked', read=1, not_read=3, reasons={'com_task': 2, 'access_denied': 1}, sources_not_reached=len(sources) - 1)


@pytest.mark.parametrize('status,state', [('skipped', 'skipped'), ('failed', 'failed')])
def test_summary_of_a_run_without_files(data, status, state):
    snapshot = SystemSnapshot.model_validate(with_files(data, [], status, ['not available']))
    assert summarize_files(snapshot) == FileCheckSummary(state=state)


@pytest.mark.parametrize('fields', [
    dict(state='checked', not_read=1), dict(state='checked', not_read=1, reasons={'link': 2}),
    dict(state='checked', reasons={'link': 0}), dict(state='skipped', read=1), dict(state='failed', sources_not_reached=1),
    dict(state='not_captured', not_read=1, reasons={'link': 1}), dict(state='checked', not_read=1, reasons={'clean': 1}),
])
def test_summary_rejects_inconsistent_counts(fields):
    with pytest.raises(ValidationError):
        FileCheckSummary(**fields)


def test_analysis_schema_versions_and_file_summary_agree(data):
    report = report_for(data).model_dump(mode='json')
    assert report['analysis']['schema_version'] == '1.2'
    InvestigationReport.model_validate(report)
    for version in ('1.0', '1.1'):
        analysis = {**report['analysis'], 'schema_version': version}
        del analysis['file_check'], analysis['malware_list'], analysis['defender_check']
        with pytest.raises(ValidationError, match='requires a file check summary'):
            InvestigationReport.model_validate({**report, 'analysis': analysis})
    for change in (dict(file_check=None), dict(schema_version='1.1'), dict(file_check={'state': 'not_captured'}),
                   dict(file_check={'state': 'checked', 'read': 2}), dict(file_check={'state': 'skipped'})):
        with pytest.raises(ValidationError):
            InvestigationReport.model_validate({**report, 'analysis': {**report['analysis'], **change}})


def test_file_summary_must_match_the_run_and_the_reasons(data):
    data['files'][0].update(state='not_read', reason='not_found', sha256=None, size=None, opened_path=None)
    report = report_for(data).model_dump(mode='json')
    summary = report['analysis']['file_check']
    assert summary['reasons'] == {'not_found': 1}
    other = {**summary, 'reasons': {'link': 1}}
    for changed in (other, {**summary, 'sources_not_reached': summary['sources_not_reached'] + 1}):
        with pytest.raises(ValidationError, match='must match the snapshot'):
            InvestigationReport.model_validate({**report, 'analysis': {**report['analysis'], 'file_check': changed}})
    run = next(run for run in report['snapshot']['collector_runs'] if run['collector'] == 'files')
    run.update(status='skipped', item_count=0, issues=[
        {'collector': 'files', 'category': 'unavailable', 'message': 'x', 'observed_at': run['finished_at']}])
    report['snapshot']['files'] = []
    report['analysis']['file_check'] = {'state': 'checked'}
    with pytest.raises(ValidationError, match='must match the snapshot'):
        InvestigationReport.model_validate(report)


@pytest.mark.parametrize('version', ['1.0', '1.1'])
def test_older_analysis_reports_still_validate_and_stay_without_a_summary(snapshot_data, version):
    report = report_for(snapshot_data).model_dump(mode='json')
    report['analysis']['schema_version'] = version
    del report['analysis']['file_check'], report['analysis']['malware_list'], report['analysis']['defender_check']
    loaded = InvestigationReport.model_validate_json(json.dumps(report))
    assert loaded.model_dump(mode='json') == report
    assert coverage_text(loaded.analysis.file_check) == 'Files: this snapshot was made before file checks existed.'
    assert malware_list_text(loaded.analysis) == 'Known-malware list: this analysis was made before the check existed.'
    assert report_outcome(loaded) == 'limited'


@pytest.mark.parametrize('summary,expected', [
    (dict(state='checked', read=214, not_read=9, reasons={'time_limit': 1, 'access_denied': 2, 'com_task': 6}),
     'Files: 214 read, 9 not read (6 COM tasks, 2 access denied, 1 time limit).'),
    (dict(state='checked', read=1), 'Files: 1 read, 0 not read.'),
    (dict(state='checked', read=1, sources_not_reached=12), 'Files: 1 read, 0 not read. 12 processes or startup entries not reached.'),
    (dict(state='checked', read=1, sources_not_reached=1), 'Files: 1 read, 0 not read. 1 process or startup entry not reached.'),
    (dict(state='skipped'), 'Files: not checked, skipped by request.'),
    (dict(state='failed'), 'Files: could not be checked.'),
    (dict(state='not_captured'), 'Files: this snapshot was made before file checks existed.'),
])
def test_coverage_line(summary, expected):
    assert coverage_text(FileCheckSummary(**summary)) == expected


COUNTED = {
    'no_path': '1 process without a path', 'com_task': '1 COM task', 'service_dll': '1 service DLL',
    'no_full_path': '1 without a full path', 'unclear_command': '1 unclear command', 'unsupported_path': '1 unsupported path',
    'not_local': '1 not on a local drive', 'link': '1 link', 'cloud_only': '1 stored online only',
    'not_a_file': '1 folder or device', 'not_found': '1 not found', 'path_too_long': '1 path too long',
    'too_large': '1 too large', 'access_denied': '1 access denied', 'in_use': '1 in use', 'read_error': '1 read error',
    'blocked_by_antivirus': '1 blocked by antivirus', 'changed': '1 changed while reading', 'timed_out': '1 timed out',
    'time_limit': '1 time limit',
    'stopped': '1 stopped with Ctrl+C',
}


@pytest.mark.parametrize('reason', REASONS)
def test_every_reason_says_the_file_was_not_read(reason):
    line = coverage_text(FileCheckSummary(state='checked', not_read=1, reasons={reason: 1}))
    assert line == f'Files: 0 read, 1 not read ({COUNTED[reason]}).'
    assert REASON_TEXT[reason].startswith('Not read')
    words = line + REASON_TEXT[reason] + coverage_text(FileCheckSummary(state='checked', not_read=2, reasons={reason: 2}))
    assert not re.search(r'clean|safe|trusted|no malware|\bok\b', words, re.IGNORECASE)


def test_outcome_is_only_complete_when_every_file_was_read_and_compared(data, snapshot_data, other_list):
    def outcome(data, malware_list=other_list): return report_outcome(report_for(data, malware_list))
    sources = sources_of(data)
    assert outcome(data) == 'complete'
    assert outcome(data, None) == 'limited'
    assert outcome(data, replace(other_list, rejected=1)) == 'limited'
    assert outcome(snapshot_data) == 'limited'
    assert outcome(with_files(data, [])) == 'limited'
    assert outcome(with_files(data, [file_record(9001, sources[:1])])) == 'limited'
    for reason in REASONS:
        files = [file_record(9001, sources), not_read(9002, sources[:1], reason)]
        incomplete = reason in INCOMPLETE_FILE_REASONS
        given = with_files(data, files, *(('partial', ['x']) if incomplete else ()))
        assert outcome(given) == ('partial' if incomplete else 'limited')
    assert outcome(with_files(data, [], 'skipped', ['x'])) == 'partial'
    assert outcome(with_files(data, [file_record(9001, sources)], 'partial', ['x'])) == 'partial'
    report = report_for(data, other_list)
    report.analysis.complete = False
    report.analysis.issues = [AnalysisIssue(component='rule', message='x')]
    assert report_outcome(report) == 'partial'


@pytest.mark.parametrize('name', ['rundll32', 'regsvr32', 'mshta', 'msiexec', 'cmd', 'powershell', 'pwsh', 'wscript',
                                  'cscript', 'svchost', 'dllhost', 'taskhostw'])
def test_launcher_note(name):
    assert launcher_note(f'C:\\Windows\\{name.upper()}.EXE') == launcher_note(name) == LAUNCHER_NOTE


@pytest.mark.parametrize('path', [None, '', 'C:\\cmd\\tool.exe', 'C:\\mycmd.exe', 'C:\\cmd.exe\\', 'C:\\powershell_ise.exe'])
def test_other_files_have_no_launcher_note(path):
    assert launcher_note(path) is None


@pytest.mark.parametrize('command', ['collect', 'run'])
@pytest.mark.parametrize('skip', [False, True])
def test_warning_is_shown_before_collection_unless_files_are_skipped(data, tmp_path, monkeypatch, command, skip):
    import irsnapshot.cli as cli
    import irsnapshot.investigation as investigation
    shown, options = [], []
    snapshot = SystemSnapshot.model_validate(with_files(data, [], 'skipped', ['x']) if skip else data)
    def collect(**given):
        options.append(given)
        shown.append(list(echoed))
        return snapshot
    echoed = []
    real_echo = cli.typer.echo
    monkeypatch.setattr(cli.typer, 'echo', lambda text='', **kwargs: (echoed.append(text), real_echo(text, **kwargs)))
    monkeypatch.setattr(cli if command == 'collect' else investigation, 'collect_snapshot', collect)
    arguments = [command, '--output', str(tmp_path / 'out')] + (['--skip-file-check'] if skip else [])

    result = runner.invoke(app, arguments)

    assert result.exit_code == (3 if skip else 0), result.output
    assert options == [{'check_files': not skip, 'on_files_stopped': cli._files_stopped}]
    assert shown == [[] if skip else [FILE_CHECK_WARNING]]
    assert ('Files: not checked, skipped by request.' if skip else 'Files: 1 read, 0 not read.') in result.output
    if command == 'run':
        assert ('partial investigation' if skip else 'finished, some checks not run') in result.output


def test_offline_commands_accept_file_evidence_and_never_show_the_warning(data, tmp_path):
    source = tmp_path / 'snapshot.json'
    records = [file_record(9001, sources_of(data)), not_read(9002, sources_of(data)[:1], 'com_task')]
    write_snapshot(SystemSnapshot.model_validate(with_files(data, records)), source)
    analyzed = runner.invoke(app, ['analyze', str(source), '--output', str(tmp_path / 'a.json')])
    reported = runner.invoke(app, ['report', str(source), '--output', str(tmp_path / 'r.html')])
    assert (analyzed.exit_code, reported.exit_code) == (0, 0), analyzed.output + reported.output
    assert 'Outcome: finished, some checks not run' in reported.output
    assert 'Files: 1 read, 1 not read (1 COM task).' in reported.output
    assert FILE_CHECK_WARNING not in analyzed.output + reported.output
    saved = json.loads((tmp_path / 'a.json').read_text())
    assert saved['analysis']['file_check'] == {'state': 'checked', 'read': 1, 'not_read': 1,
                                              'reasons': {'com_task': 1}, 'sources_not_reached': 0}
    assert [record['sha256'] for record in saved['snapshot']['files']] == ['ab' * 32, None]
    assert (tmp_path / 'r.html').exists()


def test_sample_says_it_predates_file_checks(tmp_path):
    result = runner.invoke(app, ['report', str(ROOT / 'samples/benign.snapshot.json'), '--output', str(tmp_path / 'r.html')])
    assert result.exit_code == 0
    assert 'Outcome: finished, some checks not run' in result.output
    assert 'Files: this snapshot was made before file checks existed.' in result.output
