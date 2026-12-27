"""Microsoft Defender's records: collecting, judging, findings, reports and commands."""
from datetime import UTC, datetime, timedelta
import io
import json
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID

from defender_data import NOTHING, REMOVED_CASES, add_defender, detection
import psutil
from pydantic import ValidationError
import pytest
from rich.console import Console
from typer.testing import CliRunner

import irsnapshot.cli as cli
import irsnapshot.investigation as investigation
import irsnapshot.pipeline as pipeline
from irsnapshot.analyzers.engine import analyze_snapshot
from irsnapshot.collectors import defender
from irsnapshot.collectors.base import CollectionContext
from irsnapshot.collectors.contracts import (AdapterIssue, DefenderDetectionsResponse, DefenderReading,
                                             DefenderStatusResponse, DetectionRecord, WindowsQuery)
from irsnapshot.collectors.windows import WindowsAdapter
from irsnapshot.collectors.windows_queries import DEFENDER_IMPORT, SCRIPTS
from irsnapshot.models import (CollectionStatus, CollectorName, DefenderCheck, DefenderDetection, DefenderStatus,
                               InvestigationReport, SystemSnapshot, defender_state, removed_detections,
                               summarize_defender)
from irsnapshot.reporting.console import render_console
from irsnapshot.reporting.coverage import defender_text, report_outcome
from irsnapshot.reporting.html_report import render_html
from irsnapshot.rules import DEFAULT_RULES
from irsnapshot.rules.defender_rules import STATUS_TEXT, status_text
from irsnapshot.severity import Severity
from irsnapshot.storage import load_snapshot, write_snapshot

NOW = datetime(2026, 9, 17, 14, 5, 10, tzinfo=UTC)
OPEN = {'status_id': 6}
runner = CliRunner()


def with_files(data, reason=None):
    """The benign sample as schema 1.1, with one file record for every source."""
    end, sources = data['finished_at'], [data[name][0]['artifact_id'] for name in ('processes', 'persistence')]
    record = dict(artifact_id=str(UUID(int=9001)), observed_at=end, source_artifact_ids=sources, state='read',
                  path='C:\\1.exe', size=1, sha256='ab' * 32)
    if reason:
        record.update(state='not_read', reason=reason, sha256=None)
    issues = [dict(collector='files', category='unavailable', message='x', observed_at=end)] if reason else []
    return {**data, 'schema_version': '1.1', 'files': [record], 'collector_runs': data['collector_runs'] + [dict(
        collector='files', status='partial' if reason else 'ok', started_at=end, finished_at=end, item_count=1,
        scope=['fixture'], issues=issues)]}


@pytest.fixture
def data(snapshot_data):
    return with_files(snapshot_data)


def report_for(data, malware_list=None):
    if data['system'] and data['system']['elevated'] is None:
        run = next(run for run in data['collector_runs'] if run['collector'] == 'system')
        run.update(status='partial', issues=[dict(collector='system', category='unavailable', message='x', field='elevated',
                                                  artifact_id=data['system']['artifact_id'], observed_at=run['finished_at'])])
    snapshot = SystemSnapshot.model_validate(data)
    return InvestigationReport(snapshot=snapshot, analysis=analyze_snapshot(snapshot, malware_list=malware_list))


def findings(report):
    return {finding.rule_id: finding for finding in report.analysis.findings if finding.rule_id.startswith('IRS-D')}


def records(*items):
    return [DefenderDetection.model_validate({**item, 'observed_at': NOW}) for item in items]


def numbers(identifiers):
    return sorted(ident.int - 8000 for ident in identifiers)


def console_text(report, width=200):
    output = io.StringIO()
    render_console(report, Console(file=output, width=width, color_system=None))
    return output.getvalue()


# Judging the records

@pytest.mark.parametrize('fields,expected', REMOVED_CASES)
def test_only_a_confirmed_removal_counts_as_removed(data, fields, expected):
    report = report_for(add_defender(data, [detection(**fields)]))
    found = findings(report)
    assert list(found) == (['IRS-D002'] if expected else ['IRS-D001'])
    assert report.analysis.defender_check.not_removed == (0 if expected else 1)


@pytest.mark.parametrize('items,removed,superseded', [
    # The newest status decides for the same threat and files, in any letter case and order.
    ([detection(1, **OPEN), detection(2, changed_at='2026-09-17T11:00:00Z')], [1, 2], [1]),
    ([detection(1), detection(2, changed_at='2026-09-17T11:00:00Z', **OPEN)], [], []),
    ([detection(1, resources=['A', 'b'], **OPEN), detection(2, resources=['B', 'a'], changed_at='2026-09-17T11:00:00Z')],
     [1, 2], [1]),
    # The same time, or no time, never hides one that was not removed.
    ([detection(1, **OPEN), detection(2)], [], []),
    ([detection(1, changed_at=None, **OPEN), detection(2, changed_at='2026-09-17T11:00:00Z')], [], []),
    ([detection(1, changed_at=None), detection(2)], [1, 2], []),
    ([detection(1, changed_at=None)], [1], []),
    # Records that cannot be compared with certainty are judged alone.
    *[([detection(1, **fields, **OPEN), detection(2, changed_at='2026-09-17T11:00:00Z', **fields)], [2], []) for fields in (
        {'resources': []}, {'resources': ['']}, {'resources': ['C:\\a\ufffd']}, {'text_shortened': True},
        {'resources_left_out': 1}, {'threat_id': None})],
    # Other files or another threat are another group.
    ([detection(1, **OPEN), detection(2, resources=['other'], changed_at='2026-09-17T11:00:00Z')], [2], []),
    ([detection(1, **OPEN), detection(2, threat_id=8, changed_at='2026-09-17T11:00:00Z')], [2], []),
])
def test_newest_certain_record_decides(items, removed, superseded):
    result = removed_detections(records(*items))
    assert [numbers(ids) for ids in result] == [removed, superseded]
    assert [numbers(ids) for ids in removed_detections(records(*reversed(items)))] == [removed, superseded]


def test_one_finding_per_malware_name_and_result(data):
    report = report_for(add_defender(data, [
        detection(1), detection(2, resources=['other'], **OPEN), detection(3, resources=['third'], status_id=5),
        detection(4, threat_id=8, resources=['fourth'], **OPEN),  # Same name under another ID.
        detection(5, threat_id=9, threat_name='Made:Up/Second'),
        detection(6, threat_id=10, threat_name=None), detection(7, threat_id=11, threat_name=None),
        detection(8, threat_id=None, threat_name=None), detection(9, threat_id=None, threat_name='')]))
    groups = sorted((item.rule_id, numbers(item.artifact_ids)) for item in report.analysis.findings)
    assert groups == [('IRS-D001', [2, 3, 4]), ('IRS-D002', [1]), ('IRS-D002', [5]), ('IRS-D002', [6]), ('IRS-D002', [7]),
                      ('IRS-D002', [8]), ('IRS-D002', [9])]
    first = report.analysis.findings[0]
    assert (first.severity, first.mitre_technique, first.pids) == (Severity.HIGH, None, [])
    assert '3 detections of this malware' in first.description and '1 allowed, 2 blocked' in first.description
    assert 'Made' not in first.description
    assert {item.severity for item in report.analysis.findings[1:]} == {Severity.LOW}
    assert {(item.field, item.value) for item in first.evidence} == {
        ('threat_name', 'Made:Up/Example'), ('status_id', 5), ('status_id', 6)}


def test_replaced_detection_is_never_silent(data):
    report = report_for(add_defender(data, [detection(1, **OPEN), detection(2, changed_at='2026-09-17T11:00:00Z')]))
    text = '1 earlier detection of the same files was not removed at that time.'
    assert text in findings(report)['IRS-D002'].description
    assert text in console_text(report).replace('\n    > ', ' ')
    assert report.analysis.defender_check.superseded == 1


@pytest.mark.parametrize('status,blocked,allowed', [(6, True, False), (5, False, True), (1, False, False)])
def test_only_the_statuses_that_occur_are_explained(data, status, blocked, allowed):
    text = findings(report_for(add_defender(data, [detection(status_id=status)])))['IRS-D001'].description
    assert ('Blocked means' in text, 'Allowed means' in text) == (blocked, allowed)


def test_documented_status_codes_have_their_own_words():
    assert set(STATUS_TEXT) == {0, 1, 2, 3, 4, 5, 6, 102, 103, 104, 105, 107}
    assert len(set(STATUS_TEXT.values())) == len(STATUS_TEXT)
    texts = [status_text(item) for item in records(detection(status_id=99), detection(status_id=None))]
    assert texts == ['status code 99', 'no status recorded']


# Defender's state

ON = dict(service='running', running_mode='Normal', service_enabled=True, antivirus_enabled=True, real_time_enabled=True)


@pytest.mark.parametrize('fields,expected', [
    ({}, 'on'), ({'running_mode': None}, 'on'), ({'running_mode': ' NORMAL '}, 'on'),
    ({'real_time_enabled': False}, 'real_time_off'),
    *[({'running_mode': mode, 'antivirus_enabled': enabled}, 'passive') for enabled in (True, False)
      for mode in ('Passive', 'Passive Mode', 'SxS Passive Mode', 'EDR Block Mode')],
    ({'running_mode': 'Not running'}, 'off'), ({'antivirus_enabled': False}, 'off'), ({'service_enabled': False}, 'off'),
    # Missing or unclear values prove nothing.
    ({'service_enabled': None}, 'unknown'), ({'antivirus_enabled': None}, 'unknown'),
    ({'real_time_enabled': None}, 'unknown'), ({'running_mode': 'Something new'}, 'unknown'),
    ({'service': None}, 'unknown'), ({'service': 'paused'}, 'on'), ({'service': 'stop_pending', **NOTHING}, 'unknown'),
    ({'service': 'stopped', **NOTHING}, 'off'), ({'service': 'not_installed', **NOTHING}, 'not_installed'),
])
def test_state_needs_proof(fields, expected):
    status = DefenderStatus(artifact_id=UUID(int=1), observed_at=NOW, history='not_read', **{**ON, **{
        key: value for key, value in fields.items() if key != 'definitions_updated_at'}})
    assert defender_state(status) == expected


def test_no_status_is_unknown():
    assert defender_state(None) == 'unknown'


# Collecting

class Windows:
    """Answers the two Defender queries and records what was asked."""

    def __init__(self, service='running', status=None, detections=()):
        self.service, self.status, self.detections = service, status, detections
        self.asked = []

    def defender_service(self):
        if isinstance(self.service, Exception):
            raise self.service
        return self.service

    def run_query(self, query, timeout_seconds=30):
        self.asked.append((query.value, timeout_seconds))
        if query == WindowsQuery.DEFENDER_STATUS:
            if isinstance(self.status, AdapterIssue):
                return DefenderStatusResponse(issues=[self.status])
            values = {**ON, 'definitions_updated_at': NOW - timedelta(days=2), **(self.status or {})}
            values.pop('service')
            return DefenderStatusResponse(items=[DefenderReading(**values)])
        items = [item for item in self.detections if not isinstance(item, AdapterIssue)]
        issues = [item for item in self.detections if isinstance(item, AdapterIssue)]
        return DefenderDetectionsResponse(items=[DetectionRecord(**item) for item in items], issues=issues)


def record(**fields):
    values = detection(**fields)
    return {key: datetime.fromisoformat(value) if key.endswith('_at') and isinstance(value, str) else value
            for key, value in values.items() if key not in ('kind', 'artifact_id')}


def problem(target, category='access_denied', message='Windows source could not be read'):
    return AdapterIssue(category=category, message=message, target=target)


def collect(windows):
    ids = iter(range(100, 1000))
    result = defender.collect(CollectionContext(clock=lambda: NOW, windows=windows, id_factory=lambda: UUID(int=next(ids))))
    from irsnapshot.models import validate_defender_records
    validate_defender_records(result.items, result.run)
    status = result.items[0]
    assert isinstance(status, DefenderStatus)
    return status, result.items[1:], result.run


FAILED = problem('defender_detections')


@pytest.mark.parametrize('windows,state,history,run_status', [
    (Windows(), 'on', 'read', 'ok'),
    (Windows(status={'real_time_enabled': False}), 'real_time_off', 'read', 'ok'),
    (Windows(status={'running_mode': 'Passive Mode'}), 'passive', 'read', 'ok'),
    # Off or missing is a normal setup. Everything else that cannot be read is a gap.
    (Windows('stopped'), 'off', 'not_read', 'ok'),
    (Windows('not_installed'), 'not_installed', 'not_read', 'ok'),
    (Windows(status={'antivirus_enabled': False}, detections=[FAILED]), 'off', 'not_read', 'ok'),
    (Windows(status={'antivirus_enabled': False}), 'off', 'read', 'ok'),
    (Windows(status={'running_mode': 'Passive Mode'}, detections=[FAILED]), 'passive', 'not_read', 'partial'),
    (Windows(detections=[FAILED]), 'on', 'not_read', 'partial'),
    (Windows(detections=[record(), FAILED]), 'on', 'partly_read', 'partial'),
    (Windows(detections=[record(), problem('defender_threats')]), 'on', 'partly_read', 'partial'),
    (Windows(detections=[problem('defender_records')]), 'on', 'partly_read', 'partial'),
    (Windows(status=problem('defender_status')), 'unknown', 'read', 'partial'),
    (Windows(status={'running_mode': 'Something new'}), 'unknown', 'read', 'partial'),
    (Windows(status={'definitions_updated_at': None}), 'on', 'read', 'partial'),
    (Windows(status={'definitions_updated_at': NOW + timedelta(seconds=1)}), 'on', 'read', 'partial'),
    (Windows(PermissionError('private')), 'unknown', 'read', 'partial'),
    (Windows(psutil.AccessDenied()), 'unknown', 'read', 'partial'),
    (Windows('paused'), 'on', 'read', 'ok'),
    (Windows('something else'), 'unknown', 'read', 'partial'),
])
def test_collected_state_and_coverage(windows, state, history, run_status):
    status, _, run = collect(windows)
    assert (defender_state(status), status.history, run.status) == (state, history, run_status)
    assert 'private' not in run.model_dump_json()


def test_defender_is_not_asked_when_it_cannot_answer():
    for service in ('stopped', 'not_installed'):
        windows = Windows(service)
        collect(windows)
        assert windows.asked == []
    windows = Windows()
    collect(windows)
    assert windows.asked == [('defender_status', 30), ('defender_detections', 120)]


def test_bad_values_are_dropped_and_counted_once_per_kind():
    late, naive = NOW + timedelta(seconds=1), 'x' * 1025
    status, items, run = collect(Windows(detections=[
        record(changed_at=late), record(detected_at=late), record(threat_name=naive), record(process_name=naive),
        record()]))
    assert status.history == 'partly_read' and len(items) == 3
    assert (items[0].changed_at, items[1].detected_at) == (None, None)
    assert [issue.message for issue in run.issues] == [
        'Detection times that are not valid: 2.', 'Detections that are not valid: 2.']


def test_more_records_than_the_limit_are_reported():
    status, items, run = collect(Windows(detections=[record() for _ in range(203)]))
    assert (len(items), status.history) == (200, 'partly_read')
    assert run.issues[0].message == 'Detections left out because the limit is 200: 3.'


def test_only_a_missing_service_is_not_installed():
    class Services:
        def __init__(self, result): self.result = result
        def win_service_get(self, name):
            assert name == 'WinDefend'
            if isinstance(self.result, Exception):
                raise self.result
            return SimpleNamespace(status=lambda: self.result)
    def ask(result):
        native = SimpleNamespace(architecture=lambda: 'AMD64')
        return WindowsAdapter(native=native, psutil_module=Services(result), platform_name='Windows',
                              pointer_bits=64).defender_service()
    assert ask('running') == 'running'
    assert ask(psutil.NoSuchProcess(None)) == 'not_installed'
    for error in (psutil.AccessDenied(None), OSError('x')):
        with pytest.raises(type(error)):
            ask(error)


def test_scripts_only_read():
    for query in (WindowsQuery.DEFENDER_STATUS, WindowsQuery.DEFENDER_DETECTIONS):
        script = SCRIPTS[query]
        assert script.count(DEFENDER_IMPORT) == 1 and 'DomainUser' not in script
        used = {word.split('-')[0] for word in script.replace('(', ' ').split() if '-Mp' in word}
        assert used == {'Defender\\Get'}


def test_too_large_snapshot_keeps_every_detection_without_its_files(monkeypatch, tmp_path, data):
    from irsnapshot import storage
    snapshot = SystemSnapshot.model_validate(add_defender(data, [
        detection(1, resources=['x' * 1000] * 10, **OPEN), detection(2, resources=['x' * 1000] * 10, resources_left_out=3)]))
    monkeypatch.setattr(storage, 'MAX_SNAPSHOT_BYTES', len(storage.snapshot_payload(snapshot)) - 1)
    without_files = pipeline._small_enough_to_save(snapshot)
    assert (without_files.files, without_files.defender) == ([], snapshot.defender)
    monkeypatch.setattr(storage, 'MAX_SNAPSHOT_BYTES', len(storage.snapshot_payload(without_files)) - 1)
    for start in (snapshot, without_files):
        kept = pipeline._small_enough_to_save(start)
        assert kept.files == [] and [item.resources_left_out for item in kept.defender_detections] == [10, 13]
        assert all(item.resources == [] and item.text_shortened for item in kept.defender_detections)
        run = next(run for run in kept.collector_runs if run.collector == CollectorName.DEFENDER)
        assert run.status == CollectionStatus.PARTIAL and 'were left out because' in run.issues[0].message
        write_snapshot(kept, tmp_path / 'snapshot.json', overwrite=True)
        report = report_for(kept.model_dump())
        assert list(findings(report)) == ['IRS-D001', 'IRS-D002'] and report_outcome(report) == 'partial'
        assert (report.analysis.defender_check.state, report.analysis.defender_check.not_removed) == ('on', 1)
    monkeypatch.setattr(storage, 'MAX_SNAPSHOT_BYTES', len(storage.snapshot_payload(kept)) - 1)
    kept = pipeline._small_enough_to_save(snapshot)
    write_snapshot(kept, tmp_path / 'snapshot.json', overwrite=True)
    run = next(run for run in kept.collector_runs if run.collector == CollectorName.DEFENDER)
    assert (kept.defender, run.status) == ([], CollectionStatus.FAILED)
    assert run.issues[-1].message.endswith('Detections: 2. Not confirmed as removed: 1.')


def test_defender_is_read_just_before_the_files():
    assert list(CollectorName)[-2:] == [CollectorName.DEFENDER, CollectorName.FILES]


# Hand-edited files

@pytest.mark.parametrize('change', [
    dict(detections=[detection()], history='not_read'), dict(detections=[detection()], service='stopped', **NOTHING),
    dict(detections=[detection()], status=False), dict(service='stopped', history='not_read'),
    dict(service='not_installed', history='not_read', running_mode='Normal'), dict(history='not_read'),
    dict(running_mode='New'), dict(status=False), dict(definitions_updated_at=None),
    dict(definitions_updated_at='2026-09-18T00:00:00Z'), dict(history='partly_read'), dict(running_mode='x' * 1025),
    dict(detections=[detection(changed_at='2026-09-18T00:00:00Z')]), dict(detections=[detection(resources=['x'] * 11)]),
    dict(detections=[detection(resources=['x' * 1025])]), dict(detections=[detection(status_id=-1)]),
    dict(detections=[detection(is_active='no')]),
    dict(detections=[detection(number) for number in range(1, 202)]),
    dict(detections=[dict(kind='status', artifact_id=str(UUID(int=8999)), history='read')]),
])
def test_snapshot_rejects_impossible_defender_evidence(data, change):
    SystemSnapshot.model_validate(add_defender(data, [detection(number) for number in range(1, 201)]))
    with pytest.raises(ValidationError):
        SystemSnapshot.model_validate(add_defender(data, **change))


def test_defender_evidence_round_trips_and_old_snapshots_have_none(data, snapshot_data, tmp_path):
    snapshot = SystemSnapshot.model_validate(add_defender(data, [detection()]))
    write_snapshot(snapshot, tmp_path / 'new.json')
    assert load_snapshot(tmp_path / 'new.json') == snapshot
    old = SystemSnapshot.model_validate(snapshot_data)
    assert 'defender' not in old.model_dump() and summarize_defender(old).state == 'not_captured'
    for broken in (data, {**snapshot_data, 'defender': []}):
        with pytest.raises(ValidationError):
            SystemSnapshot.model_validate(broken)


def test_report_must_place_every_detection_in_the_right_finding(data):
    report = report_for(add_defender(data, [detection(1), detection(2, resources=['other'], **OPEN)])).model_dump(mode='json')
    InvestigationReport.model_validate(report)
    analysis = report['analysis']
    first, second = analysis['findings']
    swapped = [{**first, 'rule_id': 'IRS-D002'}, {**second, 'rule_id': 'IRS-D001'}]
    changes = [{'findings': found, 'finding_context': []} for found in (
        [first], [second], [], swapped, [first, second, {**first, 'finding_id': str(UUID(int=5))}])]
    changes += [{'defender_check': {**analysis['defender_check'], **value}} for value in (
        {'not_removed': 0}, {'detections': 1}, {'state': 'off'}, {'history': 'partly_read'})]
    changes += [{'defender_check': None}]
    for change in changes:
        with pytest.raises(ValidationError):
            InvestigationReport.model_validate({**report, 'analysis': {**analysis, **change}})


# Wording and outcome

NOT_SAFE = ' No detections on record. That does not mean the PC is safe.'


@pytest.mark.parametrize('options,text,complete', [
    ({}, 'on.' + NOT_SAFE, True),
    ({'real_time_enabled': False}, 'on, but real-time protection is off.' + NOT_SAFE, False),
    ({'running_mode': 'Passive Mode'}, 'running only as a backup to another antivirus (passive mode). '
     'Check the records of that antivirus too.' + NOT_SAFE, False),
    ({'service': 'stopped', 'history': 'not_read', **NOTHING}, 'turned off. Check if another antivirus protects this PC. '
     'Malware can also turn Defender off. Its earlier detections were not read.', False),
    ({'service': 'not_installed', 'history': 'not_read', **NOTHING}, 'not found, which is unusual on Windows 10 and 11. '
     'Check which antivirus protects this PC.', False),
    ({'elevated': False}, 'on. No detections could be seen without administrator rights.', False),
    ({'elevated': None}, 'on. No detections could be seen without administrator rights.', False),
    ({'elevated': False, 'detections': [detection()]}, 'on. 1 detection on record, 0 not confirmed as removed. '
     'There may be more: IRSnapshot was not run as administrator.', False),
    ({'detections': [detection(1, **OPEN), detection(2, threat_id=8)]},
     'on. 2 detections on record, 1 not confirmed as removed.', True),
    ({'definitions_updated_at': '2026-09-10T14:05:10Z'}, 'on.' + NOT_SAFE, True),
    ({'definitions_updated_at': '2026-09-10T14:05:09Z'},
     'on. Its definitions were more than 7 days old, so it may have missed newer malware.' + NOT_SAFE, False),
    ({'definitions_updated_at': '2026-09-09T14:05:10Z'},
     'on. Its definitions were more than 7 days old, so it may have missed newer malware.' + NOT_SAFE, False),
])
def test_line_and_outcome_for_each_state(data, tmp_path, options, text, complete):
    from irsnapshot.malware_list import load_malware_list
    (tmp_path / 'list.txt').write_text('01' * 32)
    report = report_for(add_defender(data, **options), load_malware_list(tmp_path / 'list.txt'))
    assert defender_text(report.analysis.defender_check) == 'Microsoft Defender: ' + text
    expected = 'complete' if complete else 'partial' if options.get('elevated', True) is None else 'limited'
    assert report_outcome(report) == expected


@pytest.mark.parametrize('options,text', [
    (dict(run_status='failed', status=False), 'its state could not be read. Its earlier detections were not read.'),
    (dict(history='not_read'), 'on. Its earlier detections were not read.'),
    (dict(history='partly_read'), 'on. No detection could be read, but some records are missing.'),
    (dict(history='partly_read', detections=[detection()]),
     'on. 1 detection on record, 0 not confirmed as removed. Some records are missing.'),
])
def test_incomplete_records_are_partial(data, options, text):
    report = report_for(add_defender(data, **{'run_status': 'partial', **options}, issues=['x']))
    assert defender_text(report.analysis.defender_check) == 'Microsoft Defender: ' + text
    assert report_outcome(report) == 'partial'


def test_no_line_claims_the_pc_is_clean():
    from typing import get_args
    from irsnapshot.models import DefenderState
    for state in get_args(DefenderState):
        for history in ('read', 'partly_read', 'not_admin', 'not_read'):
            for count in (0, 1):
                text = defender_text(DefenderCheck(state=state, history=history, detections=count)).lower()
                assert 'clean' not in text and 'protected' not in text
                assert 'safe' not in text or 'does not mean the pc is safe' in text


def test_blocked_file_says_to_run_again(snapshot_data):
    report = report_for(add_defender(with_files(snapshot_data, 'blocked_by_antivirus')))
    assert 'Run IRSnapshot again to see any new record.' in ' '.join(console_text(report).split())
    assert 'Run IRSnapshot again' not in console_text(report_for(add_defender(with_files(snapshot_data, 'in_use'))))


# Reports and commands

def flat(text):
    return ' '.join(text.replace('\n    > ', ' ').split())


def test_console_shows_each_detection_inside_its_finding_and_cuts_long_ones(data):
    many = [detection(number, resources=[f'path-{number}-{part}' for part in range(7)], **OPEN) for number in range(1, 9)]
    many[0].update(threat_name='N' * 300, changed_at='2026-09-17T13:00:00Z', did_execute=True,
                   resources_left_out=4, text_shortened=True)
    text = flat(console_text(report_for(add_defender(data, many)), width=2000))
    assert 'N' * 200 + '... (cut here)' in text and 'N' * 201 not in text
    assert 'Status: blocked; last change: 2026-09-17T13:00:00+00:00; first detected: 2026-09-17T10:00:00+00:00' in text
    assert 'Ran on this PC: Yes, according to Defender' in text and 'Ran on this PC: No, according to Defender' in text
    assert 'File or location: path-1-4' in text and 'path-1-5' not in text
    assert 'File or location: 2 more in the JSON and HTML reports' in text
    assert 'Files or locations left out: 4. Long text was shortened.' in text
    assert text.count('Malware name:') == 6 and 'and 2 more in the JSON and HTML reports' in text
    assert 'threat_name =' not in text


@pytest.mark.parametrize('payload', [
    'x\nIRS-D002 [low] forged', '[red]x[/red]', '\u202egnp.exe', '<script>alert(1)</script>', '\x1b[2J', '\x85next'])
def test_text_from_defender_stays_inert(data, payload):
    report = report_for(add_defender(data, [detection(threat_name=payload, process_name=payload, resources=[payload], **OPEN)]))
    text, page = console_text(report), render_html(report)
    assert not any(line.startswith('IRS-D002') for line in text.splitlines())
    for output in (text, page):
        assert not any(char in output for char in '\u202e\x1b\x85')
    assert '<script>' not in page
    assert payload not in report.analysis.findings[0].description


def test_html_links_the_section_to_its_findings(data):
    report = report_for(add_defender(data, [detection(1), detection(2, resources=[f'r{n}' for n in range(8)], **OPEN)]))
    page = render_html(report)
    section = page.split('<section id="defender">', 1)[1].split('</section>', 1)[0]
    for finding in report.analysis.findings:
        assert f'href="#finding-{finding.finding_id}"' in section
    assert '2 detections on record, 1 not confirmed as removed.' in section
    article = page.split('<article id="finding-', 1)[1].split('<section', 1)[0]
    assert '<dt>Status</dt><dd>Blocked</dd>' in article and '<summary>3 more</summary>' in article
    assert 'Evidence · threat_name' not in page
    assert page.count('<h4><code>Made:Up/Example</code></h4>') == 2


@pytest.mark.parametrize('options,judged', [
    ({}, True), ({'elevated': False}, False), ({'service': 'stopped', 'history': 'not_read', **NOTHING}, False),
    ({'history': 'not_read', 'run_status': 'partial', 'issues': ['x']}, False)])
def test_html_says_no_findings_only_for_complete_records(data, options, judged):
    page = render_html(report_for(add_defender(data, **options)))
    assert ('No Defender findings.' in page, 'No findings could be made from these records.' in page) == (judged, not judged)


def test_html_of_an_old_snapshot_says_it_predates_the_check(snapshot_data):
    page = render_html(report_for(snapshot_data))
    section = page.split('<section id="defender">', 1)[1].split('</section>', 1)[0]
    assert 'made before Defender checks existed' in section and 'No Defender findings' not in section


@pytest.mark.parametrize('rule_id', ['IRS-D001', 'IRS-D002'])
def test_detections_stay_visible_when_a_rule_fails(data, monkeypatch, rule_id):
    def broken(context):
        raise RuntimeError('private')
    from dataclasses import replace
    rules = [replace(rule, evaluator=broken) if rule.rule_id == rule_id else rule for rule in DEFAULT_RULES]
    snapshot = SystemSnapshot.model_validate(add_defender(data, [detection(1), detection(2, resources=['other'], **OPEN)]))
    report = InvestigationReport(snapshot=snapshot, analysis=analyze_snapshot(snapshot, rules))
    assert rule_id not in findings(report) and report_outcome(report) == 'partial'
    assert 'No Defender findings.' not in render_html(report)
    for output in (flat(console_text(report)), render_html(report)):
        assert '2 detections on record, 1 not confirmed as removed. Not every finding could be created.' in output


def test_detections_need_the_rules_that_report_them(data):
    snapshot = SystemSnapshot.model_validate(add_defender(data, [detection()]))
    for missing in ('IRS-D001', 'IRS-D002'):
        with pytest.raises(ValueError, match='need the rules'):
            analyze_snapshot(snapshot, [rule for rule in DEFAULT_RULES if rule.rule_id != missing])


@pytest.mark.parametrize('command', ['collect', 'run', 'analyze', 'report'])
def test_every_command_prints_the_defender_line(data, tmp_path, monkeypatch, command):
    snapshot = SystemSnapshot.model_validate(add_defender(data, [detection(**OPEN)]))
    write_snapshot(snapshot, tmp_path / 'in.json')
    for module in (cli, investigation):
        monkeypatch.setattr(module, 'collect_snapshot', lambda **options: snapshot)
    source = [] if command in ('collect', 'run') else [str(tmp_path / 'in.json')]
    result = runner.invoke(cli.app, [command, *source, '--output', str(tmp_path / 'out')])
    assert result.exit_code == 0, result.output
    assert 'Microsoft Defender: on. 1 detection on record, 1 not confirmed as removed.' in flat(result.stdout)
    if command == 'run':
        assert '1 not confirmed as removed' in (tmp_path / 'out/irsnapshot.log').read_text()


def test_open_detection_is_still_reported_when_the_report_cannot_be_saved(data, tmp_path, monkeypatch):
    def fail(*args, **options):
        raise OSError('private')
    monkeypatch.setattr(cli, 'write_html_report', fail)
    for fields, expected in ((OPEN, True), ({}, False)):
        write_snapshot(SystemSnapshot.model_validate(add_defender(data, [detection(**fields)])), tmp_path / 'in.json',
                       overwrite=True)
        result = runner.invoke(cli.app, ['report', str(tmp_path / 'in.json'), '--output', str(tmp_path / 'out.html')])
        assert result.exit_code == 1 and ('not confirmed as removed' in result.stderr) == expected


def test_json_report_holds_state_and_complete_records(data, tmp_path):
    write_snapshot(SystemSnapshot.model_validate(add_defender(data, [detection(**OPEN)])), tmp_path / 'in.json')
    assert runner.invoke(cli.app, ['analyze', str(tmp_path / 'in.json'), '--output', str(tmp_path / 'out.json')]).exit_code == 0
    saved = json.loads((tmp_path / 'out.json').read_text())
    assert saved['analysis']['defender_check'] == dict(
        state='on', history='read', definitions_age_days=1, detections=1, not_removed=1, superseded=0)
    assert saved['snapshot']['defender'][1]['resources'] == detection()['resources']
