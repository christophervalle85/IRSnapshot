"""Microsoft Defender's records: collecting, judging, findings, reports and commands."""
from datetime import UTC, datetime, timedelta
import html
import io
import json
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID

from defender_data import (ALLOWED_RECORDED, NOT_READ, NOTHING, RECORDED, REMOVED_CASES, RESTORED_RECORDED,
                           add_defender, allowed, detection)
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
from irsnapshot.collectors.contracts import (AdapterIssue, AllowedRecord, DefenderAllowedResponse,
                                             DefenderDetectionsResponse, DefenderReading,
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
    # A restored or allowed file can be back later than its record says, so no other record hides it.
    *[([detection(1, status_id=status, changed_at=first), detection(2, changed_at=second)], [2], [])
      for status in (5, 7) for first, second in (
          ('2026-09-17T10:00:00Z', '2026-09-17T11:00:00Z'), ('2026-09-17T11:00:00Z', '2026-09-17T10:00:00Z'),
          ('2026-09-17T10:00:00Z', '2026-09-17T10:00:00Z'), (None, '2026-09-17T10:00:00Z'),
          ('2026-09-17T10:00:00Z', None))],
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


@pytest.mark.parametrize('status,word', [(5, 'Allowed'), (6, 'Blocked'), (7, 'Restored'), (1, None)])
def test_only_the_statuses_that_occur_are_explained(data, status, word):
    text = findings(report_for(add_defender(data, [detection(status_id=status)])))['IRS-D001'].description
    assert [item for item in ('Allowed', 'Blocked', 'Restored') if f'{item} means' in text] == ([word] if word else [])


def test_a_restored_file_is_reported_although_a_later_record_says_removed(data):
    """The record is from a real PC: Defender did not change its time when the file came back."""
    later = {**RESTORED_RECORDED, 'status_id': 3}
    report = report_for(add_defender(data, [
        detection(1, **RESTORED_RECORDED), detection(2, changed_at='2026-09-17T11:00:00Z', **later)]))
    found = findings(report)
    assert found['IRS-D001'].severity == Severity.HIGH and numbers(found['IRS-D001'].artifact_ids) == [1]
    assert '1 restored. The files may still be on this PC.' in found['IRS-D001'].description
    assert found['IRS-D002'].description.endswith(
        ' Other detections of this malware are not confirmed as removed, see IRS-D001.')
    assert report.analysis.defender_check.not_removed == 1
    for output in (console_text(report), render_html(report)):
        assert 'status code' not in output.lower()


def test_a_removal_points_only_to_open_detections_of_the_same_malware(data):
    report = report_for(add_defender(data, [
        detection(1), detection(2, resources=['other'], **OPEN), detection(3, threat_id=8, threat_name='Other'),
        detection(4, threat_id=9, threat_name=None), detection(5, threat_id=9, threat_name=None, status_id=7),
        detection(6, threat_id=None, threat_name=None)]))
    said = {item.artifact_ids[0].int - 8000: 'see IRS-D001' in item.description
            for item in report.analysis.findings if item.rule_id == 'IRS-D002'}
    assert said == {1: True, 3: False, 4: True, 6: False}


def test_known_status_codes_have_their_own_words():
    assert set(STATUS_TEXT) == {0, 1, 2, 3, 4, 5, 6, 7, 102, 103, 104, 105, 107}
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
    status = DefenderStatus(artifact_id=UUID(int=1), observed_at=NOW, **NOT_READ, **{**ON, **{
        key: value for key, value in fields.items() if key != 'definitions_updated_at'}})
    assert defender_state(status) == expected


def test_no_status_is_unknown():
    assert defender_state(None) == 'unknown'


# Collecting

class Windows:
    """Answers the three Defender queries and records what was asked."""

    def __init__(self, service='running', status=None, detections=(), allowed=()):
        self.service, self.status, self.detections, self.allowed = service, status, detections, allowed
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
        answer = self.allowed if query == WindowsQuery.DEFENDER_ALLOWED else self.detections
        items = [item for item in answer if not isinstance(item, AdapterIssue)]
        issues = [item for item in answer if isinstance(item, AdapterIssue)]
        if query == WindowsQuery.DEFENDER_ALLOWED:
            return DefenderAllowedResponse(items=[AllowedRecord(**item) for item in items], issues=issues)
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
    assert windows.asked == [('defender_status', 30), ('defender_detections', 120), ('defender_allowed', 30)]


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
    for query in (WindowsQuery.DEFENDER_STATUS, WindowsQuery.DEFENDER_DETECTIONS, WindowsQuery.DEFENDER_ALLOWED):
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
    assert run.issues[-1].message.endswith(
        'Detections: 2. Not confirmed as removed: 1. Allowed threats and levels: 0.')


def test_defender_is_read_just_before_the_files():
    assert list(CollectorName)[-2:] == [CollectorName.DEFENDER, CollectorName.FILES]


# Hand-edited files

@pytest.mark.parametrize('change', [
    dict(records=[detection()], history='not_read'), dict(records=[detection()], service='stopped', **NOTHING),
    dict(records=[detection()], status=False), dict(service='stopped', history='not_read'),
    dict(service='not_installed', history='not_read', running_mode='Normal'), dict(history='not_read'),
    dict(running_mode='New'), dict(status=False), dict(definitions_updated_at=None),
    dict(definitions_updated_at='2026-09-18T00:00:00Z'), dict(history='partly_read'), dict(running_mode='x' * 1025),
    dict(records=[detection(changed_at='2026-09-18T00:00:00Z')]), dict(records=[detection(resources=['x'] * 11)]),
    dict(records=[detection(resources=['x' * 1025])]), dict(records=[detection(status_id=-1)]),
    dict(records=[detection(is_active='no')]),
    dict(records=[detection(number) for number in range(1, 202)]),
    dict(records=[dict(kind='status', artifact_id=str(UUID(int=8999)), history='read')]),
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

NOT_ADMIN = (' No detections on record. IRSnapshot was not run as administrator, so run it as administrator '
             'to be sure.')
NOT_SAFE = ' No detections on record. That does not mean the PC is safe.'


@pytest.mark.parametrize('options,text,complete', [
    ({}, 'on.' + NOT_SAFE, True),
    ({'real_time_enabled': False}, 'on, but real-time protection is off.' + NOT_SAFE, False),
    ({'running_mode': 'Passive Mode'}, 'running only as a backup to another antivirus (passive mode). '
     'Check the records of that antivirus too.' + NOT_SAFE, False),
    ({'service': 'stopped', **NOT_READ, **NOTHING}, 'turned off. Check if another antivirus protects this PC. '
     'Malware can also turn Defender off. Its earlier detections and the threats it is set to allow were not read.', False),
    ({'service': 'not_installed', **NOT_READ, **NOTHING}, 'not found, which is unusual on Windows 10 and 11. '
     'Check which antivirus protects this PC.', False),
    ({'elevated': False}, 'on.' + NOT_ADMIN, False), ({'elevated': None}, 'on.' + NOT_ADMIN.replace(
        'IRSnapshot was not run', 'It is not known if IRSnapshot was run'), False),
    ({'elevated': False, 'records': [detection()]}, 'on. 1 detection on record, 0 not confirmed as removed. '
     'IRSnapshot was not run as administrator, so run it as administrator to be sure that none are missing.', False),
    ({'records': [detection(1, **OPEN), detection(2, threat_id=8)]},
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
    (dict(run_status='failed', status=False),
     'its state could not be read. Its earlier detections and the threats it is set to allow were not read.'),
    (dict(allowed_list='not_read'), 'on.' + NOT_SAFE + ' The threats it is set to allow were not read.'),
    (dict(allowed_list='partly_read'), 'on.' + NOT_SAFE + ' Some of the threats it is set to allow could not be read.'),
    (dict(history='not_read'), 'on. Its earlier detections were not read.'),
    (dict(history='partly_read'), 'on. No detection could be read, but some records are missing.'),
    (dict(history='partly_read', records=[detection()]),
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
        for history in ('read', 'partly_read', 'not_admin', 'admin_unknown', 'not_read'):
            for count in (0, 1):
                text = defender_text(DefenderCheck(state=state, history=history, detections=count, allowed_list='read')).lower()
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
    assert 'Name that Defender gives this malware.' not in article
    assert page.count('<dt>Malware name</dt><dd><code>Made:Up/Example</code></dd>') == 2


@pytest.mark.parametrize('options,judged', [
    ({}, True), ({'elevated': False}, False), ({'service': 'stopped', **NOT_READ, **NOTHING}, False),
    ({'history': 'not_read', 'run_status': 'partial', 'issues': ['x']}, False)])
def test_html_says_no_findings_only_for_complete_records(data, options, judged):
    page = render_html(report_for(add_defender(data, **options)))
    assert ('No Defender findings.' in page, 'No findings could be made from these records.' in page) == (judged, not judged)


@pytest.mark.parametrize('options,expected', [
    ({'service': 'stopped', **NOT_READ, **NOTHING}, "Microsoft Defender's records were not read"),
    ({'elevated': False}, "Microsoft Defender's records may be incomplete")])
def test_html_summary_names_missing_defender_records(data, options, expected):
    report = report_for(add_defender(data, **options))
    summary = html.unescape(render_html(report).split('<section id="summary">', 1)[1].split('</section>', 1)[0])
    assert report_outcome(report) == 'limited'
    assert '<p>No evidence source failed, but ' in summary and expected in summary
    assert 'so findings may be missing.' in summary and 'evidence sources were read' not in summary


def test_html_of_an_old_snapshot_says_it_predates_the_check(snapshot_data):
    page = render_html(report_for(snapshot_data))
    section = page.split('<section id="defender">', 1)[1].split('</section>', 1)[0]
    assert 'made before Defender checks existed' in section and 'No Defender findings' not in section


@pytest.mark.parametrize('rule_id', ['IRS-D001', 'IRS-D002', 'IRS-D003'])
def test_detections_stay_visible_when_a_rule_fails(data, monkeypatch, rule_id):
    def broken(context):
        raise RuntimeError('private')
    from dataclasses import replace
    rules = [replace(rule, evaluator=broken) if rule.rule_id == rule_id else rule for rule in DEFAULT_RULES]
    snapshot = SystemSnapshot.model_validate(add_defender(
        data, [detection(1), detection(2, resources=['other'], **OPEN), allowed()]))
    report = InvestigationReport(snapshot=snapshot, analysis=analyze_snapshot(snapshot, rules))
    assert rule_id not in findings(report) and report_outcome(report) == 'partial'
    assert 'No Defender findings.' not in render_html(report)
    for output in (flat(console_text(report)), render_html(report)):
        assert ('2 detections on record, 1 not confirmed as removed. Defender is set to allow 1 threat. '
                'Not every finding could be created.') in output


@pytest.mark.parametrize('item', [detection(), allowed()])
def test_defender_records_need_the_rules_that_report_them(data, item):
    snapshot = SystemSnapshot.model_validate(add_defender(data, [item]))
    for missing in ('IRS-D001', 'IRS-D002', 'IRS-D003'):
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
        state='on', history='read', definitions_age_days=1, detections=1, not_removed=1, superseded=0,
        allowed_list='read', allowed_threats=0, allowed_levels=[])
    assert saved['snapshot']['defender'][1]['resources'] == detection()['resources']


# Threats that Defender is set to allow

def test_an_allowed_threat_is_reported_although_its_detections_say_removed(data):
    """The case seen on a real PC: both records say removed, while the allowed file was still there."""
    items = [detection(number, **fields) for number, fields in enumerate(RECORDED, 1)]
    before = report_for(add_defender(data, items))
    assert list(findings(before)) == ['IRS-D002']
    report = report_for(add_defender(data, items + [allowed(n, **fields) for n, fields in enumerate(ALLOWED_RECORDED, 1)]))
    found = [item for item in report.analysis.findings if item.rule_id == 'IRS-D003']
    assert len(found) == 1 and (found[0].severity, found[0].mitre_technique) == (Severity.HIGH, None)
    assert [ident.int for ident in found[0].artifact_ids] == [8501, 8502]
    assert found[0].description == (
        'Defender is set to allow 2 threats. It does not remove what it is set to allow, and there may be no new '
        'detection. This setting does not show whether the malware is on this PC.')
    removed = [item.description for item in report.analysis.findings if item.rule_id == 'IRS-D002']
    assert len(removed) == 2 and all(text.endswith('see IRS-D003.') for text in removed)
    assert 'Defender is set to allow 2 threats.' in defender_text(report.analysis.defender_check)
    for output in (console_text(report), render_html(report)):
        assert 'Tool:Win32/EICAR_Test_File' in output and 'Virus:DOS/EICAR_Test_File' in output


def test_only_the_detections_of_an_allowed_threat_say_so(data):
    report = report_for(add_defender(data, [
        detection(1), detection(2, threat_id=8, threat_name='Other'), detection(3, threat_id=9, threat_name='Third', **OPEN),
        detection(4, threat_id=None, threat_name='No ID'), allowed(1), allowed(2, threat_id=9)]))
    said = {item.artifact_ids[0].int - 8000: 'see IRS-D003' in item.description
            for item in report.analysis.findings if item.rule_id != 'IRS-D003'}
    assert said == {1: True, 2: False, 3: True, 4: False}


@pytest.mark.parametrize('items,options,text', [
    ([allowed(threat_level='low')], {}, ' Defender is also set to allow every threat of some levels, see IRS-D003.'),
    *[(items, dict(allowed_list=read, run_status='partial', issues=['x']),
       ' It is not known if Defender is set to allow this malware, because that list was not read completely.')
      for items, read in (([], 'not_read'), ([allowed(threat_id=99)], 'partly_read'))],
    ([allowed(threat_id=99)], {}, ' before.'),
])
def test_a_removal_does_not_sound_final_when_the_threat_may_be_allowed(data, items, options, text):
    report = report_for(add_defender(data, [detection(), *items], **options))
    assert findings(report)['IRS-D002'].description.endswith(text)


@pytest.mark.parametrize('items,text', [
    ([allowed()], '1 threat'), ([allowed(1), allowed(2, threat_id=8, action_id=9), allowed(3, threat_id=9, action_id=11)], '3 threats'),
    ([allowed(1, threat_level='severe')], 'every threat of level severe'),
    ([allowed(1), allowed(2, threat_level='severe'), allowed(3, threat_level='high'), allowed(4, threat_level='low')],
     '1 threat and every threat of level severe, high and low'),
])
def test_allowed_threats_and_levels_in_words(data, items, text):
    report = report_for(add_defender(data, items))
    assert f'Defender is set to allow {text}.' in findings(report)['IRS-D003'].description
    line = defender_text(report.analysis.defender_check)
    assert line == f'Microsoft Defender: on.{NOT_SAFE} Defender is set to allow {text}.'


def test_allowed_threats_in_the_reports(data):
    names = [allowed(1, threat_level='severe', action_id=9), allowed(2, threat_id=5, threat_name=None),
             allowed(3, threat_id=6, threat_name='N' * 300), *[allowed(n, threat_id=n, threat_name=f'Name-{n}') for n in range(10, 15)]]
    report = report_for(add_defender(data, names))
    text, page = flat(console_text(report, width=2000)), render_html(report)
    assert 'Every threat of level severe Defender is set to: take no action' in text
    assert 'Name not available (threat ID 5) Defender is set to: allow; threat ID: 5' in text
    assert 'N' * 200 + '... (cut here)' in text and 'N' * 201 not in text
    assert 'Name-11' in text and 'Name-12' not in text and 'and 3 more in the JSON and HTML reports' in text
    assert 'action_id =' not in text and '<code>action_id</code>' not in page
    assert "<dt>Defender's setting</dt><dd>Take no action</dd>" in page and '<summary>3 more</summary>' in page
    section = page.split('<section id="defender">', 1)[1].split('</section>', 1)[0]
    ident = findings(report)['IRS-D003'].finding_id
    assert f'href="#finding-{ident}"' in section and '<code>Every threat of level severe</code> and 7 more' in section


@pytest.mark.parametrize('payload', [
    'x\nIRS-D002 [low] forged', '[red]x[/red]', '\u202egnp.exe', '<script>alert(1)</script>', '\x1b[2J'])
def test_names_of_allowed_threats_stay_inert(data, payload):
    report = report_for(add_defender(data, [allowed(threat_name=payload)]))
    text, page = console_text(report), render_html(report)
    assert not any(line.startswith('IRS-D002') for line in text.splitlines())
    assert not any(char in output for output in (text, page) for char in '\u202e\x1b')
    assert '<script>' not in page and payload not in findings(report)['IRS-D003'].description


@pytest.mark.parametrize('windows,allowed_list,run_status,kept', [
    (Windows(), 'read', 'ok', 0),
    (Windows(allowed=[dict(threat_id=7, action_id=6), dict(threat_level='high', action_id=9),
                      dict(threat_id=8, action_id=11)]), 'read', 'ok', 3),
    (Windows('stopped'), 'not_read', 'ok', 0),
    (Windows(status={'antivirus_enabled': False}, allowed=[problem('defender_allowed')]), 'not_read', 'ok', 0),
    (Windows(status={'antivirus_enabled': False}, allowed=[problem('defender_settings')]), 'partly_read', 'partial', 0),
    (Windows(allowed=[problem('defender_allowed')]), 'not_read', 'partial', 0),
    (Windows(allowed=[problem('defender_settings')]), 'partly_read', 'partial', 0),
    (Windows(allowed=[dict(threat_id=7, action_id=6), problem('defender_allowed')]), 'partly_read', 'partial', 1),
    *[(Windows(allowed=[bad]), 'partly_read', 'partial', 0) for bad in (
        dict(threat_id=7, action_id=2), dict(threat_id=7), dict(action_id=6), dict(threat_level='other', action_id=6),
        dict(threat_id=7, threat_level='high', action_id=6))],
])
def test_collected_allow_list_and_coverage(windows, allowed_list, run_status, kept):
    status, items, run = collect(windows)
    assert (status.allowed_list, run.status, len(items)) == (allowed_list, run_status, kept)
    assert status.history == ('read' if windows.service == 'running' else 'not_read')


def test_levels_and_detected_threats_come_first_when_too_many_are_allowed():
    many = [dict(threat_id=n, action_id=6) for n in range(1000, 1201)]
    status, items, run = collect(Windows(detections=[record()], allowed=[
        *many, dict(threat_id=7, action_id=6), dict(threat_level='low', action_id=6)]))
    kept = [item for item in items if item.kind == 'allowed']
    assert (len(kept), status.allowed_list) == (200, 'partly_read')
    assert [(item.threat_level, item.threat_id, item.threat_name) for item in kept[:3]] == [
        ('low', None, None), (None, 7, 'Made:Up/Example'), (None, 1000, None)]
    assert run.issues[0].message == 'Allowed threats left out because the limit is 200: 3.'


@pytest.mark.parametrize('change', [
    dict(allowed_list='not_read'), dict(status=False), dict(records=[allowed(action_id=2)]),
    dict(records=[allowed(threat_id=None)]), dict(records=[allowed(threat_level='high', threat_id=7)]),
    dict(records=[allowed(threat_level='high', threat_name='x')]), dict(records=[allowed(threat_level='other')]),
    dict(records=[allowed(threat_name='x' * 1025)]), dict(records=[allowed(n, threat_id=n) for n in range(1, 202)]),
    dict(service='stopped', history='not_read', **NOTHING)])
def test_snapshot_rejects_impossible_allowed_threats(data, change):
    SystemSnapshot.model_validate(add_defender(data, [allowed(n, threat_id=n) for n in range(1, 201)]))
    with pytest.raises(ValidationError):
        SystemSnapshot.model_validate(add_defender(data, **{'records': [allowed()], **change}))


def test_an_ok_run_needs_the_allow_list(data):
    with pytest.raises(ValidationError):
        SystemSnapshot.model_validate(add_defender(data, allowed_list='not_read'))


def test_report_must_list_every_allowed_threat_in_one_finding(data):
    report = report_for(add_defender(data, [allowed(1), allowed(2, threat_level='low')])).model_dump(mode='json')
    analysis, finding = report['analysis'], report['analysis']['findings'][0]
    first, second = finding['artifact_ids']
    evidence = finding['evidence']
    changes = [{'findings': found, 'finding_context': []} for found in (
        [], [finding, {**finding, 'finding_id': str(UUID(int=5))}],
        [{**finding, 'artifact_ids': [first], 'evidence': evidence[:1]}], [{**finding, 'rule_id': 'IRS-X'}])]
    changes += [{'defender_check': {**analysis['defender_check'], **value}} for value in (
        {'allowed_threats': 0}, {'allowed_levels': []}, {'allowed_list': 'partly_read'})]
    for change in changes:
        with pytest.raises(ValidationError):
            InvestigationReport.model_validate({**report, 'analysis': {**analysis, **change}})


def test_allowed_threats_survive_the_size_limit(monkeypatch, data):
    from irsnapshot import storage
    snapshot = SystemSnapshot.model_validate(add_defender(
        data, [detection(1, resources=['x' * 1000] * 10), allowed(1), allowed(2, threat_level='low')]))
    monkeypatch.setattr(storage, 'MAX_SNAPSHOT_BYTES', len(storage.snapshot_payload(snapshot)) - 5000)
    kept = pipeline._small_enough_to_save(snapshot)
    assert kept.defender_allowed == snapshot.defender_allowed and kept.defender_detections[0].resources == []
    monkeypatch.setattr(storage, 'MAX_SNAPSHOT_BYTES', len(storage.snapshot_payload(kept)) - 1)
    kept = pipeline._small_enough_to_save(snapshot)
    run = next(run for run in kept.collector_runs if run.collector == CollectorName.DEFENDER)
    assert kept.defender == [] and run.issues[-1].message.endswith('Allowed threats and levels: 2.')


@pytest.mark.parametrize('item', [allowed(), allowed(threat_level='low')])
def test_an_allowed_threat_is_still_reported_when_the_report_cannot_be_saved(data, tmp_path, monkeypatch, item):
    def fail(*args, **options):
        raise OSError('private')
    monkeypatch.setattr(cli, 'write_html_report', fail)
    write_snapshot(SystemSnapshot.model_validate(add_defender(data, [item])), tmp_path / 'in.json')
    result = runner.invoke(cli.app, ['report', str(tmp_path / 'in.json'), '--output', str(tmp_path / 'out.html')])
    assert result.exit_code == 1 and 'Defender is set to allow' in result.stderr


def test_html_says_no_findings_only_when_the_allow_list_was_read(data):
    page = render_html(report_for(add_defender(data, allowed_list='partly_read', run_status='partial', issues=['x'])))
    assert 'No Defender findings.' not in page and 'No findings could be made from these records.' in page
