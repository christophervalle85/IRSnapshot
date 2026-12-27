"""The real Defender scripts in Windows PowerShell, with stand-ins for Defender's own commands.

Nothing here talks to Defender. The import line is replaced in the script text by the test.
"""
import sys
import time

from defender_data import REMOVED_CASES
import pytest

import irsnapshot.collectors.windows as windows
from irsnapshot.collectors.contracts import WindowsQuery
from irsnapshot.collectors.windows_queries import DEFENDER_IMPORT

pytestmark = pytest.mark.skipif(sys.platform != 'win32', reason='needs Windows PowerShell')

STATUS, DETECTIONS, ALLOWED = WindowsQuery.DEFENDER_STATUS, WindowsQuery.DEFENDER_DETECTIONS, WindowsQuery.DEFENDER_ALLOWED


def literal(value):
    if value is None:
        return '$null'
    return f'${str(value).lower()}' if isinstance(value, bool) else str(value)


def ask(monkeypatch, query, *, status='', threats='', detections='', settings='', before='', replace=None):
    """Run a script whose Defender commands are replaced by these PowerShell bodies."""
    functions = ''.join(f'function Get-Mp{name} {{ [CmdletBinding()] param() {body} }}\n' for name, body in (
        ('ComputerStatus', status), ('Threat', threats), ('ThreatDetection', detections), ('Preference', settings)))
    if replace:
        assert windows.SCRIPTS[query].count(replace[0]) == 1
        monkeypatch.setitem(windows.SCRIPTS, query, windows.SCRIPTS[query].replace(*replace))
    stand_in = f'{before}\nImport-Module (New-Module -Name Defender -ScriptBlock {{\n{functions}}})'
    script = windows.SCRIPTS[query]
    assert script.count(DEFENDER_IMPORT) == 1
    script = script.replace(DEFENDER_IMPORT, stand_in)
    assert len(script) * 8 / 3 < 32_000  # Windows limits the length of a command line.
    monkeypatch.setitem(windows.SCRIPTS, query, script)
    return windows.WindowsAdapter().run_query(query, timeout_seconds=120)


def row(threat_id=7, **fields):
    values = {'DetectionID': "'made-up'", 'ThreatID': f'[int64]{threat_id}', 'ThreatStatusID': '[byte]3', 'ActionSuccess': '$true',
              'AdditionalActionsBitMask': '[uint32]0', 'ProcessName': "'C:\\made-up.exe'", 'DomainUser': "'SECRET'",
              'Resources': "@('file:_C:\\made-up.exe')", 'InitialDetectionTime': "[datetime]'2026-01-02T03:04:05Z'",
              'LastThreatStatusChangeTime': "[datetime]'2026-01-02T03:04:06Z'", **fields}
    return '[pscustomobject]@{' + '; '.join(f'{name}={value}' for name, value in values.items()) + '}\n'


def threat(threat_id=7, active='$false', name="'Made:Up/Example'"):
    return f'[pscustomobject]@{{ThreatID=[int64]{threat_id}; ThreatName={name}; IsActive={active}; DidThreatExecute=$true}}\n'


def problems(response):
    return [(issue.target, issue.category, issue.message) for issue in response.issues]


FULL_STATUS = ("[pscustomobject]@{AMRunningMode='Normal'; AMServiceEnabled=$true; AntivirusEnabled=$true; "
               "RealTimeProtectionEnabled=$false; AntivirusSignatureLastUpdated=[datetime]'2026-01-02T03:04:05Z'}")


@pytest.mark.parametrize('culture', ['en-US', 'th-TH', 'ar-SA'])
def test_status_values_arrive_with_their_types_in_any_culture(monkeypatch, culture):
    response = ask(monkeypatch, STATUS, status=f"Write-Warning 'made-up'; {FULL_STATUS}",
                   before=f"[Threading.Thread]::CurrentThread.CurrentCulture = '{culture}'")
    assert problems(response) == []
    item = response.items[0]
    assert (item.running_mode, item.service_enabled, item.antivirus_enabled, item.real_time_enabled) == (
        'Normal', True, True, False)
    assert item.definitions_updated_at.isoformat() == '2026-01-02T03:04:05+00:00'


def test_missing_status_values_stay_missing(monkeypatch):
    item = ask(monkeypatch, STATUS, status='[pscustomobject]@{AMServiceEnabled=$true}').items[0]
    assert item.service_enabled is True
    assert (item.running_mode, item.antivirus_enabled, item.real_time_enabled, item.definitions_updated_at) == (None,) * 4


def test_failing_status_command_is_an_issue(monkeypatch):
    response = ask(monkeypatch, STATUS, status="throw 'private'")
    assert response.items == [] and [item[0] for item in problems(response)] == ['defender_status']
    assert 'private' not in response.model_dump_json()


def test_denied_access_is_named(monkeypatch):
    response = ask(monkeypatch, DETECTIONS, detections='throw (New-Object UnauthorizedAccessException)')
    assert response.items == [] and [item[:2] for item in problems(response)] == [('defender_detections', 'access_denied')]


def test_no_detections_is_an_empty_answer_without_issues(monkeypatch):
    response = ask(monkeypatch, DETECTIONS)
    assert (response.items, response.issues) == ([], [])


def test_detection_fields(monkeypatch):
    response = ask(monkeypatch, DETECTIONS, threats=threat(), detections=row())
    assert problems(response) == [] and len(response.items) == 1
    assert response.items[0].model_dump(mode='json') == dict(
        detection_id='made-up', threat_id=7, threat_name='Made:Up/Example', status_id=3, action_succeeded=True,
        additional_actions=0, is_active=False, did_execute=True, process_name='C:\\made-up.exe',
        resources=['file:_C:\\made-up.exe'], resources_left_out=0, text_shortened=False,
        detected_at='2026-01-02T03:04:05Z', changed_at='2026-01-02T03:04:06Z')
    assert 'SECRET' not in response.model_dump_json()


def test_long_values_are_cut_and_marked(monkeypatch):
    many = "@(@(1..12 | ForEach-Object { \"r$_\" }) + '' + $null)"
    response = ask(monkeypatch, DETECTIONS, threats=threat(), detections=(
        row(Resources=many) + row(Resources="@(('x' * 1025))") + row(Resources="@(('x' * 1024))") + row(Resources='$null')))
    found = [(len(item.resources), item.resources_left_out, item.text_shortened, max(map(len, item.resources), default=0))
             for item in response.items]
    assert sorted(found) == sorted([(10, 4, False, 3), (1, 0, True, 1024), (1, 0, False, 1024), (0, 0, False, 0)])


def test_order_uses_the_same_rule_as_the_report(monkeypatch):
    table = []
    for number, (fields, _) in enumerate(REMOVED_CASES, 1):
        values = {'status_id': 3, 'action_succeeded': True, 'additional_actions': 0, 'is_active': False, **fields}
        table.append(f'@({number},{",".join(map(literal, values.values()))})')
    each = f'foreach ($c in @({",".join(table)}))'
    order = [item.threat_id for item in ask(
        monkeypatch, DETECTIONS, threats=f'{each} {{ [pscustomobject]@{{ThreatID=[int64]$c[0]; IsActive=$c[4]}} }}',
        detections=f'{each} {{ [pscustomobject]@{{ThreatID=[int64]$c[0]; ThreatStatusID=$c[1]; ActionSuccess=$c[2]; '
                   'AdditionalActionsBitMask=$c[3]} }').items]
    removed = {number for number, (_, expected) in enumerate(REMOVED_CASES, 1) if expected}
    assert len(order) == len(REMOVED_CASES)
    assert set(order[-len(removed):]) == removed


def test_active_threat_without_a_detection_is_reported(monkeypatch):
    threats = threat(1, active='$true') + threat(2) + threat(3, active='$null') + threat(7, active='$true')
    response = ask(monkeypatch, DETECTIONS, threats=threats, detections=row())
    assert len(response.items) == 1
    assert problems(response) == [('defender_records', 'unavailable',
                                   'Active threats without a detection that could be read: 1.')]


def test_time_limit_for_names_keeps_the_detections(monkeypatch):
    response = ask(monkeypatch, DETECTIONS, threats=threat(), detections=row(),
                   replace=('$clock.Elapsed.TotalSeconds -gt 30', '$true'))
    assert len(response.items) == 1 and response.items[0].threat_name is None
    assert problems(response) == [('defender_records', 'timeout', 'Reading the malware names took too long.')]


def test_time_limit_for_detections_keeps_those_already_read(monkeypatch):
    response = ask(monkeypatch, DETECTIONS, threats=threat(), detections=row() * 3,
                   replace=('$clock.Elapsed.TotalSeconds -gt 75', '$rows.Count -ge 2'))
    assert len(response.items) == 2
    assert problems(response) == [('defender_records', 'timeout',
                                   'Reading all detections took too long, so some are missing.')]


def test_a_threat_without_details_is_kept_and_reported(monkeypatch):
    response = ask(monkeypatch, DETECTIONS, threats=threat(8), detections=row())
    assert (response.items[0].threat_name, response.items[0].is_active) == (None, None)
    assert problems(response) == [('defender_records', 'unavailable',
                                   'Detections without a name and state in the list of threats: 1.')]


def test_failing_names_keep_the_detections(monkeypatch):
    response = ask(monkeypatch, DETECTIONS, threats="throw 'private'", detections=row())
    assert len(response.items) == 1 and [item[0] for item in problems(response)] == ['defender_threats']


def test_detections_read_before_an_error_are_kept(monkeypatch):
    response = ask(monkeypatch, DETECTIONS, threats=threat(), detections=row() + "throw 'private'")
    assert len(response.items) == 1 and [item[0] for item in problems(response)] == ['defender_detections']


def test_invalid_times_are_counted_and_the_record_is_kept(monkeypatch):
    response = ask(monkeypatch, DETECTIONS, threats=threat(), detections=row(
        LastThreatStatusChangeTime="'not a time'", InitialDetectionTime='$null'))
    assert (response.items[0].changed_at, response.items[0].detected_at) == (None, None)
    assert problems(response) == [('defender_records', 'invalid_data', 'Detection times that could not be read: 1.')]


def test_unresolved_threats_are_kept_first(monkeypatch):
    old = row(99, ThreatStatusID='[byte]5', LastThreatStatusChangeTime="[datetime]'2020-01-01T00:00:00Z'")
    blocked = row(7, ThreatStatusID='[byte]6').strip()
    started = time.monotonic()
    response = ask(monkeypatch, DETECTIONS, threats=threat() + threat(99),
                   detections=f'{old}foreach ($n in 1..100000) {{ {blocked} }}')
    seconds = time.monotonic() - started
    print(f'100,001 stand-in detections: {seconds:.0f} s, {len(response.items)} kept')
    assert len(response.items) == 200 and {item.threat_id for item in response.items} == {7, 99}
    messages = [item[2] for item in problems(response)]
    assert messages == ['99801 more detections left out: the limit is 200. Not confirmed as removed among them: 99801.']


def settings(ids='$null', actions='$null', **levels):
    values = {**dict.fromkeys(('Severe', 'High', 'Moderate', 'Low', 'Unknown'), '[byte]0'), **levels}
    fields = [f'{name}ThreatDefaultAction={value}' for name, value in values.items()]
    return (f"[pscustomobject]@{{{'; '.join(fields)}; ThreatIDDefaultAction_Ids={ids}; "
            f"ThreatIDDefaultAction_Actions={actions}; ExclusionPath=@('SECRET')}}")


UNCLEAR = 'Actions for threats that could not be understood: '


@pytest.mark.parametrize('values,expected,messages', [
    # Nothing is allowed on a normal PC, however the empty list looks.
    ({}, [], []), (dict(ids='@()', actions='@()'), [], []),
    # One, several, and the actions that remove a threat, with the types Defender uses.
    (dict(ids='[long[]]@(7)', actions='[byte[]]@(6)'), [(7, None, 6)], []),
    (dict(ids='[long[]]@(2147519003, 2, 3, 4, 5, 6, 7)', actions='[byte[]]@(6, 9, 11, 1, 2, 3, 10)'),
     [(2147519003, None, 6), (2, None, 9), (3, None, 11)], []),
    (dict(Severe='[byte]6', Low='[byte]9', Unknown='[byte]11', High='[byte]2'),
     [(None, 'severe', 6), (None, 'low', 9), (None, 'unknown', 11)], []),
    # Anything unclear is counted and never taken as the default.
    (dict(ids='[long[]]@(1, 2)', actions='[byte[]]@(8, 77)', High='$null', Low="'text'"), [], [UNCLEAR + '4.']),
    (dict(ids="@('text', 7)", actions='@(6, 6)'), [(7, None, 6)], [UNCLEAR + '1.']),
    (dict(ids='[long[]]@(1, 2)', actions='[byte[]]@(6)', Severe='[byte]6'), [(None, 'severe', 6)],
     ['The allowed threats could not be read: there is not one action for each threat.']),
])
def test_allowed_threats_and_levels(monkeypatch, values, expected, messages):
    response = ask(monkeypatch, ALLOWED, settings=settings(**values))
    assert [(item.threat_id, item.threat_level, item.action_id) for item in response.items] == expected
    assert [item[2] for item in problems(response)] == messages
    assert all(item[0] == 'defender_settings' for item in problems(response))
    assert 'SECRET' not in response.model_dump_json()


@pytest.mark.parametrize('body', ["throw 'private'", '', settings(
    Severe='$null', High='$null', Moderate='$null', Low='$null', Unknown='$null')])
def test_settings_that_cannot_be_read_are_an_issue(monkeypatch, body):
    response = ask(monkeypatch, ALLOWED, settings=body)
    assert response.items == [] and [item[0] for item in problems(response)] == ['defender_allowed']
    assert 'private' not in response.model_dump_json()


def test_allowed_threats_are_kept_when_no_level_has_a_value(monkeypatch):
    response = ask(monkeypatch, ALLOWED, settings=settings(
        ids='[long[]]@(7)', actions='[byte[]]@(6)', Severe='$null', High='$null', Moderate='$null', Low='$null',
        Unknown='$null'))
    assert [(item.threat_id, item.action_id) for item in response.items] == [(7, 6)]
    assert [item[2] for item in problems(response)] == [f'{UNCLEAR}5.']


def test_very_long_allow_list_is_cut_and_counted(monkeypatch):
    response = ask(monkeypatch, ALLOWED, settings=settings(
        ids='[long[]](1..20000)', actions='[byte[]](1..20000 | ForEach-Object { 6 })', Severe='[byte]6'))
    assert len(response.items) == 5000 and response.items[0].threat_level == 'severe'
    assert [item[2] for item in problems(response)] == ['15001 more allowed threats left out: the limit is 5000.']
