"""Actual files and literal terminal rendering at report boundaries."""
from io import StringIO
import json
from pathlib import Path

import pytest
from rich.console import Console

from defender_data import add_defender
from irsnapshot.models import InvestigationReport, SystemSnapshot


def report_for(data):
    from irsnapshot.models import summarize_defender, summarize_files
    from irsnapshot.analyzers.network import correlate_network
    from irsnapshot.analyzers.process_tree import build_process_tree
    from irsnapshot.correlation.timeline import build_timeline
    from irsnapshot.models import AnalysisResult, MalwareListCheck
    snapshot = SystemSnapshot.model_validate(data)
    analysis = AnalysisResult(snapshot_id=snapshot.snapshot_id, ruleset_version='1.0.0', complete=True,
        process_tree=build_process_tree(snapshot.processes), network_links=correlate_network(snapshot),
        timeline=build_timeline(snapshot), file_check=summarize_files(snapshot), defender_check=summarize_defender(snapshot),
        malware_list=MalwareListCheck(state='not_supplied'))
    return InvestigationReport(snapshot=snapshot, analysis=analysis)


def test_json_roundtrip_no_clobber_and_explicit_overwrite(snapshot_data, tmp_path):
    from irsnapshot.reporting.json_report import write_json_report
    report = report_for(snapshot_data)
    path = tmp_path / 'analysis.json'
    write_json_report(report, path)
    assert InvestigationReport.model_validate_json(path.read_bytes()) == report
    path.write_text('existing evidence')
    with pytest.raises(FileExistsError): write_json_report(report, path)
    assert path.read_text() == 'existing evidence'
    write_json_report(report, path, overwrite=True)
    assert json.loads(path.read_text())['snapshot'] == report.snapshot.model_dump(mode='json')
    assert sorted(p.name for p in tmp_path.iterdir()) == ['analysis.json']


def test_failed_publication_and_size_limit_preserve_destination(snapshot_data, tmp_path, monkeypatch):
    from irsnapshot.reporting import json_report
    import irsnapshot.storage as storage
    report = report_for(snapshot_data)
    path = tmp_path / 'out.json'
    path.write_text('original')
    def fail(*args): raise OSError('publication unavailable')
    monkeypatch.setattr(storage.os, 'replace', fail)
    with pytest.raises(OSError): json_report.write_json_report(report, path, overwrite=True)
    assert path.read_text() == 'original'
    assert list(tmp_path.iterdir()) == [path]
    monkeypatch.setattr(json_report, 'MAX_REPORT_BYTES', 5)
    with pytest.raises(ValueError, match='size limit'):
        json_report.write_json_report(report, path, overwrite=True)
    assert path.read_text() == 'original'


def test_report_revalidation_prevents_output(snapshot_data, tmp_path):
    from irsnapshot.reporting.json_report import write_json_report
    report = report_for(snapshot_data)
    report.snapshot.processes[0].pid = -1
    path = tmp_path / 'out.json'
    with pytest.raises(ValueError): write_json_report(report, path)
    assert not path.exists()


def test_console_literal_controls_coverage_and_no_findings(snapshot_data):
    from irsnapshot.reporting.console import render_console
    snapshot_data['system']['hostname'] = '[link=https://evil.invalid]host[/link]\x1b[2J\rBAD'
    report = report_for(snapshot_data)
    output = StringIO()
    render_console(report, Console(file=output, width=150, color_system=None))
    text = output.getvalue()
    assert '[link=https://evil.invalid]host[/link]\\x1b[2J\\rBAD' in text
    assert '\x1b' not in text and '\r' not in text
    for name in ['system', 'processes', 'network', 'users', 'services', 'scheduled_tasks', 'persistence']:
        assert name in text
    assert 'No findings' in text and 'clean host' in text and 'complete coverage' in text
    assert 'UTC' in text and 'pid_match' in text and 'Processes' in text


def test_console_no_system_and_partial_tree(snapshot_data):
    from irsnapshot.reporting.console import render_console
    snapshot_data['system'] = None
    run = next(r for r in snapshot_data['collector_runs'] if r['collector'] == 'system')
    run.update(status='failed', item_count=0, issues=[dict(collector='system', category='unavailable', message='No access', observed_at=run['finished_at'])])
    report = report_for(snapshot_data)
    # A report can contain a valid partial tree supplied by another producer.
    report.analysis.process_tree.nodes.clear()
    report.analysis.process_tree.root_ids.clear()
    output = StringIO()
    render_console(report, Console(file=output, width=120, color_system=None))
    assert 'System information unavailable' in output.getvalue()
    assert 'failed' in output.getvalue() and 'No access' in output.getvalue()
    assert 'not represented in tree' in output.getvalue()


def test_literal_finding_evidence_and_issue_rendering(snapshot_data):
    from irsnapshot.reporting.console import render_console
    from irsnapshot.models import AnalysisIssue, EvidenceItem, Finding
    from irsnapshot.severity import Severity
    from uuid import UUID
    report = report_for(snapshot_data)
    process = report.snapshot.processes[0]
    payload = '[red]evidence[/red]\x1b]8;;https://evil.invalid\x07'
    report.analysis.findings = [Finding(finding_id=UUID(int=8888), rule_id='X001', title=payload,
        severity=Severity.HIGH, description=payload, artifact_ids=[process.artifact_id],
        evidence=[EvidenceItem(artifact_id=process.artifact_id, field=payload, value=payload, explanation=payload)])]
    report.analysis.complete = False
    report.analysis.issues = [AnalysisIssue(component=payload, message=payload)]
    output = StringIO()
    render_console(report, Console(file=output, width=160, color_system=None))
    text = output.getvalue()
    assert '[red]evidence[/red]' in text and '\\x1b' in text
    assert '\x1b' not in text and '\x07' not in text
    assert 'INCOMPLETE' in text and 'high=1' in text


def test_report_publication_no_clobber_competing_writers(snapshot_data, tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from irsnapshot.reporting.json_report import write_json_report
    report = report_for(snapshot_data)
    path = tmp_path / 'race.json'
    def write(_):
        try:
            write_json_report(report, path)
            return True
        except FileExistsError:
            return False
    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = list(pool.map(write, range(4)))
    assert outcomes.count(True) == 1
    assert InvestigationReport.model_validate_json(path.read_bytes()) == report
    assert list(tmp_path.iterdir()) == [path]


def test_successful_empty_inventories_show_ok_coverage(snapshot_data):
    from irsnapshot.reporting.console import render_console
    for name in ['processes', 'network', 'users', 'services', 'scheduled_tasks', 'persistence']:
        snapshot_data[name] = []
    for run in snapshot_data['collector_runs']:
        if run['collector'] != 'system':
            run.update(status='ok', item_count=0, issues=[])
    output = StringIO()
    render_console(report_for(snapshot_data), Console(file=output, width=160, color_system=None))
    text = output.getvalue()
    assert 'processes: ok; 0 items' in text and 'network: ok; 0 items' in text
    assert 'No network items captured; see collection status for coverage.' in text


def test_json_unicode_missing_parent_and_no_clobber_symlink(snapshot_data, tmp_path):
    from irsnapshot.reporting.json_report import write_json_report
    snapshot_data['system']['hostname'] = '实验-LAB'
    report = report_for(snapshot_data)
    with pytest.raises(FileNotFoundError): write_json_report(report, tmp_path / 'missing' / 'report.json')
    path = tmp_path / 'real.json'
    write_json_report(report, path)
    assert '实验-LAB' in path.read_text(encoding='utf-8')
    original = path.read_bytes()
    alias = tmp_path / 'alias.json'
    alias.symlink_to(path)
    with pytest.raises(FileExistsError): write_json_report(report, alias)
    assert path.read_bytes() == original and alias.is_symlink()


def test_correlations_show_literal_process_names_pids_and_plain_ids(snapshot_data):
    from irsnapshot.reporting.console import render_console
    from irsnapshot.correlation.relationships import correlate_findings
    from irsnapshot.models import EvidenceItem, Finding
    from irsnapshot.severity import Severity
    from uuid import UUID
    snapshot_data['processes'][0]['name'] = '[red]owner[/red]\x1b[2J'
    report = report_for(snapshot_data)
    process = report.snapshot.processes[0]
    report.analysis.findings = [Finding(finding_id=UUID(int=8889), rule_id='X001', title='Owner mapping',
        severity=Severity.LOW, description='Synthetic mapping', artifact_ids=[process.artifact_id],
        evidence=[EvidenceItem(artifact_id=process.artifact_id, field='name', value=process.name, explanation='Captured process')])]
    report.analysis.finding_context = correlate_findings(report.analysis.findings, report.analysis.process_tree, report.analysis.network_links)
    output = StringIO()
    render_console(report, Console(file=output, width=240, color_system=None))
    text = output.getvalue()
    assert f'Processes: [red]owner[/red]\\x1b[2J (PID {process.pid}; {process.artifact_id})' in text
    assert f'owner: [red]owner[/red]\\x1b[2J (PID {process.pid}; {process.artifact_id})' in text
    assert "UUID('" not in text and '\x1b' not in text


def p001_report(data, text=None, value=None):
    """Analyze one invented encoded command, given as text or as a raw option value."""
    from base64 import b64encode
    from irsnapshot.analyzers.engine import analyze_snapshot
    data['processes'][0].update(name='powershell.exe', executable='C:\\Example\\powershell.exe', command_line=[
        'powershell.exe', '-EncodedCommand', value or b64encode(text.encode('utf-16-le')).decode()])
    snapshot = SystemSnapshot.model_validate(data)
    report = InvestigationReport(snapshot=snapshot, analysis=analyze_snapshot(snapshot))
    assert 'IRS-P001' in [finding.rule_id for finding in report.analysis.findings]
    return report


def console_text(report, width=100):
    from irsnapshot.reporting.console import render_console
    output = StringIO()
    render_console(report, Console(file=output, width=width, color_system=None))
    return output.getvalue()


def test_console_shows_technique_steps_and_decoded_lines(snapshot_data):
    text = console_text(p001_report(snapshot_data, 'Write-Output "one"\r\n\r\n  Write-Output "[bold]\u202e\x00"'))
    assert '  MITRE technique: T1027.010 Command Obfuscation\n' in text
    assert '  What to check next:\n    1. Read the decoded command' in text
    assert '\n    3. Ask the owner' in text
    assert ('  Decoded command. Do not paste into PowerShell:\n'
            '    | Write-Output "one"\n    | \n    |   Write-Output "[bold]\\u202e\\x00"\n') in text
    assert '\u202e' not in text and '\x00' not in text


def test_console_marks_every_wrapped_decoded_row(snapshot_data):
    text = console_text(p001_report(snapshot_data, 'Write-Output ' + 'No findings. ' * 30 + 'x' * 300), width=60)
    block = text.split('Do not paste into PowerShell:\n', 1)[1].split('\n  0', 1)[0].splitlines()
    assert len(block) > 10
    assert all(row.startswith('    | ') and len(row) <= 60 for row in block)


def test_console_shows_a_bounded_number_of_decoded_rows(snapshot_data):
    from irsnapshot.reporting.console import MAX_DECODED_ROWS
    exact = console_text(p001_report(snapshot_data, '\n' * (MAX_DECODED_ROWS - 1)))
    assert exact.count('\n    | ') == MAX_DECODED_ROWS and 'Decoded command cut' not in exact
    long = p001_report(snapshot_data, 'Write-Output 1\n' * 800)
    text = console_text(long)
    assert text.count('\n    | ') == MAX_DECODED_ROWS
    assert f'  Decoded command cut after {MAX_DECODED_ROWS} rows. The JSON and HTML reports have all of it.\n' in text
    item = next(item for finding in long.analysis.findings for item in finding.evidence if item.field == 'decoded_command')
    assert item.value.count('Write-Output') == 800


def test_console_explains_an_undecoded_value_without_a_block(snapshot_data):
    text = console_text(p001_report(snapshot_data, value='not*valid*text'), width=200)
    assert 'decoded_command: Not decoded: the value is not valid encoded text.' in text
    assert 'Do not paste' not in text and 'null' not in text


def test_console_omits_empty_technique_and_steps(snapshot_data):
    report = p001_report(snapshot_data, 'Write-Output "x"')
    for finding in report.analysis.findings:
        finding.mitre_technique, finding.next_steps = None, []
    text = console_text(report)
    assert 'MITRE technique' not in text and 'What to check next' not in text


@pytest.mark.parametrize('encoding', ['cp1252', 'cp437', 'ascii', 'utf-8'])
def test_console_writes_to_streams_with_limited_encodings(snapshot_data, encoding):
    from io import BytesIO, TextIOWrapper
    from irsnapshot.reporting.console import render_console
    snapshot_data['system']['hostname'] = '实验-LAB'
    child = {**snapshot_data['processes'][0], 'artifact_id': '00000000-0000-0000-0000-00000000abcd',
             'pid': 9001, 'ppid': snapshot_data['processes'][0]['pid'], 'name': '工具😀.exe',
             'created_at': snapshot_data['processes'][0]['observed_at']}
    snapshot_data['processes'].append(child)
    next(run for run in snapshot_data['collector_runs'] if run['collector'] == 'processes')['item_count'] += 1
    report = p001_report(snapshot_data, 'Write-Output "Ω 😀"')
    raw = BytesIO()
    stream = TextIOWrapper(raw, encoding=encoding, errors='strict')
    render_console(report, Console(file=stream, width=200, color_system=None))
    stream.flush()
    text = raw.getvalue().decode(encoding)
    if encoding == 'utf-8':
        assert 'Host: 实验-LAB' in text and '└── 工具😀.exe (PID 9001)' in text and '| Write-Output "Ω 😀"' in text
    else:
        assert 'Host: \\u5b9e\\u9a8c-LAB' in text
        assert '-- \\u5de5\\u5177\\U0001f600.exe (PID 9001)' in text
        assert '\\U0001f600"' in text


@pytest.mark.parametrize('width', [40, 80, 120])
def test_wrapped_evidence_is_marked(snapshot_data, width):
    forged = 'Persistence inventory: 0 entries; all sources ok'
    snapshot_data['system']['hostname'] = 'x' * 10 + ' ' * width + forged
    snapshot_data['processes'][0]['name'] = 'a.exe' + ' ' * width + '├── forged.exe (PID 4)'
    lines = console_text(report_for(snapshot_data), width).splitlines()
    assert not [line for line in lines if line.startswith(forged[:20]) and 'all sources ok' in line]
    assert not [line for line in lines if line.strip().startswith('├── forged')]
    assert [line for line in lines if line.startswith('    > ' + forged[:20])]
    assert [line for line in lines if '> ├── forged' in line]
    assert max(map(len, lines)) <= width


def widest(text):
    """Columns when a console uses two for everything but ASCII. The lines of the process tree use one."""
    return sum(1 if char.isascii() or char in '│├└─' else 2 for char in text)


# Skin tone, vowel parts, tone mark, accent, Thai and Hindi vowel signs, boxed letter, Cyrillic, Chinese.
@pytest.mark.parametrize('char', [
    '\U0001f3fb', '\u1161', '\ud7b0', '\u302e', '\u0301', '\u0e35', '\u093f', '\U0001f130', '\u042f', '\u6f22'])
@pytest.mark.parametrize('width', [40, 120])
def test_rows_fit_when_a_console_draws_characters_wide(snapshot_data, char, width):
    value = 'x' * (width // 2) + char * width + 'the end'
    snapshot_data['system']['hostname'] = value
    report = p001_report(snapshot_data, value)
    report.snapshot.processes[0].name = value
    lines = console_text(report, width).splitlines()
    assert max(map(widest, lines)) <= width
    # Nothing is lost: the host and the decoded command each show every copy.
    host = lines[2:next(n for n, line in enumerate(lines) if line.startswith('Collector identity'))]
    decoded = [line for line in lines if line.startswith('    | ')]
    assert ''.join(host).count(char) == ''.join(decoded).count(char) == width


@pytest.mark.parametrize('text,width,rows', [
    ('', 10, ['']),
    ('one two three', 8, ['one two ', 'three']),
    ('one' + ' ' * 20 + 'two' + ' ' * 20, 6, ['one', 'two']),
    ('  abcdefghij', 6, ['  abcd', 'efghij']),
    ('ab abcdefghij', 6, ['ab ', 'abcdef', 'ghij']),
    ('\u042f' * 5, 4, ['\u042f' * 2, '\u042f' * 2, '\u042f']),
    # A mark stays with its letter, unless there are more than fit in a row.
    ('abce\u0301', 5, ['abc', 'e\u0301']),
    ('a' + '\u0301' * 4, 5, ['a' + '\u0301' * 2, '\u0301' * 2]),
    ('ab\u0301\u0301', 4, ['a', 'b\u0301', '\u0301']),
    ('\u6f22' * 2, 1, ['\u6f22', '\u6f22']),
])
def test_split_rows(text, width, rows):
    from irsnapshot.reporting.process_tree import split_rows
    assert split_rows(text, width) == rows


@pytest.mark.parametrize(('width', 'indented'), [(24, 1), (40, 5), (41, 5), (60, 10), (80, 10), (200, 10)])
def test_console_keeps_every_name_of_a_deep_tree(process_factory, width, indented):
    from irsnapshot.analyzers.process_tree import build_process_tree
    from irsnapshot.reporting.process_tree import render_process_tree
    records = [process_factory(pid, pid - 1 or None, f'proc{pid}.exe') for pid in range(1, 31)]
    records.append(process_factory(99, 29, 'sibling.exe'))
    output = StringIO()
    tree = render_process_tree(build_process_tree(records), records, width=width)
    Console(file=output, width=width, color_system=None).print(tree)
    shown = ''.join(char for char in output.getvalue() if char not in ' >│├└─\n')
    expected = [f'[level{pid};parentPID{pid - 1}]' * (pid > indented) + f'proc{pid}.exe(PID{pid})' for pid in range(1, 31)]
    assert shown == 'Processes' + ''.join(expected) + '[level30;parentPID29]sibling.exe(PID99)'


def test_console_report_fits_the_tree_to_its_width(snapshot_data, process_factory):
    snapshot_data['processes'] = [process_factory(pid, pid - 1 or None, f'proc{pid}.exe').model_dump(mode='json')
                                  for pid in range(1, 31)]
    snapshot_data['network'] = []
    for run in snapshot_data['collector_runs']:
        run['item_count'] = {'processes': 30, 'network': 0}.get(run['collector'], run['item_count'])
    lines = console_text(report_for(snapshot_data), 40).splitlines()
    tree = ''.join(lines[lines.index('Processes'):]).translate({ord(char): None for char in ' >│├└─'})
    assert all(f'proc{pid}.exe(PID{pid})' in tree for pid in range(1, 31))


def files_report(data, files, status='ok', issues=()):
    """Analyze sample data as a 1.1 snapshot with these file records."""
    from uuid import UUID
    end = data['finished_at']
    data['schema_version'] = '1.1'
    data['files'] = [{'artifact_id': str(UUID(int=9000 + number)), 'observed_at': end, **item}
                     for number, item in enumerate(files)]
    data.update(add_defender(data))
    data['collector_runs'].append({
        'collector': 'files', 'status': status, 'started_at': end, 'finished_at': end, 'item_count': len(files),
        'scope': ['fixture'], 'issues': [{'collector': 'files', 'category': 'unavailable', 'message': text,
                                          'observed_at': end} for text in issues]})
    return report_for(data)


def files_part(text):
    return text.split('\nFiles\n', 1)[1].split('\nFactual timeline', 1)[0]


def test_console_lists_read_files_and_counts_unread_files_without_a_path(snapshot_data):
    process = snapshot_data['processes'][0]['artifact_id']
    entry = snapshot_data['persistence'][0]
    unread = dict(state='not_read', source_artifact_ids=[entry['artifact_id']])
    text = console_text(files_report(snapshot_data, [
        dict(unread, reason='not_found', path='C:\\Example\\cmd.exe'),
        dict(state='read', path='C:\\Windows\\cmd.exe', opened_path='D:\\cmd.exe', size=1536, sha256='ab' * 32,
             source_artifact_ids=[process, entry['artifact_id']]),
        dict(unread, reason='com_task'), dict(unread, reason='com_task'), dict(unread, reason='service_dll'),
    ]), width=200)
    assert ('Collection coverage\n  Files: 1 read, 4 not read (2 COM tasks, 1 not found, 1 service DLL).' in text)
    files = files_part(text)
    assert 'It may not be the file that the program started from.' in files.replace('\n    > ', '')
    assert (f'  Path: C:\\Windows\\cmd.exe\n    Opened path: D:\\cmd.exe\n    SHA-256: {"ab" * 32}\n'
            f'    Size: 1.5 KiB (1,536 bytes)\n    Sources: explorer.exe (PID 400), {entry["entry_name"]} (service)\n'
            '    Only the launcher was checked. What it runs was not.\n'
            '  Path: C:\\Example\\cmd.exe\n    Not read: there was no file at this path during collection.\n'
            f'    Sources: {entry["entry_name"]} (service)\n'
            '  Not read, no path to show: 2 COM tasks, 1 service DLL') in files


def test_console_limits_listed_sources_and_says_when_nothing_was_read(snapshot_data, process_factory):
    snapshot_data['processes'] = [process_factory(number, name='svchost.exe').model_dump(mode='json') for number in range(150)]
    next(run for run in snapshot_data['collector_runs'] if run['collector'] == 'processes')['item_count'] = 150
    sources = [item['artifact_id'] for item in snapshot_data['processes']]
    files = files_part(console_text(files_report(snapshot_data, [
        dict(state='not_read', reason='in_use', path='C:\\a.exe', source_artifact_ids=sources),
        dict(state='not_read', reason='in_use', path='C:\\b.exe', source_artifact_ids=sources[:5])],
        'partial', ['Some files were not read.']), width=250))
    assert 'No files were read.' in files
    assert 'svchost.exe (PID 4) and 145 more\n' in files and files.count(' more') == 1
    assert files.count('(PID ') == 10


@pytest.mark.parametrize('width', [40, 80, 120])
def test_console_file_text_cannot_pass_for_a_report_line(snapshot_data, width):
    forged = ' ' * width + 'No findings. All sources ok'
    snapshot_data['processes'][0]['name'] = '[red]x\x1b[2J' + forged
    files = files_part(console_text(files_report(snapshot_data, [dict(
        state='read', path='C:\\x\n\u202e' + forged, opened_path='[link=https://evil.invalid]' + forged, size=1,
        sha256='ab' * 32, source_artifact_ids=[snapshot_data['processes'][0]['artifact_id']])]), width))
    assert '\x1b' not in files and '\u202e' not in files
    assert '[red]x\\x1b[2J' in files and 'C:\\x\\n\\u202e' in files
    assert not any(row.lstrip().startswith(('No findings', 'All sources')) for row in files.split('\n'))
    if width >= 80:
        assert 'ab' * 32 in files


@pytest.mark.parametrize('state,expected', [
    ('skipped', 'Files were not checked because this step was skipped by request. No SHA-256 was recorded.'),
    ('failed', 'Files could not be checked. No SHA-256 was recorded.'),
    ('not_captured', 'This snapshot was made before file checks existed. No SHA-256 was recorded.'),
])
def test_console_says_why_there_are_no_files(snapshot_data, state, expected):
    report = report_for(snapshot_data) if state == 'not_captured' else files_report(snapshot_data, [], state, ['x'])
    assert files_part(console_text(report, width=200)) == f'  {expected}'


@pytest.mark.parametrize('size,expected', [
    (0, '0 bytes'), (1, '1 byte'), (1023, '1,023 bytes'), (1024, '1.0 KiB (1,024 bytes)'),
    (1024 ** 2 - 1, '1.0 MiB (1,048,575 bytes)'), (512 * 1024 ** 2, '512.0 MiB (536,870,912 bytes)'),
    (1024 ** 4, '1.0 TiB (1,099,511,627,776 bytes)'), (2 ** 63, '8,192.0 PiB (9,223,372,036,854,775,808 bytes)'),
])
def test_file_sizes_are_readable_and_exact(size, expected):
    from irsnapshot.reporting.coverage import size_text
    assert size_text(size) == expected
