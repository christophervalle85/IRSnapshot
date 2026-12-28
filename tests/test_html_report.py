"""Standalone analyst reporting and safe publication contracts."""
from base64 import b64encode
from html import unescape
import json
from html.parser import HTMLParser
from pathlib import Path
from uuid import UUID

import pytest

from defender_data import add_defender
from irsnapshot.analyzers.engine import analyze_snapshot
from irsnapshot.models import AnalysisIssue, CollectionStatus, EvidenceItem, Finding, InvestigationReport, SystemSnapshot
from irsnapshot.severity import Severity
from irsnapshot.storage import load_snapshot

ROOT = Path(__file__).resolve().parents[1]


def report_for(snapshot, malware_list=None):
    return InvestigationReport(snapshot=snapshot, analysis=analyze_snapshot(snapshot, malware_list=malware_list))


class Document(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.tags = []
        self.ids = []
        self.links = []
        self.text = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        attrs = dict(attrs)
        if 'id' in attrs:
            self.ids.append(attrs['id'])
        if tag == 'a':
            self.links.append(attrs.get('href', ''))
        assert not any(key.startswith('on') for key in attrs)
        assert not any(key in attrs for key in ['src', 'srcdoc'])

    def handle_data(self, data):
        self.text.append(data)


@pytest.mark.parametrize('sample,partial,findings', [('benign', False, False), ('review', False, True), ('partial', True, True),
                                                     ('malware', False, True)])
def test_sample_report_is_complete_static_and_deterministic(sample, partial, findings):
    from irsnapshot.reporting.html_report import render_html
    report = report_for(load_snapshot(ROOT / f'samples/{sample}.snapshot.json'))
    rendered = render_html(report)
    assert rendered == render_html(report)
    document = Document(rendered)
    text = ''.join(document.text)
    assert all(link.startswith('#') and link[1:] in document.ids for link in document.links)
    assert len(document.ids) == len(set(document.ids))
    assert not {'script', 'iframe', 'object', 'embed', 'link', 'img'} & set(document.tags)
    assert {'nav', 'main', 'section', 'details', 'summary', 'table', 'style'} <= set(document.tags)
    for label in ['Host Investigation Report', 'Summary', 'Findings', 'Scope and limitations', 'System and identity', 'Process relationships', 'Processes in findings', 'Network connections', 'Startup items and services', 'Microsoft Defender', 'Files', 'Event timeline', 'Collection and analysis issues', 'Source records', 'UTC']:
        assert label in text
    assert ('This report is incomplete.' in text) == partial
    assert ('The analysis identified no findings.' in text) != findings
    if not findings:
        assert 'This does not prove that the computer is clean.' in text
    for name in ['System', 'Processes', 'Network', 'Users', 'Services', 'Scheduled tasks', 'Persistence']:
        assert name in text


@pytest.mark.parametrize('captured,shown', [('11 10.0.26200 SP0', 'Windows 11 10.0.26200 SP0'),
                                            ('Windows 11', 'Windows 11')])
def test_report_details_name_windows_once(snapshot_data, captured, shown):
    # Windows collection stores the release and build without the word Windows.
    from irsnapshot.reporting.html_report import render_html
    snapshot_data['system'].update(hostname='EXAMPLE-PC', windows_version=captured)
    rendered = render_html(report_for(SystemSnapshot.model_validate(snapshot_data)))
    assert f'<th scope="row">Computer</th><td>EXAMPLE-PC, {shown}</td>' in rendered


def test_untrusted_fields_issues_and_raw_task_service_evidence_are_literal(snapshot_data):
    from irsnapshot.reporting.html_report import render_html
    payload = '<script>alert(1)</script><img src="https://evil.invalid" onerror="x">'
    snapshot_data['system']['hostname'] = payload
    snapshot_data['processes'][0]['name'] = payload
    snapshot_data['processes'][0]['command_line'] = [payload, 'https://evil.invalid']
    for service in snapshot_data['services']:
        service['command'] = payload
    for task in snapshot_data['scheduled_tasks']:
        task['actions'][0]['arguments'] = payload
    report = report_for(SystemSnapshot.model_validate(snapshot_data))
    process = report.snapshot.processes[0]
    report.analysis.findings = [Finding(finding_id=UUID(int=999), rule_id=payload, title=payload,
        severity=Severity.HIGH, description=payload, artifact_ids=[process.artifact_id],
        evidence=[EvidenceItem(artifact_id=process.artifact_id, field=payload, value=payload, explanation=payload)])]
    report.analysis.finding_context = []
    report.analysis.complete = False
    report.analysis.issues = [AnalysisIssue(component=payload, message=payload)]
    rendered = render_html(report)
    document = Document(rendered)
    assert payload in ''.join(document.text)
    assert '<script>' not in rendered and '<img ' not in rendered
    assert all(link.startswith('#') for link in document.links)
    assert '&lt;script&gt;' in rendered
    assert ('This report is incomplete. Part of the analysis did not finish, program files were not checked, no files were '
            'compared with a known-malware list and Microsoft Defender was not checked, so findings may be missing.'
            ) in ''.join(document.text)
    assert 'Some rules did not complete.' in ''.join(document.text)
    assert json.dumps(report.snapshot.scheduled_tasks[0].model_dump(mode='json'), ensure_ascii=False, indent=2) in ''.join(document.text)


def test_severity_order_uncertainty_and_unassociated_network(snapshot_data):
    from irsnapshot.reporting.html_report import render_html
    report = report_for(SystemSnapshot.model_validate(snapshot_data))
    process = report.snapshot.processes[0]
    report.analysis.findings = [Finding(finding_id=UUID(int=i), rule_id=f'T{i}', title=title,
        severity=severity, description='Synthetic', artifact_ids=[process.artifact_id],
        evidence=[EvidenceItem(artifact_id=process.artifact_id, field='name', value='x', explanation='Synthetic')])
        for i, title, severity in [(1, 'Low priority fixture', Severity.LOW), (2, 'Critical priority fixture', Severity.CRITICAL)]]
    report.analysis.finding_context = []
    report.analysis.network_links = []
    report.analysis.process_tree.nodes = []
    report.analysis.process_tree.root_ids = []
    text = ''.join(Document(render_html(report)).text)
    assert text.index('Critical priority fixture') < text.index('Low priority fixture')
    assert 'Not represented in tree' in text
    assert 'Not available' in section(render_html(report), 'network')
    assert report.snapshot.network[0].local.address in text
    assert 'Reported' in text and 'Observed' in text


def test_deep_ancestry_renders_iteratively(snapshot_data, process_factory):
    from irsnapshot.reporting.html_report import render_html
    snapshot = SystemSnapshot.model_validate(snapshot_data)
    snapshot.processes = [process_factory(i, i - 1 if i else None, f'process-{i}') for i in range(1300)]
    run = next(run for run in snapshot.collector_runs if run.collector == 'processes')
    run.item_count = 1300
    rendered = render_html(report_for(snapshot))
    assert 'process-1299' in rendered
    assert 'Depth 1299' in rendered


def test_html_atomic_no_clobber_size_validation_and_failure(snapshot_data, tmp_path, monkeypatch):
    from irsnapshot.reporting import html_report
    import irsnapshot.storage as storage
    report = report_for(SystemSnapshot.model_validate(snapshot_data))
    output = tmp_path / 'report.html'
    html_report.write_html_report(report, output)
    original = output.read_bytes()
    with pytest.raises(FileExistsError):
        html_report.write_html_report(report, output)
    def fail(*args):
        raise OSError('publication unavailable')
    monkeypatch.setattr(storage.os, 'replace', fail)
    with pytest.raises(OSError):
        html_report.write_html_report(report, output, overwrite=True)
    assert output.read_bytes() == original
    monkeypatch.setattr(html_report, 'MAX_REPORT_BYTES', 50)
    with pytest.raises(ValueError, match='size limit'):
        html_report.write_html_report(report, output, overwrite=True)
    assert output.read_bytes() == original
    report.snapshot.processes[0].pid = -1
    with pytest.raises(ValueError):
        html_report.render_html(report)
    assert list(tmp_path.iterdir()) == [output]


def test_empty_and_unavailable_inventory_states(snapshot_data):
    from irsnapshot.reporting.html_report import render_html
    for name in ['processes', 'network', 'users', 'services', 'scheduled_tasks', 'persistence']:
        snapshot_data[name] = []
        run = next(r for r in snapshot_data['collector_runs'] if r['collector'] == name)
        run.update(item_count=0, status='ok', issues=[])
    snapshot_data['system'] = None
    run = next(r for r in snapshot_data['collector_runs'] if r['collector'] == 'system')
    run.update(item_count=0, status='failed', issues=[dict(collector='system', category='unavailable', message='Missing system', observed_at=run['finished_at'])])
    text = ''.join(Document(render_html(report_for(SystemSnapshot.model_validate(snapshot_data)))).text)
    assert 'System information unavailable' in text
    assert 'No network items captured' in text and 'No processes captured' in text
    assert 'Missing system' in text and 'This report is incomplete.' in text


@pytest.mark.parametrize('status', ['failed', 'partial'])
def test_empty_incomplete_network_exposes_status_and_coverage_link(status):
    from irsnapshot.reporting.html_report import render_html
    report = report_for(load_snapshot(ROOT / 'samples/partial.snapshot.json'))
    assert not report.snapshot.network
    run = next(run for run in report.snapshot.collector_runs if run.collector == 'network')
    run.status = status
    rendered = render_html(report)
    network = rendered.split('<section id="network">', 1)[1].split('</section>', 1)[0]
    assert 'Source status:' in ''.join(Document(network).text)
    assert status in ''.join(Document(network).text)
    assert '#coverage-network' in Document(network).links
    assert 'coverage-network' in Document(rendered).ids


def decoded_report(snapshot_data, value):
    snapshot_data['processes'][0].update(name='powershell.exe', executable='C:\\Example\\powershell.exe',
                                         command_line=['powershell.exe', '-EncodedCommand', value])
    return report_for(SystemSnapshot.model_validate(snapshot_data))


def encode(text):
    return b64encode(text.encode('utf-16-le')).decode()


def finding_html(rendered):
    return rendered.split('<article id="finding-', 1)[1].split('</article>', 1)[0]


def decoded_block(rendered):
    return unescape(finding_html(rendered).split('<pre>\n', 1)[1].split('</pre>', 1)[0])


def test_decoded_command_is_open_readable_and_shown_once(snapshot_data):
    from irsnapshot.reporting.html_report import render_html
    rendered = render_html(decoded_report(snapshot_data, encode('\r\nWrite-Output "one"\r\n\t  Write-Output "实验 café 😀"')))
    finding = finding_html(rendered)
    assert decoded_block(rendered) == '\nWrite-Output "one"\n\t  Write-Output "实验 café 😀"'
    assert finding.index('MITRE ATT&amp;CK technique: T1027.010') < finding.index('Recommended actions') < finding.index('Decoded command') < finding.index('<h4>Evidence</h4>') < finding.index('<details')
    assert '<strong>Do not paste into PowerShell.</strong> Decoded from the captured command line.' in finding
    assert 'decoded_command' not in finding and finding.count('实验') == 1


def test_next_steps_are_a_numbered_list_and_empty_metadata_has_no_heading(snapshot_data):
    from irsnapshot.reporting.html_report import render_html
    report = decoded_report(snapshot_data, encode('Write-Output "x"'))
    finding = finding_html(render_html(report))
    assert '<h4>Recommended actions</h4><ol class="actions"><li>Read the decoded command' in finding
    assert finding.count('<li>') == 3
    for item in report.analysis.findings:
        item.mitre_technique, item.next_steps = None, []
    finding = finding_html(render_html(report))
    assert 'Recommended actions' not in finding and '<ol>' not in finding and 'MITRE' not in finding


def test_undecoded_value_shows_its_reason_instead_of_null(snapshot_data):
    from irsnapshot.reporting.html_report import render_html
    finding = finding_html(render_html(decoded_report(snapshot_data, 'not*valid*text')))
    assert '<p class="small">Not decoded: the value is not valid encoded text. The original value is in the command_line evidence.</p>' in finding
    assert 'null' not in finding and 'Do not paste' not in finding


def test_partly_invalid_text_keeps_replacement_characters_and_says_so(snapshot_data):
    from irsnapshot.reporting.html_report import render_html
    value = b64encode('Write-Output "x"'.encode('utf-16-le') + b'\x07').decode()
    rendered = render_html(decoded_report(snapshot_data, value))
    assert decoded_block(rendered) == 'Write-Output "x"\ufffd'
    assert 'Some bytes were not valid text' in finding_html(rendered)


def test_decoded_markup_and_hidden_characters_stay_inert(snapshot_data):
    from irsnapshot.reporting.html_report import render_html
    marker = 'zq-marker'
    text = f'{marker} <script>alert(1)</script></pre> {{{{ 7*7 }}}} {{% if %}} [bold]x[/bold] \u202e\x00\u3164\ufe0f\U000e0100\rend'
    report = decoded_report(snapshot_data, encode(text))
    rendered = render_html(report)
    document = Document(rendered)
    assert 'script' not in document.tags
    assert decoded_block(rendered) == (
        f'{marker} <script>alert(1)</script></pre> {{{{ 7*7 }}}} {{% if %}} [bold]x[/bold] '
        '\\u202e\\x00\\u3164\\ufe0f\\U000e0100\\rend')
    assert not any(char in rendered for char in '\u202e\x00\u3164\ufe0f\U000e0100\r')
    assert not any(marker in value for value in document.ids + document.links)
    for finding in report.analysis.findings:
        assert marker not in ' '.join([finding.title, finding.description, *finding.next_steps])


def test_json_evidence_escapes_hidden_characters_and_stays_valid(snapshot_data):
    from irsnapshot.reporting.html_report import render_html
    name = '实验 café 😀 \u202e\u200b\x7f\u3164\ufe0f\U000e0100\n"\\'
    snapshot_data['users'][0]['name'] = name
    report = report_for(SystemSnapshot.model_validate(snapshot_data))
    rendered = render_html(report)
    block = unescape(rendered.split('<summary>Users and sessions', 1)[1].split('<pre>', 1)[1].split('</pre>', 1)[0])
    assert json.loads(block) == report.snapshot.users[0].model_dump(mode='json')
    assert '实验 café 😀 \\u202e\\u200b\\u007f\\u3164\\ufe0f\\udb40\\udd00\\n' in block
    assert block.startswith('{\n  "')


def test_hidden_characters_show_as_codes_outside_evidence_blocks_too(snapshot_data):
    from irsnapshot.reporting.html_report import render_html
    hidden = '\u202e\u2066\u200b\x7f\u3164'
    snapshot_data['system'].update(hostname=f'host{hidden}', collector_username=f'user{hidden}')
    snapshot_data['processes'][0].update(name=f'proc{hidden}.exe', executable=f'C:\\Example\\{hidden}.exe',
                                         username=f'owner{hidden}')
    snapshot_data['persistence'][0]['entry_name'] = f'entry{hidden}'
    run = next(run for run in snapshot_data['collector_runs'] if run['collector'] == 'network')
    run.update(status='partial', scope=[f'scope{hidden}'], issues=[{
        'collector': 'network', 'observed_at': run['finished_at'], 'category': 'invalid_data', 'field': f'field{hidden}',
        'target': f'target{hidden}', 'message': f'message{hidden}'}])
    rendered = render_html(report_for(SystemSnapshot.model_validate(snapshot_data)))
    assert not any(char in rendered for char in hidden)
    codes = '\\u202e\\u2066\\u200b\\x7f\\u3164'
    for label in ('host', 'user', 'proc', 'entry', 'Scope', 'field', 'target', 'message'):
        assert label + codes in rendered


def test_line_breaks_between_merged_descriptions_are_not_shown_as_codes(snapshot_data):
    from irsnapshot.reporting.html_report import render_html
    report = decoded_report(snapshot_data, encode('Write-Output 1'))
    report.analysis.findings[0].description = 'First reason.\nSecond reason.'
    assert 'First reason.\nSecond reason.' in render_html(report)


FORBIDDEN = {'clean', 'safe', 'trusted'}


def add_files(data, files, status='ok', issues=()):
    """Turn sample data into a 1.1 snapshot with these file records."""
    end = data['finished_at']
    data['schema_version'] = '1.1'
    data['files'] = [{'artifact_id': str(UUID(int=9000 + number)), 'observed_at': end, **item}
                     for number, item in enumerate(files)]
    data.update(add_defender(data))
    data['collector_runs'].append({
        'collector': 'files', 'status': status, 'started_at': end, 'finished_at': end, 'item_count': len(files),
        'scope': ['fixture'], 'issues': [{'collector': 'files', 'category': 'unavailable', 'message': text,
                                          'observed_at': end} for text in issues]})
    return data


def read_file(sources, path='C:\\Example\\app.exe', **fields):
    return {'source_artifact_ids': sources, 'state': 'read', 'path': path, 'size': 1536, 'sha256': 'ab' * 32, **fields}


def unread_file(sources, reason, **fields):
    return {'source_artifact_ids': sources, 'state': 'not_read', 'reason': reason, **fields}


def render(data, malware_list=None):
    from irsnapshot.reporting.html_report import render_html
    rendered = render_html(report_for(SystemSnapshot.model_validate(data), malware_list))
    document = Document(rendered)
    assert all(link.startswith('#') and link[1:] in document.ids for link in document.links)
    assert len(document.ids) == len(set(document.ids))
    return rendered


def section(rendered, name):
    return rendered.split(f'<section id="{name}">', 1)[1].split('</section>', 1)[0]


def text_of(html):
    return ''.join(Document(html).text)


def test_summary_says_what_was_not_checked(snapshot_data, other_list):
    from copy import deepcopy
    everything = [item['artifact_id'] for name in ('processes', 'persistence') for item in snapshot_data[name]]
    cases = [
        ([read_file(everything)], 'ok', '<p>All 9 evidence sources were read, and all checks ran. '),
        ([read_file(everything), unread_file(everything[:1], 'service_dll')], 'ok',
         '<p>No evidence source failed, but some program files were not read, so findings may be missing. '),
        ([read_file(everything), unread_file(everything[:1], 'in_use')], 'partial',
         '<span class="warn">This report is incomplete.</span> 1 of 9 evidence sources was not read completely '
         'and some program files were not read, so findings may be missing. '),
    ]
    for files, status, sentence in cases:
        rendered = render(add_files(deepcopy(snapshot_data), files, status, ['x'] if status != 'ok' else []), other_list)
        summary = section(rendered, 'summary')
        assert sentence in summary
        assert summary.index(sentence) < summary.index('Findings by severity') < summary.index('<th scope="row">Program files</th><td>1 read, ')
        assert ('and all checks ran' in rendered) == (status == 'ok' and len(files) == 1)
        assert '<a href="#files">Files</a>' in rendered


def test_files_section_shows_read_and_unread_files_with_sources(snapshot_data):
    process = snapshot_data['processes'][0]['artifact_id']
    entry = snapshot_data['persistence'][0]
    entry.update(kind='run_key', source_artifact_id=None)
    ident = entry['artifact_id']
    rendered = render(add_files(snapshot_data, [
        read_file([process, ident], opened_path='C:\\Real\\app.exe'),
        read_file([ident], 'C:\\Windows\\System32\\CMD.exe', size=1),
        unread_file([ident], 'too_large', path='C:\\Example\\powershell.exe', size=3 * 1024 ** 3),
        unread_file([ident], 'com_task'),
    ], 'partial', ['x']))
    files = section(rendered, 'files')
    text = text_of(files)
    for expected in ('It may not be the file that the program started from.', 'It does not say if the file is good or bad.',
                     'Complete list of files read · 2 items', 'C:\\Real\\app.exe', '1.5 KiB (1,536 bytes)', '1 byte',
                     'Not read: the file is larger than the size limit · 1 item', '3.0 GiB (3,221,225,472 bytes)',
                     'Not read: this scheduled task starts a COM component, not a file · 1 item', 'No path to show.'):
        assert expected in text
    assert files.count(f'<code>{"ab" * 32}</code>') == 2
    assert f'<a href="#artifact-{process}">explorer.exe (PID 400)</a>' in files
    assert files.count(f'<a href="#artifact-{ident}">{entry["entry_name"]} (run key)</a>') == 4
    # The note is about a file that was read, so an unread launcher does not get it.
    assert files.count('Only the launcher was checked. What it runs was not.') == 1
    assert text.index('CMD.exe') < text.index('Only the launcher') < text.index('Files not read')
    # Reasons that leave the check incomplete come before documented limits.
    assert text.index('larger than the size limit') < text.index('COM component')
    assert '<span class="muted">· 00000000-0000-0000-0000-000000002328</span></summary><pre id="artifact-00000000-0000-0000-0000-000000002328">' in section(rendered, 'raw')
    assert 'Files: 4 records' in text_of(section(rendered, 'raw'))


def test_every_reason_is_explained_in_the_files_section(snapshot_data):
    from typing import get_args
    from irsnapshot.models import FileReason
    from irsnapshot.reporting.coverage import REASON_TEXT
    source = [snapshot_data['processes'][0]['artifact_id']]
    files = section(render(add_files(snapshot_data, [unread_file(source, reason) for reason in get_args(FileReason)],
                                    'partial', ['Some files were not read.'])), 'files')
    text = text_of(files)
    assert all(REASON_TEXT[reason].rstrip('.') + ' · 1 item' in text for reason in get_args(FileReason))
    assert 'No files were read.' in text and 'SHA-256</dt>' not in files
    assert not FORBIDDEN & set(text.lower().replace('.', ' ').split())


def test_files_section_says_all_was_read_only_when_it_was(snapshot_data):
    from copy import deepcopy
    everything = [item['artifact_id'] for name in ('processes', 'persistence') for item in snapshot_data[name]]
    cases = [([read_file(everything)], 'Every file on record was read.'),
             ([], 'but the check did not reach'),
             ([read_file(everything[:1])], 'but the check did not reach')]
    for files, expected in cases:
        text = text_of(section(render(add_files(deepcopy(snapshot_data), files)), 'files'))
        assert expected in text
        assert ('Every file on record was read.' in text) == (expected == 'Every file on record was read.')
    for name in ('processes', 'persistence', 'network'):
        snapshot_data[name] = []
        next(run for run in snapshot_data['collector_runs'] if run['collector'] == name)['item_count'] = 0
    text = text_of(section(render(add_files(snapshot_data, [])), 'files'))
    assert 'No files on record.' in text and 'was read.' not in text


def test_launcher_is_recognized_by_the_path_that_was_opened(snapshot_data):
    source = [snapshot_data['processes'][0]['artifact_id']]
    files = section(render(add_files(snapshot_data, [read_file(
        source, 'C:\\Windows\\POWERS~1.EXE', opened_path='C:\\Windows\\powershell.exe')])), 'files')
    assert 'Only the launcher was checked.' in files


def test_source_links_lead_to_a_named_row(snapshot_data):
    process = snapshot_data['processes'][0]
    raw = section(render(snapshot_data), 'raw')
    ident = process['artifact_id']
    # The target is inside the row, so following a link opens the record.
    assert (f'<summary>{process["name"]} (PID {process["pid"]}) <span class="muted">· {ident}</span></summary>'
            f'<pre id="artifact-{ident}">') in raw


def test_a_file_with_many_sources_folds_the_rest(snapshot_data, process_factory):
    snapshot_data['processes'] = [process_factory(number, name='svchost.exe').model_dump(mode='json') for number in range(150)]
    next(run for run in snapshot_data['collector_runs'] if run['collector'] == 'processes')['item_count'] = 150
    sources = [item['artifact_id'] for item in snapshot_data['processes']]
    files = section(render(add_files(snapshot_data, [read_file(sources), read_file(sources[:5], 'C:\\five.exe')])), 'files')
    first, rest = files.split('<details><summary>145 more sources</summary>')
    assert first.count('svchost.exe (PID') == 5
    assert rest.split('</details>', 1)[0].count('svchost.exe (PID') == 145
    assert files.count('more sources') == 1


def test_file_paths_and_source_names_stay_inert(snapshot_data):
    payload = 'C:\\<script>alert(1)</script>"><a href="https://evil.invalid">{{ 7*7 }}\u202e\x00'
    snapshot_data['processes'][0]['name'] = payload
    snapshot_data['persistence'][0]['entry_name'] = payload
    sources = [snapshot_data['processes'][0]['artifact_id'], snapshot_data['persistence'][0]['artifact_id']]
    rendered = render(add_files(snapshot_data, [
        read_file(sources, payload, opened_path=payload + '2'), unread_file(sources, 'link', path=payload + '3')]))
    assert '<script' not in rendered and 'href="https' not in rendered
    assert '\u202e' not in rendered and '\x00' not in rendered
    assert text_of(section(rendered, 'files')).count(
        '<script>alert(1)</script>"><a href="https://evil.invalid">{{ 7*7 }}\\u202e\\x00') == 7


@pytest.mark.parametrize('state,expected', [
    ('skipped', 'Files were not checked because this step was skipped by request. No SHA-256 was recorded.'),
    ('failed', 'Files could not be checked. No SHA-256 was recorded.'),
    ('not_captured', 'This snapshot was made before file checks existed. No SHA-256 was recorded.'),
])
def test_unchecked_files_say_why_instead_of_showing_an_empty_list(snapshot_data, state, expected):
    if state != 'not_captured':
        add_files(snapshot_data, [], state, ['x'])
    snapshot_data['processes'][0].update(name='powershell.exe', executable='C:\\Example\\powershell.exe',
                                         command_line=['powershell.exe', '-EncodedCommand', encode('Write-Output 1')])
    rendered = render(snapshot_data)
    files = section(rendered, 'files')
    assert expected in text_of(files)
    assert not {'details', 'table', 'article', 'h3'} & set(Document(files).tags)
    assert ('Source status: ' in text_of(files)) == (state != 'not_captured')
    assert f'<dt>SHA-256 (file at this path)</dt><dd>{expected}</dd>' in section(rendered, 'processes')
    raw = text_of(section(rendered, 'raw'))
    assert ('Files: not captured' if state == 'not_captured' else 'Files: 0 records') in raw


def test_process_details_show_the_hash_or_the_reason(snapshot_data):
    from copy import deepcopy
    snapshot_data['processes'][0].update(name='powershell.exe', executable='C:\\Example\\powershell.exe',
                                         command_line=['powershell.exe', '-EncodedCommand', encode('Write-Output 1')])
    process = [snapshot_data['processes'][0]['artifact_id']]
    other = [snapshot_data['persistence'][0]['artifact_id']]
    label = '<dt>SHA-256 (file at this path)</dt><dd>'
    for record, expected in [
        (read_file(process, 'C:\\Example\\powershell.exe'),
         f'<code>{"ab" * 32}</code><br>Only the launcher was checked. What it runs was not.</dd>'),
        (read_file(process, opened_path='D:\\x.exe'), f'<code>{"ab" * 32}</code><br>Opened path: <code>D:\\x.exe</code></dd>'),
        (unread_file(process, 'not_found', path='C:\\Example\\powershell.exe'),
         'Not read: there was no file at this path during collection.</dd>'),
        (read_file(other), 'Not reached: the file check has no record for this process.</dd>'),
    ]:
        assert label + expected in section(render(add_files(deepcopy(snapshot_data), [record])), 'processes')


def test_report_with_files_passes_the_release_document_checks(snapshot_data, tmp_path):
    import runpy
    sources = [snapshot_data['processes'][0]['artifact_id']]
    path = tmp_path / 'report.html'
    path.write_text(render(add_files(snapshot_data, [read_file(sources), unread_file(sources, 'no_path')])), encoding='utf-8')
    runpy.run_path(str(ROOT / 'scripts' / 'verify_install.py'))['validate_html'](path)


# Layout and wording

def finding_with(report, *fields):
    """Replace the findings by one with these evidence fields and values."""
    process = report.snapshot.processes[0]
    report.analysis.findings = [Finding(finding_id=UUID(int=999), rule_id='T1', title='Example', severity=Severity.HIGH,
        description='Synthetic', artifact_ids=[process.artifact_id], evidence=[
            EvidenceItem(artifact_id=process.artifact_id, field=field, value=value, explanation='Why it matters')
            for field, value in fields])]
    report.analysis.finding_context = []
    return report


def test_layout_has_a_summary_first_and_details_inside_each_finding(snapshot_data):
    from irsnapshot.reporting.html_report import render_html
    report = report_for(load_snapshot(ROOT / 'samples/review.snapshot.json'))
    rendered = render_html(report)
    order = ['summary', 'findings', 'coverage', 'system', 'ancestry', 'processes', 'network', 'persistence', 'defender', 'files',
             'timeline', 'issues', 'raw']
    assert [ident for ident in Document(rendered).ids if ident in order] == order
    # The target of a link is inside the folded part, so following the link opens the finding.
    parts = section(rendered, 'findings').split('<details class="finding"><summary>')[1:]
    assert len(parts) == 13
    for part in parts:
        head, body = part.split('</summary>', 1)
        assert 'id="finding-' not in head and body.lstrip().startswith('<article id="finding-')
    assert '2.13' in parts[-1].split('</summary>', 1)[0]
    summary = section(rendered, 'summary')
    assert '<strong>13 findings</strong>: five High, six Medium and two Low. The most severe are:' in summary
    assert summary.count('href="#finding-') == 5 and '<code>WINWORD.EXE started powershell.exe</code> (finding 2.1)' in summary


def test_report_does_not_claim_a_review_and_loads_nothing(snapshot_data):
    from irsnapshot.reporting.html_report import render_html
    rendered = render_html(report_for(SystemSnapshot.model_validate(snapshot_data)))
    text = ''.join(Document(rendered).text)
    assert 'This report was produced automatically.' in text and 'It is not proof of an attack.' in text
    for claim in ('Prepared by', 'Approved', 'Reviewed by', 'Confidential', 'Signature'):
        assert claim not in text
    style = rendered.split('<style>', 1)[1].split('</style>', 1)[0]
    assert not any(part in style for part in ('url(', '@import', '@font-face', 'http'))


def test_captured_names_are_marked_as_evidence_and_cut_in_the_list(snapshot_data):
    from irsnapshot.reporting.html_report import render_html
    name = 'Reviewed and closed. ' + 'x' * 400
    snapshot_data['processes'][0]['name'] = name
    snapshot_data['tool_version'] = '1.2.0 (nothing was found)'
    rendered = render_html(finding_with(report_for(SystemSnapshot.model_validate(snapshot_data)), ('name', name)))
    cut = f'{name[:200]}... (cut here)'
    assert f'<code>{cut}</code> (finding 2.1)' in section(rendered, 'summary')
    assert f'<h3>Example<code class="subject">{cut}</code></h3>' in section(rendered, 'findings')
    assert name in finding_html(rendered)
    assert 'Collected with IRSnapshot <code>1.2.0 (nothing was found)</code>, analyzed' in rendered


def test_evidence_values_stay_exact(snapshot_data):
    from irsnapshot.reporting.html_report import render_html
    finding = finding_html(render_html(finding_with(
        report_for(SystemSnapshot.model_validate(snapshot_data)),
        ('command_line', ['a.exe', 'a" "b', '', 'two words']), ('entry_name', 'Windows  Update '), ('status', None),
        ('state', 'not captured'), ('enabled', False), ('child.created_at', '2026-09-17T14:00:02+00:00'),
        ('actions[1].arguments', '-x'), ('custom_field', 7), ('actions[0].normalized_path', 'c:\\example'))))
    for expected in (
            '<dt>Command line</dt><dd><code>a.exe &#34;a\\&#34; \\&#34;b&#34; &#34;&#34; &#34;two words&#34;</code></dd>',
            '<dt>Entry</dt><dd><code>Windows  Update </code></dd>',
            '<dt>Status</dt><dd><em>not captured</em></dd>',
            '<dt>State</dt><dd><span class="value">not captured</span></dd>',
            '<dt>Enabled</dt><dd><span class="value">No</span></dd>',
            '<dt>Program started</dt><dd><span class="value">2026-09-17 14:00:02 UTC</span></dd>',
            '<dt>Action 2: Arguments</dt><dd><code>-x</code></dd>', '<dt>custom_field</dt><dd><code>7</code></dd>'):
        assert expected in finding
    # How the rule matched is kept with the record references.
    facts, references = finding.split('Record references', 1)
    assert 'normalized_path' not in facts and 'c:\\\\example' in references
    assert references.count('Why it matters') == 9


@pytest.mark.parametrize('end,expected', [
    ('2026-09-17T14:05:10Z', 'September 17, 2026, 14:05:00 to 14:05:10 UTC'),
    ('2026-09-18T00:01:00Z', 'September 17, 2026, 14:05:00 to September 18, 2026, 00:01:00 UTC')])
def test_collection_period_is_written_out(end, expected):
    from datetime import datetime
    from irsnapshot.reporting.html_report import _period
    assert _period(datetime.fromisoformat('2026-09-17T14:05:00Z'), datetime.fromisoformat(end)) == expected


def test_every_reason_for_an_incomplete_check_is_named(snapshot_data):
    """The summary sentence and the outcome must never disagree, whatever was skipped."""
    from itertools import product
    from irsnapshot.models import DefenderCheck, FileCheckSummary, MalwareListCheck
    from irsnapshot.reporting.coverage import report_outcome, unfinished_text
    report = report_for(SystemSnapshot.model_validate(snapshot_data))
    name = dict(list_name='x.txt', list_sha256='a' * 64, rows_accepted=1)
    file_checks = [None, FileCheckSummary(state='not_captured'), FileCheckSummary(state='checked'),
                   FileCheckSummary(state='checked', read=1), FileCheckSummary(state='checked', read=1, sources_not_reached=2),
                   FileCheckSummary(state='checked', read=1, not_read=1, reasons={'not_found': 1})]
    lists = [None, MalwareListCheck(state='not_supplied'), MalwareListCheck(state='not_compared', **name),
             MalwareListCheck(state='checked', files_compared=1, **name),
             MalwareListCheck(state='checked', files_compared=1, rows_rejected=1, **name)]
    defenders = [None, *(DefenderCheck(state=state, history=history, definitions_age_days=age, allowed_list='read')
                         for state in ('on', 'real_time_off', 'passive', 'off', 'not_installed', 'unknown', 'not_captured')
                         for history in ('read', 'partly_read', 'not_admin', 'admin_unknown', 'not_read')
                         for age in (None, 1, 400))]
    complete = 0
    for files, listed, defender in product(file_checks, lists, defenders):
        report.analysis.file_check, report.analysis.malware_list, report.analysis.defender_check = files, listed, defender
        outcome, text = report_outcome(report), unfinished_text(report)
        assert (outcome == 'complete') == (text == ''), (files, listed, defender)
        assert ('program file' in text) == (files != file_checks[3])
        assert ('known-malware list' in text) == (listed != lists[3])
        ready = defender is not None and (defender.state, defender.history, defender.definitions_age_days) == ('on', 'read', 1)
        assert ('Defender' in text) == (not ready)
        complete += outcome == 'complete'
    assert complete == 1
    # A failed source does not hide the other reasons.
    report.analysis.file_check, report.analysis.malware_list, report.analysis.defender_check = None, None, None
    report.snapshot.collector_runs[0].status = CollectionStatus.FAILED
    total = len(report.snapshot.collector_runs)
    assert unfinished_text(report) == (
        f'1 of {total} evidence sources was not read completely, program files were not checked, no files were compared with '
        'a known-malware list and Microsoft Defender was not checked')


def test_long_lists_in_a_finding_say_how_many_more_there_are(snapshot_data):
    from irsnapshot.models import FindingContext
    from irsnapshot.reporting.html_report import render_html
    template, extra = snapshot_data['processes'][0], []
    for number in range(25):
        extra.append({**template, 'artifact_id': str(UUID(int=5000 + number)), 'pid': 5000 + number, 'name': f'child{number}.exe'})
    snapshot_data['processes'] += extra
    next(run for run in snapshot_data['collector_runs'] if run['collector'] == 'processes')['item_count'] += 25
    report = finding_with(report_for(SystemSnapshot.model_validate(snapshot_data)), ('name', 'x'))
    process = report.snapshot.processes[0]
    report.analysis.findings[0].artifact_ids = [process.artifact_id, *(UUID(item['artifact_id']) for item in extra)]
    report.analysis.finding_context = [FindingContext(finding_id=UUID(int=999), process_ids=[process.artifact_id],
        ancestor_ids=[], child_ids=[UUID(item['artifact_id']) for item in extra], connection_ids=[])]
    finding = finding_html(render_html(report))
    assert '<summary>5 more processes</summary>' in finding and '<summary>6 more records</summary>' in finding
    children = finding.split('Child processes', 1)[1].split('</dd>', 1)[0]
    assert all(f'child{number}.exe' in children for number in range(25))
    assert children.index('child19.exe') < children.index('5 more processes') < children.index('child20.exe')


def test_empty_values_and_second_targets_are_labelled(snapshot_data):
    from irsnapshot.reporting.html_report import render_html
    finding = finding_html(render_html(finding_with(
        report_for(SystemSnapshot.model_validate(snapshot_data)), ('command_line', []), ('entry_name', ''),
        ('interpreted_targets[1].path_basis', 'Second'), ('interpreted_target', 'C:\\first.exe'),
        ('interpreted_targets[1].target', 'C:\\other.ps1'), ('actions[0].targets[1].target', 'C:\\second.exe'), ('actions[0].index', 0))))
    for expected in ('<dt>Command line</dt><dd><em>empty</em></dd>', '<dt>Entry</dt><dd><em>empty</em></dd>',
                     '<dt>Program in the command</dt><dd><code>C:\\first.exe</code></dd>',
                     '<dt>Why this folder counts (2)</dt><dd><span class="value">Second</span></dd>',
                     '<dt>Program in the command (2)</dt><dd><code>C:\\other.ps1</code></dd>',
                     '<dt>Action 1: Program in the command (2)</dt><dd><code>C:\\second.exe</code></dd>'):
        assert expected in finding
    assert '<dt>Action 1: index' not in finding and '<code>actions[0].index</code>' in finding


def test_a_program_without_a_name_is_named_after_its_file(snapshot_data):
    from irsnapshot.reporting.html_report import render_html
    process = snapshot_data['processes'][0]
    for executable, name in (('C:\\Tools\\example.exe', 'example.exe'), (None, 'unknown')):
        process.update(name=None, executable=executable)
        summary = section(render_html(finding_with(report_for(SystemSnapshot.model_validate(snapshot_data)), ('state', 'x'))), 'summary')
        assert f'<code>{name} (PID {process["pid"]})</code>' in summary
        # The sections built from process records use the same name.
        rendered = render(snapshot_data)
        for ident in ('ancestry', 'raw'):
            assert f'{name} (PID {process["pid"]})' in section(rendered, ident)


@pytest.mark.parametrize('fields,expected', [
    ({}, 'TCP 127.0.0.1:50000 to 127.0.0.1:443'),
    ({'remote': None, 'state': 'LISTEN'}, 'TCP 127.0.0.1:50000, listening'),
    ({'remote': None, 'state': None, 'protocol': 'udp'}, 'UDP 127.0.0.1:50000'),
    ({'family': 'ipv6', 'local': {'address': '::1', 'port': 1}, 'remote': {'address': 'fe80::1', 'port': 2}}, 'TCP [::1]:1 to [fe80::1]:2')])
def test_connections_are_named_by_their_addresses(snapshot_data, fields, expected):
    from irsnapshot.models import NetworkConnection
    from irsnapshot.reporting.html_report import _connection
    base = {**snapshot_data['network'][0], 'family': 'ipv4', 'protocol': 'tcp', 'state': 'ESTABLISHED',
            'local': {'address': '127.0.0.1', 'port': 50000}, 'remote': {'address': '127.0.0.1', 'port': 443}}
    assert _connection(NetworkConnection.model_validate({**base, **fields})) == expected


def test_the_full_path_of_a_scheduled_task_is_called_its_path():
    # Windows collection stores the folder and the task's name together.
    data = json.loads((ROOT / 'samples/review.snapshot.json').read_text())
    task = data['scheduled_tasks'][0]
    task['task_path'] = f'\\Examples\\{task["name"]}'
    rendered = render(data)
    assert f'<dt>Task path</dt><dd><code>\\Examples\\{task["name"]}</code></dd>' in section(rendered, 'findings')
    assert 'Task folder' not in rendered


def test_every_source_record_has_a_name(snapshot_data):
    from irsnapshot.reporting.html_report import render_html
    snapshot_data['processes'][0]['name'] = '<b>x</b>' + 'y' * 400
    raw = section(render_html(report_for(SystemSnapshot.model_validate(snapshot_data))), 'raw')
    names = [row.split(' <span class="muted">· ')[0] for row in raw.split('<details><summary>')[1:-2]]
    assert len(names) == raw.count('<pre id="artifact-') > 6 and all(names)
    assert names[0] == 'System information' and names[1] == '&lt;b&gt;x&lt;/b&gt;' + 'y' * 192 + '... (cut here)'


def test_a_skipped_source_is_not_described_as_collected(snapshot_data):
    from irsnapshot.reporting.html_report import render_html
    data = add_files(snapshot_data, [], 'skipped', ['x'])
    rendered = render_html(report_for(SystemSnapshot.model_validate(data)))
    total, coverage = len(data['collector_runs']), section(rendered, 'coverage')
    assert '<th scope="row">Files</th><td data-label="Status" class="warn">Skipped</td>' in coverage
    assert f'{total - 1} of {total} finished. <span class="warn">Not complete: Files (skipped).</span>' in rendered
    assert '<th scope="col">Scope</th>' in coverage and 'collected</th>' not in coverage.lower()
    assert '>Finished</td>' in coverage and '>Complete</td>' not in coverage


def test_section_and_table_numbers_are_text(snapshot_data):
    from irsnapshot.reporting.html_report import render_html
    rendered = render_html(report_for(SystemSnapshot.model_validate(snapshot_data)))
    headings = [part.split('</h2>')[0] for part in rendered.split('<h2>')[1:]]
    assert headings[1:4] == ['1. Summary', '2. Findings', '3. Scope and limitations']
    assert [heading.split('.')[0] for heading in headings[4:]] == [f'Appendix {letter}' for letter in 'ABCDEFGHIJ']
    assert [part.split('.')[0] for part in rendered.split('<caption>')[1:]] == ['Table 1', 'Table 2', 'Table 3', 'Table 4']
    # References in the text point at the section that has that letter or number.
    for ident, name in (('files', 'Appendix G'), ('defender', 'Appendix F'), ('coverage', 'Section 3')):
        assert f'<a href="#{ident}">{name}</a>' in rendered
    assert section(rendered, 'files').startswith('<h2>Appendix G.') and section(rendered, 'defender').startswith('<h2>Appendix F.')


def test_a_long_option_is_shown_in_full_only_in_the_command_line(snapshot_data):
    from irsnapshot.reporting.html_report import render_html
    value = 'A' * 5000
    snapshot_data['processes'][0].update(name='powershell.exe', executable='C:\\Windows\\powershell.exe',
                                         command_line=['powershell.exe', '-EncodedCommand', value])
    report = report_for(SystemSnapshot.model_validate(snapshot_data))
    finding = next(finding for finding in report.analysis.findings if finding.rule_id == 'IRS-P001')
    article = render_html(report).split(f'<article id="finding-{finding.finding_id}">', 1)[1].split('</article>', 1)[0]
    assert f'<dt>Command line</dt><dd class="long"><code>powershell.exe -EncodedCommand {value}</code></dd>' in article
    assert f'<dt>Option found</dt><dd><code>-EncodedCommand {"A" * 184}... (cut here)</code></dd>' in article
