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
from irsnapshot.models import AnalysisIssue, EvidenceItem, Finding, InvestigationReport, SystemSnapshot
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


@pytest.mark.parametrize('sample,partial,findings', [('benign', False, False), ('review', False, True), ('partial', True, True)])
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
    for label in ['Collection coverage', 'System and identity', 'Findings', 'Process ancestry', 'Referenced processes', 'Network ownership', 'Persistence', 'Factual timeline', 'Collection and analysis issues', 'Raw evidence', 'UTC']:
        assert label in text
    assert ('Partial investigation' in text) == partial
    assert ('No findings' in text) != findings
    if not findings:
        assert 'malware clearance' in text
    for name in ['system', 'processes', 'network', 'users', 'services', 'scheduled_tasks', 'persistence']:
        assert name in text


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
    assert 'Incomplete' in ''.join(document.text)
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
    assert 'not represented in tree' in text
    assert 'association unavailable' in text
    assert report.snapshot.network[0].local.address in text
    assert 'reported' in text and 'observed' in text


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
    assert 'Missing system' in text and 'Partial investigation' in text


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
    assert finding.index('MITRE technique: T1027.010') < finding.index('What to check next') < finding.index('Decoded command') < finding.index('<details>')
    assert '<strong>Do not paste into PowerShell.</strong> Decoded from the captured command line.' in finding
    assert 'Evidence · decoded_command' not in finding and finding.count('实验') == 1


def test_next_steps_are_a_numbered_list_and_empty_metadata_has_no_heading(snapshot_data):
    from irsnapshot.reporting.html_report import render_html
    report = decoded_report(snapshot_data, encode('Write-Output "x"'))
    finding = finding_html(render_html(report))
    assert '<h4>What to check next</h4><ol><li>Read the decoded command' in finding
    assert finding.count('<li>') == 3
    for item in report.analysis.findings:
        item.mitre_technique, item.next_steps = None, []
    finding = finding_html(render_html(report))
    assert 'What to check next' not in finding and '<ol>' not in finding and 'MITRE' not in finding


def test_undecoded_value_shows_its_reason_instead_of_null(snapshot_data):
    from irsnapshot.reporting.html_report import render_html
    finding = finding_html(render_html(decoded_report(snapshot_data, 'not*valid*text')))
    assert '<p class="note">Not decoded: the value is not valid encoded text. The original value is in the command_line evidence.</p>' in finding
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
    block = unescape(rendered.split('User and session inventory', 1)[1].split('<pre>', 1)[1].split('</pre>', 1)[0])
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
    for label in ('host', 'user', 'proc', 'entry', 'scope', 'field', 'target', 'message'):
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


def test_badge_names_each_outcome_and_only_complete_is_green(snapshot_data, other_list):
    from copy import deepcopy
    everything = [item['artifact_id'] for name in ('processes', 'persistence') for item in snapshot_data[name]]
    cases = [
        ([read_file(everything)], 'ok', '<span class="status complete">Investigation complete</span>'),
        ([read_file(everything), unread_file(everything[:1], 'service_dll')], 'ok',
         '<span class="status limited">Finished, some checks not run</span>'),
        ([read_file(everything), unread_file(everything[:1], 'in_use')], 'partial',
         '<span class="status partial">Partial investigation</span>'),
    ]
    for files, status, badge in cases:
        rendered = render(add_files(deepcopy(snapshot_data), files, status, ['x'] if status != 'ok' else []), other_list)
        summary = section(rendered, 'summary')
        assert badge in summary and summary.count('class="status ') == 1
        assert summary.index(badge) < summary.index('Files: 1 read,') < summary.index('class="counts"')
        assert '<a href="#files">Files</a>' in rendered
    assert '.limited' not in rendered.split('.complete {', 1)[1].split('}', 1)[0]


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
    assert '<details id="artifact-00000000-0000-0000-0000-000000002328">' in section(rendered, 'raw')
    assert 'files · 4 items' in text_of(section(rendered, 'raw'))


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
    assert f'{process["artifact_id"]} · {process["name"]} (PID {process["pid"]})</summary>' in raw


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
    assert ('files · not captured' if state == 'not_captured' else 'files · 0 items') in raw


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
