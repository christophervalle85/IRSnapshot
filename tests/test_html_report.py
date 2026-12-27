"""Standalone analyst reporting and safe publication contracts."""
from base64 import b64encode
from html import unescape
import json
from html.parser import HTMLParser
from pathlib import Path
from uuid import UUID

import pytest

from irsnapshot.analyzers.engine import analyze_snapshot
from irsnapshot.models import AnalysisIssue, EvidenceItem, Finding, InvestigationReport, SystemSnapshot
from irsnapshot.severity import Severity
from irsnapshot.storage import load_snapshot

ROOT = Path(__file__).resolve().parents[1]


def report_for(snapshot):
    return InvestigationReport(snapshot=snapshot, analysis=analyze_snapshot(snapshot))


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
