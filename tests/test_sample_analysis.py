"""Published synthetic walkthroughs exercise the advertised rule and coverage outcomes."""
from pathlib import Path, PureWindowsPath

import pytest

from irsnapshot.storage import load_snapshot


SAMPLES = Path(__file__).resolve().parents[1] / 'samples'
REVIEW_RULE_IDS = {
    'IRS-P001', 'IRS-P002', 'IRS-P003', 'IRS-P004', 'IRS-P005',
    'IRS-P006', 'IRS-P007', 'IRS-P008', 'IRS-P009', 'IRS-P010',
    'IRS-R001', 'IRS-R002', 'IRS-R003',
}


def test_review_walkthrough_exercises_all_thirteen_rules_without_duplicate_task_findings():
    snapshot = load_snapshot(SAMPLES / 'review.snapshot.json')
    from irsnapshot.analyzers.engine import analyze_snapshot
    result = analyze_snapshot(snapshot)
    assert result.complete is True
    assert {finding.rule_id for finding in result.findings} == REVIEW_RULE_IDS
    assert len(result.findings) == 13
    assert result.issues == []
    assert len([finding for finding in result.findings if finding.rule_id == 'IRS-R002']) == 1


def test_partial_walkthrough_keeps_findings_without_claiming_missing_command_evidence():
    snapshot = load_snapshot(SAMPLES / 'partial.snapshot.json')
    from irsnapshot.analyzers.engine import analyze_snapshot
    result = analyze_snapshot(snapshot)
    assert snapshot.system is None
    assert snapshot.network == []
    assert any(run.status == 'failed' for run in snapshot.collector_runs)
    assert result.complete is True
    assert {finding.rule_id for finding in result.findings} == REVIEW_RULE_IDS - {'IRS-P001', 'IRS-P002'}
    assert len(result.findings) == 11
    assert not any(event.kind == 'boot' for event in result.timeline)


# IDs of the malware walkthrough, first published with version 1.2.0.
MALWARE_FINDING_IDS = {
    'IRS-D001': 'f132de68-8870-51cc-a1f7-7a047f539fda',
    'IRS-D003': 'f47cdd91-4a0d-53b3-8f9e-248873d5de5d',
    'IRS-F001': '2e862f80-0748-5d65-97d5-d8219da9c570',
    'IRS-D002': '6e02ba4d-d8cf-5ff7-8349-b1ba65589b08',
}


def test_malware_walkthrough_shows_list_and_defender_findings_and_no_others():
    from irsnapshot.analyzers.engine import analyze_snapshot
    from irsnapshot.malware_list import load_malware_list
    from irsnapshot.models import InvestigationReport
    from irsnapshot.reporting.coverage import report_outcome
    snapshot = load_snapshot(SAMPLES / 'malware.snapshot.json')
    listed = load_malware_list(SAMPLES / 'known-malware-list.txt')
    for malware_list, rules, outcome in (
            (listed, ['IRS-D001', 'IRS-D003', 'IRS-F001', 'IRS-D002'], 'complete'),
            (None, ['IRS-D001', 'IRS-D003', 'IRS-D002'], 'limited')):
        result = analyze_snapshot(snapshot, malware_list=malware_list)
        assert result.complete is True and result.issues == []
        assert [finding.rule_id for finding in result.findings] == rules
        assert {finding.rule_id: str(finding.finding_id) for finding in result.findings} == {
            rule_id: MALWARE_FINDING_IDS[rule_id] for rule_id in rules}
        assert report_outcome(InvestigationReport(snapshot=snapshot, analysis=result)) == outcome


@pytest.mark.parametrize('sample,label', [('benign', 'Synthetic'), ('review', 'Invented'), ('partial', 'Invented'),
                                          ('malware', 'invented sample data, not a live collection')])
def test_every_sample_says_that_it_is_invented(sample, label):
    # Samples are also used on their own, without the README next to them.
    runs = load_snapshot(SAMPLES / f'{sample}.snapshot.json').collector_runs
    assert any(label in text for run in runs for text in run.scope)


def test_malware_walkthrough_uses_only_invented_hashes():
    # The samples README says how these are made, so nobody has to look them up.
    from hashlib import sha256
    from irsnapshot.malware_list import load_malware_list
    invented = {file.path: sha256(f'IRSnapshot sample file: {PureWindowsPath(file.path).name}'.encode()).hexdigest()
                for file in load_snapshot(SAMPLES / 'malware.snapshot.json').files}
    assert {file.path: file.sha256 for file in load_snapshot(SAMPLES / 'malware.snapshot.json').files} == invented
    listed = {invented['C:\\ProgramData\\ExampleVendor\\updater.exe'],
              sha256(b'IRSnapshot sample list: second entry').hexdigest()}
    malware_list = load_malware_list(SAMPLES / 'known-malware-list.txt')
    assert (malware_list.accepted, malware_list.rejected) == (2, 0)
    assert malware_list.find({*invented.values(), *listed}) == listed


# Finding IDs published with version 1.0.0; the same evidence must keep them.
FINDING_IDS = {
    'benign': {},
    'review': {
        'IRS-P001': '44f7d2e3-c5b2-5a8b-8c27-d6804ddf5759',
        'IRS-P002': '80318a62-4c83-58a6-b14f-05b6a0204841',
        'IRS-P003': 'de00d72e-d9b0-5d29-8cd7-ebbbecee24a0',
        'IRS-P004': '8e8092df-9ef3-5c75-a7bb-83458a7fc9b7',
        'IRS-P005': 'd0a3d96b-4c7f-5044-bae5-60629b9f11cb',
        'IRS-P006': '04cdf928-2109-52cb-83a4-189b3f8a98a3',
        'IRS-P007': '55ecfe38-312d-587e-97ae-4a1560f2527e',
        'IRS-P008': '88fc97da-e34f-5d70-bf68-7b8c57c26985',
        'IRS-P009': 'e012b803-804d-5d47-8c0d-fab8f6cd0013',
        'IRS-P010': '732dcb11-4857-5f33-a8d4-367d7b77d400',
        'IRS-R001': 'f176aa58-0223-573f-a24b-2b7b96172e38',
        'IRS-R002': 'b11b19bc-012b-59a9-bc56-0c61dc82687b',
        'IRS-R003': '087fc8b0-f6eb-5e91-ab72-1f2040a3ac3a',
    },
    'partial': {
        'IRS-P003': '4e656e63-016d-54d9-8eab-8cf38283c92a',
        'IRS-P004': '9b3adc97-9c46-55d7-82d8-bf20872ce78a',
        'IRS-P005': '88ddbb83-0acb-5b9c-9010-e917391a380c',
        'IRS-P006': '3f9c0ab6-6e28-5afd-854a-6e6746f658c4',
        'IRS-P007': 'd40d5751-659b-5fea-ba66-5c28818bd2c3',
        'IRS-P008': '268e5ec8-2180-5764-a0dd-9ba61d980e48',
        'IRS-P009': '3a4512c4-5fe0-5eb3-bd68-64a17fab0bba',
        'IRS-P010': '87bd0b77-ac59-539a-a23f-7319bc845375',
        'IRS-R001': '3412a101-2845-5107-9935-047196c427e6',
        'IRS-R002': 'a58a7be7-0f54-5b6e-bafa-a1ee8782f40e',
        'IRS-R003': '82825a4d-5611-5247-b235-e3fcfce02a85',
    },
}


@pytest.mark.parametrize('sample', FINDING_IDS)
def test_finding_ids_are_stable_across_releases(sample):
    from irsnapshot.analyzers.engine import analyze_snapshot
    result = analyze_snapshot(load_snapshot(SAMPLES / f'{sample}.snapshot.json'))
    assert {finding.rule_id: str(finding.finding_id) for finding in result.findings} == FINDING_IDS[sample]


TITLES = {
    'IRS-P003': 'Office program started PowerShell',
    'IRS-P004': 'Office program started a command shell',
    'IRS-P005': 'Office program started a script host',
    'IRS-P008': 'Certutil used with a download command',
    'IRS-P009': 'Rundll32 given JavaScript to run',
    'IRS-P010': 'Regsvr32 given a remote script',
    'IRS-R001': 'Startup entry runs a program from a user folder',
}


def test_reports_show_the_plain_finding_titles():
    from io import StringIO
    from rich.console import Console
    from irsnapshot.analyzers.engine import analyze_snapshot
    from irsnapshot.models import InvestigationReport
    from irsnapshot.reporting.console import render_console
    from irsnapshot.reporting.html_report import render_html
    snapshot = load_snapshot(SAMPLES / 'review.snapshot.json')
    report = InvestigationReport(snapshot=snapshot, analysis=analyze_snapshot(snapshot))
    found = {finding.rule_id: finding.title for finding in report.analysis.findings}
    assert {rule_id: found[rule_id] for rule_id in TITLES} == TITLES
    output = StringIO()
    render_console(report, Console(file=output, width=200))
    rendered = render_html(report)
    for rule_id, title in TITLES.items():
        assert f'{title} (' in next(line for line in output.getvalue().splitlines() if line.startswith(f'{rule_id} ['))
        assert f'{title}<' in rendered


def test_review_sample_shows_the_decoded_command_only_as_its_own_evidence():
    import json
    from irsnapshot.analyzers.engine import analyze_snapshot
    result = analyze_snapshot(load_snapshot(SAMPLES / 'review.snapshot.json'))
    text = 'Write-Output "Synthetic fixture only"'
    holders = [(finding.rule_id, item.field) for finding in result.findings
               for item in finding.evidence if item.value == text]
    assert holders == [('IRS-P001', 'decoded_command')]
    assert result.model_dump_json().count(json.dumps(text)[1:-1]) == 1
