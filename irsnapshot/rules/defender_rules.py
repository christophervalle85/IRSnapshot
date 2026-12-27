"""Rules about the detections in Microsoft Defender's own records."""
from collections import Counter

from irsnapshot.models import (DEFENDER_OPEN_RULE, DEFENDER_REMOVED_RULE, DefenderDetection, EvidenceItem, Finding,
                               removed_detections)
from irsnapshot.rules.base import AnalysisContext, Rule, make_finding
from irsnapshot.severity import Severity

# Microsoft's documented values of ThreatStatusID.
STATUS_TEXT = {
    0: 'unknown', 1: 'detected', 2: 'cleaned', 3: 'quarantined', 4: 'removed', 5: 'allowed', 6: 'blocked',
    102: 'quarantine failed', 103: 'removal failed', 104: 'allowing failed', 105: 'abandoned',
    107: 'blocking failed',
}


def status_text(item: DefenderDetection) -> str:
    if item.status_id is None:
        return 'no status recorded'
    return STATUS_TEXT.get(item.status_id, f'status code {item.status_id}')


def _by_malware(items: list[DefenderDetection]) -> list[list[DefenderDetection]]:
    groups: dict[object, list[DefenderDetection]] = {}
    for item in items:
        same = next((value for value in (item.threat_name or None, item.threat_id) if value is not None), item.artifact_id)
        groups.setdefault(same, []).append(item)
    return list(groups.values())


def _finding(context: AnalysisContext, rule: Rule, items: list[DefenderDetection], description: str) -> Finding:
    evidence = [EvidenceItem(artifact_id=item.artifact_id, field=field, value=value, explanation=explanation)
                for item in items for field, value, explanation in (
                    ('threat_name', item.threat_name, 'Name that Defender gives this malware.'),
                    ('status_id', item.status_id, f'Status in the record: {status_text(item)}.'))]
    return make_finding(context, rule, artifact_ids=[item.artifact_id for item in items],
                        evidence=evidence, description=description)


def _records(number: int) -> str:
    return '1 detection' if number == 1 else f'{number} detections'


def superseded_text(number: int) -> str:
    return (f'{number} earlier {"detection" if number == 1 else "detections"} of the same files '
            f'{"was" if number == 1 else "were"} not removed at that time.')


def _evaluate_d001(context: AnalysisContext) -> list[Finding]:
    detections = context.snapshot.defender_detections
    removed, _ = removed_detections(detections)
    findings = []
    # Names and paths stay in the evidence: the description keeps its line breaks in the HTML report.
    for items in _by_malware([item for item in detections if item.artifact_id not in removed]):
        states = ', '.join(f'{count} {text}' for text, count in sorted(Counter(map(status_text, items)).items()))
        text = (f'Defender has {_records(len(items))} of this malware that its records do not confirm as removed: '
                f'{states}. The files may still be on this PC.')
        if any(item.status_id == 6 for item in items):
            text += ' Blocked means that Defender stopped it, not that the file is gone.'
        if any(item.status_id == 5 for item in items):
            text += ' Allowed means that a person or a setting let it stay.'
        findings.append(_finding(context, D001, items, text))
    return findings


def _evaluate_d002(context: AnalysisContext) -> list[Finding]:
    detections = context.snapshot.defender_detections
    removed, superseded = removed_detections(detections)
    findings = []
    for items in _by_malware([item for item in detections if item.artifact_id in removed]):
        text = (f'Defender recorded {_records(len(items))} of this malware, and its newest records say that the '
                'files were cleaned, quarantined or removed. They do not show how it arrived or what it did before.')
        earlier = sum(item.artifact_id in superseded for item in items)
        if earlier:
            text += f' {superseded_text(earlier)}'
        findings.append(_finding(context, D002, items, text))
    return findings


D001 = Rule(
    rule_id=DEFENDER_OPEN_RULE,
    title='Defender detection not confirmed as removed',
    severity=Severity.HIGH,
    evaluator=_evaluate_d001,
    next_steps=(
        'Open Windows Security and review Protection history.',
        'Run a full scan or a Microsoft Defender Offline scan.',
        'Check whether the listed files still exist. Do not open them.',
    ),
)

D002 = Rule(
    rule_id=DEFENDER_REMOVED_RULE,
    title='Malware already removed by Defender',
    severity=Severity.LOW,
    evaluator=_evaluate_d002,
    next_steps=(
        'Find out how it arrived, for example a download, an email or a USB drive.',
        'Check whether the same malware was detected more than once.',
        'Review the startup entries for anything it left behind.',
    ),
)

DEFENDER_RULES = (D001, D002)
