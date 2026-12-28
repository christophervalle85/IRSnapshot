"""Rules about Microsoft Defender's own records and the threats it is set to allow."""
from collections import Counter

from irsnapshot.models import (DEFENDER_ALLOWED_RULE, DEFENDER_OPEN_RULE, DEFENDER_REMOVED_RULE,
                               DEFENDER_RESTORED_STATUS, DefenderDetection, EvidenceItem, Finding, removed_detections)
from irsnapshot.rules.base import AnalysisContext, Rule, make_finding
from irsnapshot.severity import Severity

# Microsoft's documented values of ThreatStatusID, and the one for a restored file.
STATUS_TEXT = {
    0: 'unknown', 1: 'detected', 2: 'cleaned', 3: 'quarantined', 4: 'removed', 5: 'allowed', 6: 'blocked',
    102: 'quarantine failed', 103: 'removal failed', 104: 'allowing failed', 105: 'abandoned',
    107: 'blocking failed', DEFENDER_RESTORED_STATUS: 'restored',
}
ACTION_TEXT = {6: 'allow', 9: 'take no action', 11: 'not remove, but still report'}


def status_text(item: DefenderDetection) -> str:
    if item.status_id is None:
        return 'no status recorded'
    return STATUS_TEXT.get(item.status_id, f'status code {item.status_id}')


def _malware(item: DefenderDetection) -> object:
    return next((value for value in (item.threat_name or None, item.threat_id) if value is not None), item.artifact_id)


def _by_malware(items: list[DefenderDetection]) -> list[list[DefenderDetection]]:
    groups: dict[object, list[DefenderDetection]] = {}
    for item in items:
        groups.setdefault(_malware(item), []).append(item)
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


def allowed_text(threats: int, levels: list[str]) -> str:
    """Say what Defender lets through: single threats, whole levels or both."""
    parts = [f'{threats} {"threat" if threats == 1 else "threats"}'] if threats else []
    if levels:
        parts.append(f'every threat of level {" and ".join(filter(None, (", ".join(levels[:-1]), levels[-1])))}')
    return f'set to allow {" and ".join(parts)}'


def _also_allowed(context: AnalysisContext, items: list[DefenderDetection]) -> str:
    """Keep a removal from sounding final when Defender may not act the next time."""
    allowed, status = context.snapshot.defender_allowed, context.snapshot.defender_status
    if {item.threat_id for item in allowed if item.threat_id is not None}.intersection(item.threat_id for item in items):
        return f' Defender is also set to allow this malware, see {DEFENDER_ALLOWED_RULE}.'
    if any(item.threat_level for item in allowed):
        return f' Defender is also set to allow every threat of some levels, see {DEFENDER_ALLOWED_RULE}.'
    if status is None or status.allowed_list != 'read':
        return ' It is not known if Defender is set to allow this malware, because that list was not read completely.'
    return ''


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
        if any(item.status_id == DEFENDER_RESTORED_STATUS for item in items):
            text += ' Restored means that the file was taken back out of quarantine.'
        text += _also_allowed(context, items)
        findings.append(_finding(context, D001, items, text))
    return findings


def _evaluate_d002(context: AnalysisContext) -> list[Finding]:
    detections = context.snapshot.defender_detections
    removed, superseded = removed_detections(detections)
    still_open = {_malware(item) for item in detections if item.artifact_id not in removed}
    findings = []
    for items in _by_malware([item for item in detections if item.artifact_id in removed]):
        text = (f'Defender recorded {_records(len(items))} of this malware, and its newest records say that the '
                'files were cleaned, quarantined or removed. They do not show how it arrived or what it did before.')
        earlier = sum(item.artifact_id in superseded for item in items)
        if earlier:
            text += f' {superseded_text(earlier)}'
        if _malware(items[0]) in still_open:
            text += f' Other detections of this malware are not confirmed as removed, see {DEFENDER_OPEN_RULE}.'
        text += _also_allowed(context, items)
        findings.append(_finding(context, D002, items, text))
    return findings


def _evaluate_d003(context: AnalysisContext) -> list[Finding]:
    items = context.snapshot.defender_allowed
    if not items:
        return []
    levels = [item.threat_level for item in items if item.threat_level is not None]
    evidence = [EvidenceItem(artifact_id=item.artifact_id, field='action_id', value=item.action_id,
                             explanation=f'Action that Defender is set to: {ACTION_TEXT[item.action_id]}.')
                for item in items]
    return [make_finding(
        context, D003, artifact_ids=[item.artifact_id for item in items], evidence=evidence,
        description=f'Defender is {allowed_text(len(items) - len(levels), levels)}. It does not remove what it is set '
                    'to allow, and there may be no new detection. This setting does not show whether the malware is on '
                    'this PC.')]


D001 = Rule(
    rule_id=DEFENDER_OPEN_RULE,
    title='Defender detection not confirmed as removed',
    severity=Severity.HIGH,
    evaluator=_evaluate_d001,
    next_steps=(
        'Open Windows Security and review Protection history.',
        f'If Defender is also set to allow this malware, undo that first, see {DEFENDER_ALLOWED_RULE}. While it is '
        'allowed, a scan may not remove it.',
        'Run a full scan or a Microsoft Defender Offline scan.',
        'Check whether the listed files still exist. Do not open them.',
    ),
)

D002 = Rule(
    rule_id=DEFENDER_REMOVED_RULE,
    title='Defender recorded this malware as cleaned, quarantined or removed',
    severity=Severity.LOW,
    evaluator=_evaluate_d002,
    next_steps=(
        'Find out how it arrived, for example a download, an email or a USB drive.',
        'Check whether the same malware was detected more than once.',
        'Review the startup entries for anything it left behind.',
    ),
)

D003 = Rule(
    rule_id=DEFENDER_ALLOWED_RULE,
    title='Defender is set to allow a threat',
    severity=Severity.HIGH,
    evaluator=_evaluate_d003,
    next_steps=(
        'Find out who allowed it and why. Event 5007 in the Defender event log shows when the setting changed. If '
        'there is no such event, check whether a policy sets it.',
        'If nobody meant to allow it, undo the setting and run a full scan.',
        'Check whether the malware is on this PC, even if the scan finds nothing. Do not open it.',
        'If only an ID is shown, look up its name in PowerShell with Get-MpThreatCatalog -ThreatID and that number.',
    ),
)

DEFENDER_RULES = (D001, D002, D003)
