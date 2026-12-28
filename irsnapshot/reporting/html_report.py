"""Deterministic, escaped, standalone analyst reports; no endpoint access."""
from datetime import UTC, datetime
from importlib.resources import files
import json
import ntpath
from pathlib import Path
import re
from subprocess import list2cmdline

from jinja2 import Environment, StrictUndefined

from irsnapshot.models import (DEFENDER_RULE_IDS, Artifact, CollectionStatus, DefenderAllowed, DefenderDetection,
                               DefenderStatus, EvidenceItem, FileArtifact, Finding, InvestigationReport, NetworkConnection,
                               NetworkEndpoint, PersistenceArtifact, ProcessArtifact, ScheduledTaskArtifact, ServiceArtifact,
                               UserArtifact)
from irsnapshot.reporting.coverage import (DEFENDER_NOTE, FILES_NOTE, LIST_NOTE, REASON_TEXT, SHOWN_REFERENCES,
                                           SHOWN_SOURCES, coverage_text, defender_result_text, detection_limits_text,
                                           detection_name, detection_ran_text, finding_allowed, finding_detections,
                                           launcher_note, malware_list_text, nothing_unread_text, report_outcome, size_text, source_label, unchecked_text, unfinished_text)
from irsnapshot.reporting.json_report import MAX_REPORT_BYTES
from irsnapshot.reporting.process_tree import escape_hidden, safe_text
from irsnapshot.rules.defender_rules import ACTION_TEXT, status_text
from irsnapshot.severity import Severity
from irsnapshot.storage import _publish_bytes


def _utc(value: datetime | None) -> str:
    return value.astimezone(UTC).isoformat(sep=' ').replace('+00:00', ' UTC') if value else 'unavailable'


class _Layout(str):
    """Text already made visible, with line breaks and tabs kept as layout."""


def _visible(value: object) -> object:
    """Show hidden characters as codes in every value the template prints."""
    return safe_text(value) if isinstance(value, str) and not isinstance(value, _Layout) and not hasattr(value, '__html__') else value


def _json(value: object) -> str:
    lines = json.dumps(value, ensure_ascii=False, indent=2).split('\n')
    return _Layout('\n'.join(escape_hidden(line, lambda char: json.dumps(char)[1:-1]) for line in lines))


def _visible_lines(value: str) -> str:
    """Keep line breaks and tabs as layout; show other hidden characters as codes."""
    return _Layout(re.sub(r'[^\n\t]+', lambda match: safe_text(match[0]), value.replace('\r\n', '\n')))


# Labels for evidence fields in the order they are shown. A field without a label keeps its own name.
FIELD_LABELS = {
    'parent.executable': 'Started by', 'executable': 'Program', 'child.executable': 'Program', 'command_line': 'Command line',
    'child.command_line': 'Command line', 'relationship': 'Link', 'parent.created_at': 'Parent started',
    'child.created_at': 'Program started', 'entry_name': 'Entry', 'name': 'Name', 'command': 'Command',
    'interpreted_target': 'Program in the command', 'target': 'Program in the command', 'location': 'Location',
    'task_path': 'Task folder', 'username': 'Runs as', 'principal': 'Runs as', 'startup_type': 'Startup type',
    'status': 'Status', 'state': 'State', 'enabled': 'Enabled',
    'owner_sid': 'Owner SID', 'host_option': 'Option found', 'script_pattern': 'Script text found',
    'scriptlet_target': 'Scriptlet file', 'remote_install_argument': 'Remote option', 'download_options': 'Download options',
    'remote_source': 'Remote address', 'arguments': 'Arguments', 'path_basis': 'Why this folder counts',
}
# Shown as ordinary text. Every other field is shown as code.
_PROSE_FIELDS = {'relationship', 'parent.created_at', 'child.created_at', 'startup_type', 'status', 'state', 'enabled',
                 'path_basis'}
# How a rule matched. These values are shown with the record references instead.
_TECHNICAL_FIELDS = {'normalized_path', 'target_provenance', 'index'}
_NUMBERED_FIELD = re.compile(r'(?:actions\[(\d{1,9})\]\.)?(?:(?:interpreted_)?targets\[(\d{1,9})\]\.)?(.+)', re.DOTALL)
SHOWN_SUBJECT_CHARACTERS = 200
MAX_OPTION_CHARACTERS = 1200


def _field(name: str) -> tuple[int, int, str]:
    """Split a field into the task action and the matched target it belongs to, and its own name."""
    match = _NUMBERED_FIELD.fullmatch(name)
    return (int(match[1]) + 1 if match[1] else 0, int(match[2]) + 1 if match[2] else 0, match[3]) if match else (0, 0, name)


def _technical(name: str) -> bool:
    return _field(name)[2] in _TECHNICAL_FIELDS


def _value_text(field: str, value: object) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return 'Yes' if value else 'No'
    if isinstance(value, list):
        return list2cmdline(value)  # Quoted the way Windows splits it, so each argument stays clear.
    if field.endswith('created_at'):
        return str(value).replace('T', ' ').replace('+00:00', ' UTC')
    return str(value)


def _facts(evidence: list[EvidenceItem]) -> list[tuple[str, str | None, bool]]:
    """Evidence as rows of label, text (None if it was not captured), and whether the text is code."""
    order = list(FIELD_LABELS)
    rows = []
    for item in evidence:
        action, target, field = _field(item.field)
        if field in _TECHNICAL_FIELDS:
            continue
        label, text = FIELD_LABELS.get(field, field) + (f' ({target})' if target else ''), _value_text(field, item.value)
        if field == 'host_option' and text and len(text) > MAX_OPTION_CHARACTERS:
            text = _cut(text)  # The command line in the same table has all of it.
        rows.append(((action, target, order.index(field) if field in order else len(order)),
                     f'Action {action}: {label}' if action else label, text, field not in _PROSE_FIELDS))
    return [(label, text, code) for _, label, text, code in sorted(rows, key=lambda row: row[0])]


def _program(process: ProcessArtifact) -> str:
    """Name a program by its file when Windows gave no process name."""
    return process.name or ntpath.basename(process.executable or '') or 'unknown'


def _cut(text: str) -> str:
    return text if len(text) <= SHOWN_SUBJECT_CHARACTERS else f'{text[:SHOWN_SUBJECT_CHARACTERS]}... (cut here)'


def _subject(finding: Finding, names: list[str], labels: dict, processes: dict) -> str:
    """Say in one line what a finding is about. The details have the full values."""
    if not names:
        by_field = {item.field: item for item in finding.evidence}
        pair = [processes.get(by_field[field].artifact_id) for field in ('parent.executable', 'child.executable') if field in by_field]
        if len(pair) == 2 and all(pair):
            names = [' started '.join(map(_program, pair))]
        else:
            names = [labels[ident] for ident in finding.artifact_ids if ident in labels]
            names = names or [str(by_field[field].value) for field in ('entry_name', 'name') if field in by_field] or ['See the details']
    return _cut(names[0]) + (f' and {len(names) - 1} more' if len(names) > 1 else '')


_NUMBERS = ('no', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine')
_PLAIN = {'ok': 'Finished', 'pid_match': 'Matched by process ID', 'process_start': 'Program started', 'boot': 'Windows started',
          'collection_start': 'Collection started', 'collection_end': 'Collection finished', 'defender': 'Microsoft Defender'}


def _words(number: int) -> str:
    return _NUMBERS[number] if number < len(_NUMBERS) else f'{number:,}'


def _plain(value: str) -> str:
    return _PLAIN.get(value, value.replace('_', ' ').capitalize())


def _severity_text(findings: list[Finding]) -> str:
    counts = [(severity, sum(finding.severity == severity for finding in findings)) for severity in reversed(Severity)]
    parts = [f'{_words(count)} {severity.value.capitalize()}' for severity, count in counts if count]
    return ' and '.join(filter(None, (', '.join(parts[:-1]), parts[-1]))) if parts else ''


def _period(start: datetime, end: datetime) -> str:
    start, end = start.astimezone(UTC), end.astimezone(UTC)
    def full(value: datetime) -> str:
        return f'{value:%B} {value.day}, {value.year}, {value:%H:%M:%S}'
    return f'{full(start)} to {f"{end:%H:%M:%S}" if start.date() == end.date() else full(end)} UTC'


def _connection(item: NetworkConnection) -> str:
    def end(point: NetworkEndpoint) -> str:
        return f'{f"[{point.address}]" if item.family == "ipv6" else point.address}:{point.port}'
    if item.remote:
        return f'{item.protocol.upper()} {end(item.local)} to {end(item.remote)}'
    return f'{item.protocol.upper()} {end(item.local)}' + (', listening' if item.state == 'LISTEN' else '')


def _record_label(item: Artifact) -> str:
    """Name a source record, so that its row says more than its ID."""
    match item:
        case ProcessArtifact():
            name = f'{_program(item)} (PID {item.pid})'
        case PersistenceArtifact():
            name = source_label(item)
        case NetworkConnection():
            name = _connection(item)
        case ScheduledTaskArtifact():
            name = item.task_path + ('' if item.task_path.endswith(item.name) else item.name)
        case ServiceArtifact() | UserArtifact():
            name = item.name
        case FileArtifact():
            name = item.path or 'No path'
        case DefenderDetection():
            name = f'{detection_name(item)} (detection)'
        case DefenderAllowed():
            name = f'{detection_name(item)} (allowed)'
        case DefenderStatus():
            name = 'State of Microsoft Defender'
        case _:
            name = 'System information'
    return _cut(name)


def render_html(report: InvestigationReport) -> str:
    """Revalidate mutable evidence and render only supplied analysis relationships."""
    report = InvestigationReport.model_validate(report)
    snapshot, analysis = report.snapshot, report.analysis
    processes = {p.artifact_id: p for p in snapshot.processes}
    nodes = {n.process_id: n for n in analysis.process_tree.nodes}
    tree_rows = []
    pending = [(ident, 0) for ident in reversed(analysis.process_tree.root_ids)]
    while pending:
        ident, depth = pending.pop()
        node = nodes[ident]
        tree_rows.append((processes[ident], node, depth))
        pending.extend((child, depth + 1) for child in reversed(node.child_ids))
    # Flat rows avoid both Python/Jinja recursion and deeply nested browser DOM.
    missing_tree = [p for p in snapshot.processes if p.artifact_id not in nodes]
    contexts = {c.finding_id: c for c in analysis.finding_context}
    findings = sorted(analysis.findings, key=lambda f: (-f.severity.rank, f.rule_id, f.finding_id.int))
    referenced = {ident for f in findings for ident in f.artifact_ids if ident in processes}
    referenced.update(ident for c in analysis.finding_context
                      for ident in c.process_ids + c.ancestor_ids + c.child_ids)
    links = {link.connection_id: link for link in analysis.network_links}
    persistence_ids = {p.artifact_id for p in snapshot.persistence + snapshot.services + snapshot.scheduled_tasks}
    read_files = [item for item in snapshot.files or [] if item.state == 'read']
    # The reasons that leave the check incomplete come last in REASON_TEXT, so they are shown first.
    unread_files = [(reason, items) for reason in reversed(REASON_TEXT)
                    if (items := [item for item in snapshot.files or [] if item.reason == reason])]
    files_by_id = {item.artifact_id: item for item in snapshot.files or []}
    files_by_source = {}
    for item in snapshot.files or []:
        for ident in item.source_artifact_ids:
            files_by_source.setdefault(ident, []).append(item)
    raw_groups = [('system', [snapshot.system] if snapshot.system else []),
                  *[(name, getattr(snapshot, name)) for name in
                    ('processes', 'network', 'users', 'services', 'scheduled_tasks', 'persistence', 'defender', 'files')]]
    environment = Environment(autoescape=True, undefined=StrictUndefined, keep_trailing_newline=True, finalize=_visible)
    environment.filters.update(utc=_utc, evidence_json=_json, visible_lines=_visible_lines, size=size_text, plain=_plain,
                               technical=_technical, program=_program, record_label=_record_label,
                               command_text=lambda value: _value_text('command_line', value), capitalize_first=lambda text: text[:1].upper() + text[1:])
    source_labels = {item.artifact_id: _record_label(item) for item in [*snapshot.processes, *snapshot.persistence]}
    finding_files = {finding.finding_id: [files_by_id[ident] for ident in finding.artifact_ids if ident in files_by_id]
                     for finding in findings}
    defender_ids = {item.artifact_id for item in snapshot.defender or []}
    detections = {finding.finding_id: finding_detections(finding, snapshot) for finding in findings}
    allowed = {finding.finding_id: finding_allowed(finding, snapshot) for finding in findings}
    subjects = {finding.finding_id: _subject(
        finding, [file.path for file in finding_files[finding.finding_id] if file.path] or list(dict.fromkeys(
            map(detection_name, [*detections[finding.finding_id], *allowed[finding.finding_id]]))),
        source_labels, processes) for finding in findings}
    template = environment.from_string(files('irsnapshot.reporting').joinpath('templates/report.html.j2').read_text(encoding='utf-8'))
    rendered = template.render(
        report=report, snapshot=snapshot, analysis=analysis, findings=findings,
        outcome=report_outcome(report),
        counts=[(severity.value, sum(f.severity == severity for f in findings)) for severity in reversed(Severity)],
        processes=processes, contexts=contexts, tree_rows=tree_rows, missing_tree=missing_tree,
        referenced=[p for p in sorted(snapshot.processes, key=lambda p: (p.pid, p.artifact_id.int)) if p.artifact_id in referenced],
        links=links, persistence_findings=[f for f in findings if persistence_ids.intersection(f.artifact_ids)],
        raw_groups=raw_groups, coverage={run.collector.value: run for run in snapshot.collector_runs},
        file_coverage=coverage_text(analysis.file_check), files_unchecked=unchecked_text(analysis.file_check),
        files_note=FILES_NOTE, nothing_unread=nothing_unread_text, read_files=read_files, unread_files=unread_files, files_by_source=files_by_source,
        malware_list_line=malware_list_text(analysis), list_note=LIST_NOTE, shown_references=SHOWN_REFERENCES,
        finding_files=finding_files, subjects=subjects, facts=_facts,
        # Decoded commands, files and Defender records have their own place, so they are not repeated.
        own_evidence={finding.finding_id: [
            item for item in finding.evidence if item.field != 'decoded_command'
            and item.artifact_id not in files_by_id and item.artifact_id not in defender_ids] for finding in findings},
        connections={item.artifact_id: _connection(item) for item in snapshot.network},
        severity_text=_severity_text(findings), words=_words, period=_period(snapshot.started_at, snapshot.finished_at),
        leading=[(number, finding) for number, finding in enumerate(findings, 1) if finding.severity == findings[0].severity],
        incomplete=[run for run in snapshot.collector_runs if run.status != CollectionStatus.OK],
        unfinished=unfinished_text(report),
        defender_line=defender_result_text(analysis), defender_note=DEFENDER_NOTE,
        # Only complete records can say that there is nothing to report.
        defender_judged=(analysis.defender_check is not None and analysis.defender_check.history == 'read'
                         and analysis.defender_check.allowed_list == 'read'
                         and not any(map(analysis.rule_failed, DEFENDER_RULE_IDS))),
        finding_detections=detections, finding_allowed=allowed,
        action_text=ACTION_TEXT,
        detection_name=detection_name, detection_ran=detection_ran_text, detection_limits=detection_limits_text,
        detection_status=status_text,
        reason_text=REASON_TEXT, launcher_note=launcher_note, shown_sources=SHOWN_SOURCES,
        source_labels=source_labels,
    )
    if len(rendered.encode('utf-8')) > MAX_REPORT_BYTES:
        raise ValueError('Report exceeds the supported file size limit (128 MiB)')
    return rendered


def write_html_report(report: InvestigationReport, output: Path, *, overwrite: bool = False) -> None:
    """Publish bounded UTF-8 HTML atomically, with explicit overwrite only."""
    _publish_bytes(render_html(report).encode('utf-8'), Path(output), overwrite=overwrite)
