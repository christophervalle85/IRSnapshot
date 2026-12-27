"""Literal, control-safe console evidence with explicit collection coverage."""
from collections import Counter
import json

from rich.console import Console
from rich.text import Text

from irsnapshot.models import DefenderAllowed, DefenderDetection, FileArtifact, InvestigationReport
from irsnapshot.reporting.coverage import (DEFENDER_NOTE, FILES_NOTE, LIST_NOTE, REASON_TEXT, SHOWN_REFERENCES, SHOWN_SOURCES,
                                           coverage_text, defender_result_text, detection_limits_text,
                                           detection_name, detection_ran_text, finding_allowed, finding_detections, launcher_note,
                                           malware_list_text, reason_counts, size_text, source_label, unchecked_text)
from irsnapshot.reporting.process_tree import MarkedText, render_process_tree, safe_text
from irsnapshot.rules.defender_rules import ACTION_TEXT, status_text
from irsnapshot.severity import Severity

# Keeps one long script from pushing the other findings out of view.
MAX_DECODED_ROWS = 200
# Longer texts from Defender are cut here. The JSON and HTML reports have all of the saved text.
MAX_DEFENDER_TEXT = 200


def render_console(report: InvestigationReport, console: Console) -> None:
    """Present validated evidence, never interpret evidence as Rich markup/links."""
    report = InvestigationReport.model_validate(report)
    snapshot, analysis = report.snapshot, report.analysis

    def line(value: object = '') -> None:
        console.print(MarkedText(safe_text(str(value), console.encoding), '    > '))

    def decoded_block(text: str) -> None:
        # Every row is marked, wrapped ones too, so the text cannot pass for a report line.
        line('  Decoded command. Do not paste into PowerShell:')
        rows: list[Text] = []
        for row in text.replace('\r\n', '\n').split('\n'):
            if len(rows) > MAX_DECODED_ROWS:
                break
            shown = Text(safe_text(row, console.encoding))
            rows.extend(shown.wrap(console, max(console.width - 6, 1)) or [shown])
        for row in rows[:MAX_DECODED_ROWS]:
            console.print(Text('    | ') + row)
        if len(rows) > MAX_DECODED_ROWS:
            line(f'  Decoded command cut after {MAX_DECODED_ROWS} rows. The JSON and HTML reports have all of it.')

    line(f'IRSnapshot {snapshot.snapshot_id}')
    line(f'Collected {snapshot.started_at.isoformat()} to {snapshot.finished_at.isoformat()} (UTC)')
    if snapshot.system is None:
        line('System information unavailable')
    else:
        system = snapshot.system
        line(f'Host: {system.hostname or "unavailable"} | Windows: {system.windows_version or "unavailable"} | Architecture: {system.architecture or "unavailable"}')
        line(f'Collector identity: {system.collector_username or "unavailable"}; SID: {system.collector_sid or "unavailable"}; elevated: {system.elevated}')
    line('Collection coverage')
    line(f'  {coverage_text(analysis.file_check)}')
    line(f'  {malware_list_text(analysis)}')
    line(f'  {defender_result_text(analysis)}')
    for run in sorted(snapshot.collector_runs, key=lambda run: run.collector.value):
        line(f'  {run.collector.value}: {run.status.value}; {run.item_count} items; scope: {json.dumps(run.scope, ensure_ascii=False)}')
        for issue in sorted(run.issues, key=lambda item: (item.observed_at, item.category, item.field or '', item.message)):
            line(f'    {issue.category}: {issue.message}; field={issue.field}; target={issue.target}; artifact={issue.artifact_id}')
    line(f'Analysis: {"complete" if analysis.complete else "INCOMPLETE"}; ruleset {analysis.ruleset_version}')
    for issue in analysis.issues:
        line(f'  {issue.component} {issue.rule_id or ""}: {issue.message}')
    counts = {severity: sum(f.severity == severity for f in analysis.findings) for severity in Severity}
    line('Findings: ' + ', '.join(f'{severity.value}={counts[severity]}' for severity in reversed(Severity)))
    if not analysis.findings:
        line('No findings. This does not imply a clean host or complete coverage; only supported rules and available evidence were evaluated.')
    contexts = {context.finding_id: context for context in analysis.finding_context}
    process_by_id = {process.artifact_id: process for process in snapshot.processes}

    def shortened(values: list) -> str:
        more = len(values) - SHOWN_REFERENCES
        return ', '.join(map(str, values[:SHOWN_REFERENCES])) + (f' and {more} more' if more > 0 else '')

    def process_labels(identifiers) -> str:
        return shortened([
            f'{process_by_id[ident].name or "unknown"} (PID {process_by_id[ident].pid}; {ident})'
            for ident in identifiers
        ]) or 'none'

    sources = {item.artifact_id: item for item in [*snapshot.processes, *snapshot.persistence]}

    def file_lines(item: FileArtifact) -> None:
        line(f'  Path: {item.path}')
        if item.opened_path is not None:
            line(f'    Opened path: {item.opened_path}')
        line(f'    SHA-256: {item.sha256}' if item.reason is None else f'    {REASON_TEXT[item.reason]}')
        if item.size is not None:
            line(f'    Size: {size_text(item.size)}')
        shown = ', '.join(source_label(sources[ident]) for ident in item.source_artifact_ids[:SHOWN_SOURCES])
        more = len(item.source_artifact_ids) - SHOWN_SOURCES
        line(f'    Sources: {shown}' + (f' and {more} more' if more > 0 else ''))
        if item.state == 'read' and (note := launcher_note(item.opened_path or item.path)):
            line(f'    {note}')

    def short(text: str) -> str:
        return text if len(text) <= MAX_DEFENDER_TEXT else text[:MAX_DEFENDER_TEXT] + '... (cut here)'

    def allowed_lines(item: DefenderAllowed) -> None:
        ident = '' if item.threat_id is None else f'; threat ID: {item.threat_id}'
        line(f'  {short(detection_name(item))}')
        line(f'    Defender is set to: {ACTION_TEXT[item.action_id]}{ident}')

    def detection_lines(item: DefenderDetection) -> None:
        line(f'  Malware name: {short(detection_name(item))}')
        line(f'    Status: {status_text(item)}; '
             f'last change: {item.changed_at.isoformat() if item.changed_at else "unavailable"}; '
             f'first detected: {item.detected_at.isoformat() if item.detected_at else "unavailable"}')
        line(f'    Ran on this PC: {detection_ran_text(item)}')
        for resource in item.resources[:SHOWN_SOURCES]:
            line(f'    File or location: {short(resource)}')
        if len(item.resources) > SHOWN_SOURCES:
            line(f'    File or location: {len(item.resources) - SHOWN_SOURCES} more in the JSON and HTML reports')
        if item.process_name:
            line(f'    Process: {short(item.process_name)}')
        if limits := detection_limits_text(item):
            line(f'    {limits}')

    defender_ids = {item.artifact_id for item in snapshot.defender or []}
    files_by_id = {item.artifact_id: item for item in snapshot.files or []}
    for finding in analysis.findings:
        line(f'{finding.rule_id} [{finding.severity.value}] {finding.title} ({finding.finding_id})')
        line(f'  {finding.description}')
        if finding.mitre_technique:
            line(f'  MITRE technique: {finding.mitre_technique}')
        if finding.next_steps:
            line('  What to check next:')
            for number, step in enumerate(finding.next_steps, 1):
                line(f'    {number}. {step}')
        found_files = [files_by_id[ident] for ident in finding.artifact_ids if ident in files_by_id]
        for item in found_files[:SHOWN_SOURCES]:
            file_lines(item)
        if len(found_files) > SHOWN_SOURCES:
            line(f'  and {len(found_files) - SHOWN_SOURCES} more files')
        found_detections = finding_detections(finding, snapshot)
        for item in found_detections[:SHOWN_SOURCES]:
            detection_lines(item)
        if len(found_detections) > SHOWN_SOURCES:
            line(f'  and {len(found_detections) - SHOWN_SOURCES} more in the JSON and HTML reports')
        found_allowed = finding_allowed(finding, snapshot)
        for item in found_allowed[:SHOWN_SOURCES]:
            allowed_lines(item)
        if len(found_allowed) > SHOWN_SOURCES:
            line(f'  and {len(found_allowed) - SHOWN_SOURCES} more in the JSON and HTML reports')
        line(f'  Artifacts: {shortened(finding.artifact_ids)}; PIDs: {shortened(finding.pids) or "none"}')
        for evidence in finding.evidence:
            if evidence.artifact_id in files_by_id or evidence.artifact_id in defender_ids:
                continue  # Already shown above.
            if evidence.field == 'decoded_command':
                line(f'  {evidence.artifact_id} {evidence.field}: {evidence.explanation}')
                if isinstance(evidence.value, str):
                    decoded_block(evidence.value)
                continue
            line(f'  {evidence.artifact_id} {evidence.field} = {json.dumps(evidence.value, ensure_ascii=False)}; {evidence.explanation}')
        context = contexts.get(finding.finding_id)
        if context:
            line('  Correlation only (associations, not additional findings)')
            line(f'    Processes: {process_labels(context.process_ids)}')
            line(f'    Ancestors: {process_labels(context.ancestor_ids)}')
            line(f'    Children: {process_labels(context.child_ids)}')
            line(f'    Connections: {shortened(context.connection_ids) or "none"}')
    line('Process ancestry retains uncertain parent statuses; correlations do not inherit severity.')
    represented = {node.process_id for node in analysis.process_tree.nodes}
    processes = [process for process in snapshot.processes if process.artifact_id in represented]
    console.print(render_process_tree(analysis.process_tree, processes, console.encoding, console.width))
    for process in sorted(snapshot.processes, key=lambda item: (item.pid, item.artifact_id.int)):
        if process.artifact_id not in represented:
            line(f'  {process.name or "unknown"} (PID {process.pid}): not represented in tree')
    line('Network ownership (snapshot PID associations, not historical proof)')
    connections = {connection.artifact_id: connection for connection in snapshot.network}
    if not connections:
        line('  No network items captured; see collection status for coverage.')
    for link in analysis.network_links:
        connection = connections[link.connection_id]
        remote = f'{connection.remote.address}:{connection.remote.port}' if connection.remote else 'none'
        owner = process_labels([link.process_id]) if link.process_id is not None else 'unavailable'
        line(f'  {link.connection_id}: {connection.protocol} {connection.local.address}:{connection.local.port} -> {remote}; owning PID={connection.owning_pid}; {link.status}; owner: {owner}')
    linked = {link.connection_id for link in analysis.network_links}
    for ident in sorted(connections.keys() - linked, key=lambda item: item.int):
        line(f'  {ident}: ownership association unavailable')
    line(f'Persistence inventory: {len(snapshot.persistence)} entries; {len(snapshot.scheduled_tasks)} scheduled tasks; {len(snapshot.services)} services')
    line('Microsoft Defender')
    line(f'  {defender_result_text(analysis)}')
    if status := snapshot.defender_status:
        if status.definitions_updated_at:
            line(f'  Definitions updated: {status.definitions_updated_at.isoformat()}')
        line(f'  {DEFENDER_NOTE}')
    line('Files')
    if (listed := analysis.malware_list) and listed.list_sha256 is not None:
        line(f'  {malware_list_text(analysis)}')
        line(f'    List file name: {listed.list_name}')
        line(f'    List SHA-256: {listed.list_sha256}')
        line(f'    Lines used: {listed.rows_accepted:,}; lines not used: {listed.rows_rejected:,}')
        line(f'    {LIST_NOTE}')
    unchecked = unchecked_text(analysis.file_check)
    line(f'  {unchecked or FILES_NOTE}')
    if not unchecked:
        with_path = [item for item in snapshot.files or [] if item.path is not None]
        read = [item for item in with_path if item.state == 'read']
        if not read:
            line('  No files were read.')
        for item in read + [item for item in with_path if item.state != 'read']:
            file_lines(item)
        without_path = Counter(item.reason for item in snapshot.files or [] if item.path is None)
        if without_path:
            line(f'  Not read, no path to show: {reason_counts(without_path)}')
    line('Factual timeline (UTC; reported times and observed collection boundaries)')
    for event in analysis.timeline:
        line(f'  {event.timestamp.isoformat()} [{event.basis}] {event.kind}: {event.description}')
    line('A point-in-time snapshot cannot reconstruct exited processes or past connections. Missing evidence and unsupported command grammar limit matching.')
    line(defender_result_text(analysis))
    line(malware_list_text(analysis))
