"""Deterministic, escaped, standalone analyst reports; no endpoint access."""
from datetime import UTC, datetime
from importlib.resources import files
import json
from pathlib import Path
import re

from jinja2 import Environment, StrictUndefined

from irsnapshot.models import DEFENDER_RULE_IDS, InvestigationReport
from irsnapshot.reporting.coverage import (DEFENDER_NOTE, FILES_NOTE, LIST_NOTE, REASON_TEXT, SHOWN_REFERENCES,
                                           SHOWN_SOURCES, coverage_text, defender_result_text, detection_limits_text,
                                           detection_name, detection_ran_text, finding_allowed, finding_detections, launcher_note, malware_list_text, nothing_unread_text,
                                           report_outcome, size_text, source_label, unchecked_text)
from irsnapshot.reporting.json_report import MAX_REPORT_BYTES
from irsnapshot.reporting.process_tree import escape_hidden, safe_text
from irsnapshot.rules.defender_rules import ACTION_TEXT, status_text
from irsnapshot.severity import Severity
from irsnapshot.storage import _publish_bytes


def _utc(value: datetime | None) -> str:
    return value.astimezone(UTC).isoformat().replace('+00:00', 'Z') + ' (UTC)' if value else 'unavailable'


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
    environment.filters.update(utc=_utc, evidence_json=_json, visible_lines=_visible_lines, size=size_text)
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
        files_by_id=files_by_id, finding_files={
            finding.finding_id: [files_by_id[ident] for ident in finding.artifact_ids if ident in files_by_id]
            for finding in findings},
        defender_line=defender_result_text(analysis), defender_note=DEFENDER_NOTE,
        # Only complete records can say that there is nothing to report.
        defender_judged=(analysis.defender_check is not None and analysis.defender_check.history == 'read'
                         and analysis.defender_check.allowed_list == 'read'
                         and not any(map(analysis.rule_failed, DEFENDER_RULE_IDS))),
        defender_ids={item.artifact_id for item in snapshot.defender or []},
        finding_detections={finding.finding_id: finding_detections(finding, snapshot) for finding in findings},
        finding_allowed={finding.finding_id: finding_allowed(finding, snapshot) for finding in findings},
        action_text=ACTION_TEXT,
        detection_name=detection_name, detection_ran=detection_ran_text, detection_limits=detection_limits_text,
        detection_status=status_text,
        reason_text=REASON_TEXT, launcher_note=launcher_note, shown_sources=SHOWN_SOURCES,
        source_labels={item.artifact_id: source_label(item) for item in [*snapshot.processes, *snapshot.persistence]},
    )
    if len(rendered.encode('utf-8')) > MAX_REPORT_BYTES:
        raise ValueError('Report exceeds the supported file size limit (128 MiB)')
    return rendered


def write_html_report(report: InvestigationReport, output: Path, *, overwrite: bool = False) -> None:
    """Publish bounded UTF-8 HTML atomically, with explicit overwrite only."""
    _publish_bytes(render_html(report).encode('utf-8'), Path(output), overwrite=overwrite)
