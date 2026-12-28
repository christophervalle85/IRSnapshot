"""Rules about the files that were read during collection."""
from irsnapshot.models import MALWARE_LIST_RULE, EvidenceItem, FileArtifact, Finding
from irsnapshot.rules.base import AnalysisContext, Rule, make_finding
from irsnapshot.severity import Severity


def _count(number: int, one: str, several: str) -> str:
    return f'{number} {one if number == 1 else several}'


def _evidence(file: FileArtifact) -> list[EvidenceItem]:
    values = [('sha256', file.sha256, 'SHA-256 of the file. It is on the supplied known-malware list.'),
              ('path', file.path, 'Path where the file was found during collection.')]
    if file.opened_path is not None:
        values.append(('opened_path', file.opened_path, 'Full path of the file that Windows opened.'))
    return [EvidenceItem(artifact_id=file.artifact_id, field=field, value=value, explanation=explanation)
            for field, value, explanation in values]


def _evaluate_f001(context: AnalysisContext) -> list[Finding]:
    by_hash: dict[str, list[FileArtifact]] = {}
    for file in context.snapshot.files or []:
        if file.sha256 in context.listed_hashes:
            by_hash.setdefault(file.sha256, []).append(file)
    pids = {process.artifact_id: process.pid for process in context.snapshot.processes}
    findings = []
    for files in by_hash.values():
        sources = {ident for file in files for ident in file.source_artifact_ids}
        running = [pids[ident] for ident in sources if ident in pids]
        # Paths stay in the evidence: this text keeps its line breaks in the HTML report.
        findings.append(make_finding(
            context, F001, artifact_ids=[*sources, *(file.artifact_id for file in files)], pids=running,
            evidence=[item for file in files for item in _evidence(file)],
            description=(
                f'{_count(len(files), "file", "files")} with this SHA-256 {"was" if len(files) == 1 else "were"} found '
                f'during collection, used by {_count(len(running), "running process", "running processes")} and '
                f'{_count(len(sources) - len(running), "startup entry", "startup entries")}. '
                'A program can have started from an earlier file at the same path. If this is a Windows file or '
                'a program you know, check the list before acting.')))
    return findings


F001 = Rule(
    rule_id=MALWARE_LIST_RULE,
    title='File found at this path matches the supplied malware list',
    severity=Severity.HIGH,
    evaluator=_evaluate_f001,
    next_steps=(
        'Take the PC off the network.',
        'Keep the file and do not open it.',
        'Check where the list came from.',
    ),
)

FILE_RULES = (F001,)
