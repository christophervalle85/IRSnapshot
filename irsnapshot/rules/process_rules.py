"""Ten deterministic process rules over captured, inert evidence.

The command rules inspect already-tokenized argv only. They never join and
reparse tokens, resolve a program, or execute data. IRS-P001 decodes an
EncodedCommand value once, as text for the reader; no rule matches on that text.
Supported transfer/script forms are deliberately narrow:

* certutil accepts exact ``-urlcache`` and ``-f`` no-value flags, optional
  ``-split``, then the standalone HTTP(S) source and optional output token.
  Flags may occur in any order before the source; unrelated options are rejected.
* rundll32 requires the first argument to begin with the explicit
  ``javascript:..\\mshtml,RunHTMLApplication`` form (an optional quote after
  the colon and optional backslash before ``..`` are accepted).
* regsvr32 requires an inline ``/i:http(s)://...`` token and a separate token
  whose Windows basename is exactly ``scrobj.dll``.
"""

from collections.abc import Callable
import ntpath
import re
from urllib.parse import urlsplit

from irsnapshot.analyzers.commands import HostOption, decode_encoded_command, parse_process_command
from irsnapshot.analyzers.paths import PathAssessment, classify_path
from irsnapshot.models import EvidenceItem, ProcessArtifact, ProcessNode
from irsnapshot.rules.base import AnalysisContext, Rule, make_finding
from irsnapshot.severity import Severity


# Bounds on EncodedCommand decoding, counted in captured characters.
MAX_ENCODED_VALUE_CHARACTERS = 32_767
MAX_ENCODED_REPORT_CHARACTERS = 1_000_000
_ORIGINAL_VALUE_NOTE = "The original value is in the command_line evidence."

_POWERSHELL = frozenset(("powershell", "pwsh"))
_OFFICE = frozenset(
    ("winword", "excel", "powerpnt", "outlook", "msaccess", "mspub", "onenote")
)
_RUNDLL32_SCRIPT = re.compile(
    r'''^javascript\s*:\s*["']?(?:\\)?\.\.\\mshtml\s*,\s*runhtmlapplication(?=$|[\s"'`;])''',
    re.IGNORECASE,
)


def _basename(value: str) -> str:
    return ntpath.basename(value.strip().strip('"')).casefold().removesuffix(".exe")


def _identity(process: ProcessArtifact) -> str | None:
    """Return one consistent basename, or unknown for conflicting evidence."""

    raw = [value for value in (process.executable, process.name) if value]
    if process.command_line and process.command_line[0]:
        raw.append(process.command_line[0])
    names = {_basename(value) for value in raw}
    if len(names) != 1:
        return None
    return next(iter(names), None)


def _processes(context: AnalysisContext) -> list[ProcessArtifact]:
    return sorted(
        (ProcessArtifact.model_validate(item) for item in context.snapshot.processes),
        key=lambda item: (item.artifact_id.int, item.pid),
    )


def _raw_process_evidence(process: ProcessArtifact) -> list[EvidenceItem]:
    return [
        EvidenceItem(
            artifact_id=process.artifact_id,
            field="executable",
            value=process.executable,
            explanation="Captured executable path; it is not a publisher or signature assertion.",
        ),
        EvidenceItem(
            artifact_id=process.artifact_id,
            field="command_line",
            value=list(process.command_line) if process.command_line is not None else None,
            explanation="Captured argv tokens preserved as evidence; no token was executed.",
        ),
    ]


def _host_option_evidence(
    process: ProcessArtifact, option: HostOption
) -> EvidenceItem:
    assert process.command_line is not None
    raw = [process.command_line[option.token_index]]
    if option.value is not None:
        raw.append(option.value)
    return EvidenceItem(
        artifact_id=process.artifact_id,
        field="host_option",
        value=raw,
        explanation=(
            f"Parsed PowerShell host option {option.name!r} at argv index "
            f"{option.token_index}; its value is shown as captured."
        ),
    )


def _powershell_option_findings(
    context: AnalysisContext,
    rule: Rule,
    predicate: Callable[[HostOption], bool],
    description: str,
    extra_evidence: Callable[[ProcessArtifact, HostOption], list[EvidenceItem]] = lambda *_: [],
):
    findings = []
    for process in _processes(context):
        if _identity(process) not in _POWERSHELL:
            continue
        facts = parse_process_command(process)
        option = next((item for item in facts.host_options if predicate(item)), None)
        if option is None:
            continue
        findings.append(
            make_finding(
                context,
                rule,
                artifact_ids=[process.artifact_id],
                pids=[process.pid],
                evidence=[
                    *_raw_process_evidence(process),
                    _host_option_evidence(process, option),
                    *extra_evidence(process, option),
                ],
                description=description,
            )
        )
    return findings


def _decoded_explanation(text: str | None) -> str:
    if text is None:
        return f"Not decoded: the value is not valid encoded text. {_ORIGINAL_VALUE_NOTE}"
    notes = [
        "Decoded from the captured command line.",
        "Not executed by IRSnapshot.",
        "This does not show that it ran, or that it is all that ran.",
        "May contain passwords; review before sharing.",
    ]
    if "\ufffd" in text:
        notes.append("Some bytes were not valid text and are shown as U+FFFD.")
    if any(not (" " <= char <= "~" or char in "\t\r\n\ufffd") for char in text):
        notes.append("Contains hidden or non-ASCII characters, so it may not read the way it looks. "
                     "The console and HTML reports show hidden characters as codes such as \\u202e.")
    return " ".join(notes)


def _p001(context: AnalysisContext):
    report_characters = 0

    def decoded_command(process: ProcessArtifact, option: HostOption) -> list[EvidenceItem]:
        nonlocal report_characters
        value = option.value or ""
        text = None
        if len(value) > MAX_ENCODED_VALUE_CHARACTERS:
            explanation = (
                f"Not decoded: the value is too long (over {MAX_ENCODED_VALUE_CHARACTERS:,} characters). "
                f"{_ORIGINAL_VALUE_NOTE}"
            )
        elif report_characters + len(value) > MAX_ENCODED_REPORT_CHARACTERS:
            explanation = (
                f"Not decoded: the report limit of {MAX_ENCODED_REPORT_CHARACTERS:,} "
                f"encoded characters was reached. {_ORIGINAL_VALUE_NOTE}"
            )
        else:
            report_characters += len(value)
            text = decode_encoded_command(value)
            explanation = _decoded_explanation(text)
        return [
            EvidenceItem(
                artifact_id=process.artifact_id,
                field="decoded_command",
                value=text,
                explanation=explanation,
            )
        ]

    return _powershell_option_findings(
        context,
        P001,
        lambda option: option.name == "encodedcommand" and option.value is not None,
        "PowerShell was given an encoded command, which cannot be read at a glance. Legitimate "
        "automation also uses encoded commands, so check what started it and why.",
        extra_evidence=decoded_command,
    )


def _p002(context: AnalysisContext):
    return _powershell_option_findings(
        context,
        P002,
        lambda option: option.name == "windowstyle"
        and option.value is not None
        and option.value.casefold() == "hidden",
        "PowerShell was told to hide its window. Legitimate background automation does this too, "
        "so this is a reason to look closer, not a verdict.",
    )


_OFFICE_LIMIT = "Office was recognized by file name only, so this does not verify the publisher"


def _office_child_findings(
    context: AnalysisContext,
    rule: Rule,
    accepted_children: frozenset[str],
    description: str,
):
    processes = {item.artifact_id: item for item in _processes(context)}
    nodes = sorted(context.tree.nodes, key=lambda item: item.process_id.int)
    findings = []
    for raw_node in nodes:
        node = ProcessNode.model_validate(raw_node)
        if node.parent_status != "linked" or node.parent_id is None:
            continue
        child = processes.get(node.process_id)
        parent = processes.get(node.parent_id)
        if child is None or parent is None:
            continue
        if child.created_at is None or parent.created_at is None:
            continue
        if _identity(child) not in accepted_children or _identity(parent) not in _OFFICE:
            continue
        evidence = [
            EvidenceItem(
                artifact_id=parent.artifact_id,
                field="parent.executable",
                value=parent.executable or parent.name,
                explanation="Captured parent identity used for case-insensitive basename matching.",
            ),
            EvidenceItem(
                artifact_id=parent.artifact_id,
                field="parent.created_at",
                value=parent.created_at.isoformat(),
                explanation="Captured parent creation time required for a temporally consistent tree link.",
            ),
            EvidenceItem(
                artifact_id=child.artifact_id,
                field="child.executable",
                value=child.executable or child.name,
                explanation="Captured direct-child identity used for basename matching.",
            ),
            EvidenceItem(
                artifact_id=child.artifact_id,
                field="child.created_at",
                value=child.created_at.isoformat(),
                explanation="Captured child creation time required for a temporally consistent tree link.",
            ),
            EvidenceItem(
                artifact_id=child.artifact_id,
                field="relationship",
                value=f"direct child of PID {parent.pid}",
                explanation="The deterministic tree linked both collected records directly.",
            ),
            EvidenceItem(
                artifact_id=child.artifact_id,
                field="child.command_line",
                value=list(child.command_line) if child.command_line is not None else None,
                explanation=(
                    "Captured child argv tokens preserved as evidence; no token was executed."
                    if child.command_line is not None
                    else "The child command line was not available."
                ),
            ),
        ]
        findings.append(
            make_finding(
                context,
                rule,
                artifact_ids=[parent.artifact_id, child.artifact_id],
                pids=[parent.pid, child.pid],
                evidence=evidence,
                description=description,
            )
        )
    return findings


def _p003(context: AnalysisContext):
    return _office_child_findings(
        context,
        P003,
        _POWERSHELL,
        "An Office program started PowerShell, according to the parent process and start times "
        f"that Windows reported. Legitimate Office automation can do this. {_OFFICE_LIMIT} or "
        "prove an attack.",
    )


def _p004(context: AnalysisContext):
    return _office_child_findings(
        context,
        P004,
        frozenset(("cmd",)),
        "An Office program started a command prompt (cmd.exe), according to the parent process and "
        f"start times that Windows reported. Legitimate Office automation can do this. {_OFFICE_LIMIT} "
        "or prove an attack.",
    )


def _p005(context: AnalysisContext):
    return _office_child_findings(
        context,
        P005,
        frozenset(("wscript", "cscript")),
        "An Office program started a Windows script host, according to the parent process and start "
        f"times that Windows reported. Legitimate scripts are started this way too. {_OFFICE_LIMIT} or "
        "show what the script does.",
    )


def _path_evidence(
    process: ProcessArtifact, assessment: PathAssessment
) -> list[EvidenceItem]:
    return [
        EvidenceItem(
            artifact_id=process.artifact_id,
            field="executable",
            value=process.executable,
            explanation="Captured executable path required by this location rule.",
        ),
        EvidenceItem(
            artifact_id=process.artifact_id,
            field="normalized_path",
            value=assessment.normalized_path,
            explanation="Lexically normalized Windows path derived only from captured context.",
        ),
        EvidenceItem(
            artifact_id=process.artifact_id,
            field="path_basis",
            value=assessment.basis,
            explanation="Classifier basis; this makes no ACL, trust, or existence claim.",
        ),
    ]


def _path_findings(
    context: AnalysisContext,
    rule: Rule,
    predicate: Callable[[PathAssessment], bool],
    description: str,
):
    findings = []
    for process in _processes(context):
        if process.executable is None:
            continue
        assessment = classify_path(process.executable, context.snapshot.path_context)
        if not predicate(assessment):
            continue
        findings.append(
            make_finding(
                context,
                rule,
                artifact_ids=[process.artifact_id],
                pids=[process.pid],
                evidence=_path_evidence(process, assessment),
                description=description,
            )
        )
    return findings


def _p006(context: AnalysisContext):
    return _path_findings(
        context,
        P006,
        lambda assessment: assessment.category == "temp",
        "The program runs from a TEMP folder. Installers and updaters often do this, so the "
        "location is a reason to look closer. It does not show whether the program can be trusted.",
    )


def _contains(root: str, path: str) -> bool:
    return path == root or path.startswith(root.rstrip("\\") + "\\")


def _programs_roots(context: AnalysisContext) -> tuple[str, ...]:
    """Return only conventional Local AppData ``Programs`` installation roots."""

    roots: set[str] = set()
    for known in context.snapshot.path_context.known_paths:
        if known.kind not in ("local_appdata", "profile"):
            continue
        root = classify_path(known.path, context.snapshot.path_context).normalized_path
        if root is None:
            continue
        if known.kind == "profile":
            root = ntpath.join(root, "appdata", "local")
        roots.add(ntpath.join(root, "programs"))
    return tuple(sorted(roots))


def _p007(context: AnalysisContext):
    program_roots = _programs_roots(context)

    def included(assessment: PathAssessment) -> bool:
        if assessment.category != "appdata" or assessment.normalized_path is None:
            return False
        return not any(
            _contains(root, assessment.normalized_path) for root in program_roots
        )

    return _path_findings(
        context,
        P007,
        included,
        "The program runs from AppData, outside the usual Local AppData Programs folder and outside "
        "TEMP. Legitimate per-user applications often use AppData. Only the path was checked, not "
        "the folder's permissions or whether the program can be trusted.",
    )


def _standalone_http_url(value: str) -> bool:
    if value != value.strip() or any(character.isspace() for character in value):
        return False
    try:
        parsed = urlsplit(value)
    except ValueError:
        # Malformed captured URL syntax is unsupported evidence, not a rule error.
        return False
    return parsed.scheme.casefold() in ("http", "https") and bool(parsed.netloc)


def _command_finding(
    context: AnalysisContext,
    rule: Rule,
    process: ProcessArtifact,
    extra_evidence: list[EvidenceItem],
    description: str,
):
    return make_finding(
        context,
        rule,
        artifact_ids=[process.artifact_id],
        pids=[process.pid],
        evidence=[*_raw_process_evidence(process), *extra_evidence],
        description=description,
    )


def _certutil_source(argv: list[str]) -> str | None:
    """Recognize only URLCache with no-value flags, source, optional output."""

    index = 1
    options: list[str] = []
    while index < len(argv) and argv[index].casefold() in ("-urlcache", "-f", "-split"):
        options.append(argv[index].casefold())
        index += 1
    if options.count("-urlcache") != 1 or "-f" not in options or index == len(argv):
        return None
    # The first positional token must itself be the URL source. Unknown options
    # and their possible values are not skipped or promoted into that position.
    source = argv[index]
    if not _standalone_http_url(source):
        return None
    trailing = argv[index + 1 :]
    if len(trailing) > 1 or any(
        not token or token.startswith("-") or token.casefold() == "delete"
        for token in trailing
    ):
        return None
    return source


def _p008(context: AnalysisContext):
    findings = []
    for process in _processes(context):
        argv = process.command_line
        if _identity(process) != "certutil" or not argv:
            continue
        source = _certutil_source(argv)
        if source is None:
            continue
        options = argv[1 : argv.index(source)]
        findings.append(
            _command_finding(
                context,
                P008,
                process,
                [
                    EvidenceItem(
                        artifact_id=process.artifact_id,
                        field="download_options",
                        value=options,
                        explanation="Exact supported certutil option tokens found in captured argv.",
                    ),
                    EvidenceItem(
                        artifact_id=process.artifact_id,
                        field="remote_source",
                        value=source,
                        explanation="Standalone HTTP(S) URLCache positional source after supported no-value flags.",
                    ),
                ],
                "Certutil was told to fetch a file from a web address (-urlcache with forced "
                "retrieval). Legitimate certificate administration can do this, so review the "
                "address and who ran the command.",
            )
        )
    return findings


def _p009(context: AnalysisContext):
    findings = []
    for process in _processes(context):
        argv = process.command_line
        if _identity(process) != "rundll32" or not argv or len(argv) < 2:
            continue
        pattern = argv[1]
        if _RUNDLL32_SCRIPT.match(pattern) is None:
            continue
        findings.append(
            _command_finding(
                context,
                P009,
                process,
                [
                    EvidenceItem(
                        artifact_id=process.artifact_id,
                        field="script_pattern",
                        value=pattern,
                        explanation="The explicit script-oriented pattern occupies argv index 1.",
                    )
                ],
                "Rundll32 was started in a form that runs JavaScript through mshtml "
                "(RunHTMLApplication). A normal DLL call does not match this rule. IRSnapshot did not "
                "interpret or run the script.",
            )
        )
    return findings


def _p010(context: AnalysisContext):
    findings = []
    for process in _processes(context):
        argv = process.command_line
        if _identity(process) != "regsvr32" or not argv:
            continue
        install_argument = next(
            (
                token
                for token in argv[1:]
                if token.casefold().startswith("/i:")
                and _standalone_http_url(token[3:])
            ),
            None,
        )
        target = next(
            (token for token in argv[1:] if _basename(token) == "scrobj.dll"), None
        )
        if install_argument is None or target is None:
            continue
        findings.append(
            _command_finding(
                context,
                P010,
                process,
                [
                    EvidenceItem(
                        artifact_id=process.artifact_id,
                        field="remote_install_argument",
                        value=install_argument,
                        explanation="Inline /i: argument contains a standalone HTTP(S) value.",
                    ),
                    EvidenceItem(
                        artifact_id=process.artifact_id,
                        field="scriptlet_target",
                        value=target,
                        explanation="A separate target token has the exact Windows basename scrobj.dll.",
                    ),
                ],
                "Regsvr32 was given a remote address (/i:) together with scrobj.dll, a form that can run "
                "a remote script. Normal registration of a local component does not match this rule. "
                "This does not prove that the script ran.",
            )
        )
    return findings


P001 = Rule(
    "IRS-P001", "PowerShell encoded command", Severity.MEDIUM, _p001,
    mitre_technique="T1027.010 Command Obfuscation",
    next_steps=(
        "Read the decoded command and note any URLs, files or accounts.",
        "Check the parent process and user.",
        "Ask the owner whether a management tool or script runs it.",
    ),
)
P002 = Rule(
    "IRS-P002", "PowerShell hidden window", Severity.LOW, _p002,
    mitre_technique="T1564.003 Hidden Window",
    next_steps=(
        "Read the full command line, and the decoded text under IRS-P001 if present.",
        "Check what started it.",
        "Look for a matching scheduled task or logon script.",
    ),
)
P003 = Rule(
    "IRS-P003", "Office program started PowerShell", Severity.HIGH, _p003,
    mitre_technique="T1059.001 PowerShell",
    next_steps=(
        "Ask the user which document was open and where it came from.",
        "Read the PowerShell command line.",
        "Review its child processes and connections.",
    ),
)
P004 = Rule(
    "IRS-P004", "Office program started a command shell", Severity.MEDIUM, _p004,
    mitre_technique="T1059.003 Windows Command Shell",
    next_steps=(
        "Ask which document or add-in was in use.",
        "Read the cmd command line.",
        "Review what cmd started.",
    ),
)
P005 = Rule(
    "IRS-P005", "Office program started a script host", Severity.HIGH, _p005,
    mitre_technique="T1059 Command and Scripting Interpreter",
    next_steps=(
        "Ask which document was open.",
        "Find the script path in the command line.",
        "Review the script as text without running it.",
    ),
)
P006 = Rule(
    "IRS-P006", "Process executable in TEMP", Severity.MEDIUM, _p006,
    next_steps=(
        "Check whether an install or update was running.",
        "Check the file's signature and creation time.",
        "Identify what started it.",
    ),
)
P007 = Rule(
    "IRS-P007", "Process executable in AppData", Severity.LOW, _p007,
    next_steps=(
        "Identify the application and whether the user installed it.",
        "Check the file's signature.",
        "Look for a startup entry pointing to it.",
    ),
)
P008 = Rule(
    "IRS-P008", "Certutil used with a download command", Severity.MEDIUM, _p008,
    mitre_technique="T1105 Ingress Tool Transfer",
    next_steps=(
        "Check the source address against approved sites without opening it.",
        "Locate the output file and record its hash.",
        "Identify who ran the command.",
    ),
)
P009 = Rule(
    "IRS-P009", "Rundll32 given JavaScript to run", Severity.HIGH, _p009,
    mitre_technique="T1218.011 Rundll32",
    next_steps=(
        "Preserve the full command line.",
        "Check the parent process.",
        "Review connections and child processes.",
    ),
)
P010 = Rule(
    "IRS-P010", "Regsvr32 given a remote script", Severity.HIGH, _p010,
    mitre_technique="T1218.010 Regsvr32",
    next_steps=(
        "Record the remote address without opening it.",
        "Check the parent process and user.",
        "Search proxy or DNS logs for it.",
    ),
)


PROCESS_RULES: tuple[Rule, ...] = (
    P001,
    P002,
    P003,
    P004,
    P005,
    P006,
    P007,
    P008,
    P009,
    P010,
)
