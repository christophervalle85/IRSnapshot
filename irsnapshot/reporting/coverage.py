"""Shared wording for what the file check covered, and what it did not."""
from collections.abc import Mapping
import ntpath
from typing import Literal

from irsnapshot.models import (DEFENDER_RULE_IDS, AnalysisResult, CollectionStatus, DefenderAllowed,
                               DefenderCheck, DefenderDetection, FileCheckSummary, FileReason,
                               Finding, InvestigationReport, PersistenceArtifact, ProcessArtifact, SystemSnapshot)
from irsnapshot.rules.defender_rules import allowed_text, superseded_text

FILE_CHECK_WARNING = (
    'Program files will be read to record their SHA-256. This can make antivirus software remove '
    'a file or upload it. To avoid that, use --skip-file-check.')
LAUNCHER_NOTE = 'Only the launcher was checked. What it runs was not.'
FILES_NOTE = (
    'Each entry is the file found at this path during collection. It may not be the file that the '
    'program started from. A SHA-256 identifies a file. It does not say if the file is good or bad.')

LIST_NOTE = 'IRSnapshot cannot tell how old or complete this list is.'

DEFENDER_NOTE = (
    'These are the records of Microsoft Defender Antivirus and the threats it is set to allow, read before any program '
    'file was opened. '
    'IRSnapshot did not scan for malware, and someone with administrator rights can change what Defender reports.')

# Older Defender definitions than this may miss newer malware, so the outcome is not complete.
MAX_DEFINITIONS_AGE_DAYS = 7

# More references than this are cut in a finding, so its text stays in view. JSON has all of them.
SHOWN_REFERENCES = 20

# More sources than this are cut (console) or folded (HTML), so one common file stays readable.
SHOWN_SOURCES = 5

_LAUNCHERS = {'rundll32', 'regsvr32', 'mshta', 'msiexec', 'cmd', 'powershell', 'pwsh', 'wscript',
              'cscript', 'svchost', 'dllhost', 'taskhostw'}

# One explanation per reason, for a single file. Documented limits come first, then the reasons
# that leave the check incomplete. The HTML report lists them from the end.
REASON_TEXT: dict[FileReason, str] = {
    'no_path': 'Not read: Windows gave no path for this process.',
    'com_task': 'Not read: this scheduled task starts a COM component, not a file.',
    'service_dll': 'Not read: the DLL that this service runs is not checked.',
    'no_full_path': 'Not read: the full path is not known.',
    'unclear_command': 'Not read: the command does not show clearly which file it starts.',
    'unsupported_path': 'Not read: this kind of path or file name is not supported.',
    'not_local': 'Not read: the file is on a network drive or a drive that is not available.',
    'link': 'Not read: the path goes through a link.',
    'cloud_only': 'Not read: the contents are stored online, not on this PC.',
    'not_a_file': 'Not read: this is a folder or a device.',
    'not_found': 'Not read: there was no file at this path during collection.',
    'path_too_long': 'Not read: the path is too long, or too much path text was collected.',
    'too_large': 'Not read: the file is larger than the size limit.',
    'access_denied': 'Not read: access was denied.',
    'in_use': 'Not read: another program was using the file.',
    'read_error': 'Not read: Windows reported an error.',
    'blocked_by_antivirus': 'Not read: antivirus software blocked the file.',
    'changed': 'Not read completely: the file changed while it was being read.',
    'timed_out': 'Not read completely: reading took too long.',
    'time_limit': 'Not read: the time limit for all files was reached.',
    'stopped': 'Not read: the file check was stopped with Ctrl+C.',
}

# What to say instead of a file list when there is none.
UNCHECKED_TEXT = {
    'skipped': 'Files were not checked because this step was skipped by request. No SHA-256 was recorded.',
    'failed': 'Files could not be checked. No SHA-256 was recorded.',
    'not_captured': 'This snapshot was made before file checks existed. No SHA-256 was recorded.',
}

# Wording after a count, for one file and for several.
_COUNTED: dict[FileReason, tuple[str, str]] = {
    'no_path': ('process without a path', 'processes without a path'),
    'com_task': ('COM task', 'COM tasks'),
    'service_dll': ('service DLL', 'service DLLs'),
    'no_full_path': ('without a full path', 'without a full path'),
    'unclear_command': ('unclear command', 'unclear commands'),
    'unsupported_path': ('unsupported path', 'unsupported paths'),
    'not_local': ('not on a local drive', 'not on a local drive'),
    'link': ('link', 'links'),
    'cloud_only': ('stored online only', 'stored online only'),
    'not_a_file': ('folder or device', 'folders or devices'),
    'not_found': ('not found', 'not found'),
    'path_too_long': ('path too long', 'paths too long'),
    'too_large': ('too large', 'too large'),
    'access_denied': ('access denied', 'access denied'),
    'in_use': ('in use', 'in use'),
    'read_error': ('read error', 'read errors'),
    'blocked_by_antivirus': ('blocked by antivirus', 'blocked by antivirus'),
    'changed': ('changed while reading', 'changed while reading'),
    'timed_out': ('timed out', 'timed out'),
    'time_limit': ('time limit', 'time limit'),
    'stopped': ('stopped with Ctrl+C', 'stopped with Ctrl+C'),
}


def reason_counts(reasons: Mapping[FileReason, int]) -> str:
    """List the reasons with their counts, the most common first."""
    ordered = sorted(reasons.items(), key=lambda item: (-item[1], item[0]))
    return ', '.join(f'{count} {_COUNTED[reason][count > 1]}' for reason, count in ordered)


def coverage_text(summary: FileCheckSummary | None) -> str:
    """Describe the file check in one line. None means the analysis predates it."""
    if summary is None or summary.state == 'not_captured':
        return 'Files: this snapshot was made before file checks existed.'
    if summary.state == 'skipped':
        return 'Files: not checked, skipped by request.'
    if summary.state == 'failed':
        return 'Files: could not be checked.'
    text = f'Files: {summary.read} read, {summary.not_read} not read'
    if summary.reasons:
        text += f' ({reason_counts(summary.reasons)})'
    text += '.'
    if summary.sources_not_reached:
        text += f' {not_reached_text(summary)} not reached.'
    return text


def _counted(number: int, one: str, several: str) -> str:
    return f'{number:,} {one if number == 1 else several}'


def malware_list_text(analysis: AnalysisResult) -> str:
    """Describe the comparison with the known-malware list in one line."""
    check = analysis.malware_list
    if check is None:
        return 'Known-malware list: this analysis was made before the check existed.'
    if check.state == 'not_supplied':
        return 'Known-malware list: not checked, no list was given.'
    if check.state == 'not_compared':
        return 'Known-malware list: not compared, this snapshot has no SHA-256 of any file.'
    text = (f'Known-malware list: {_counted(check.files_compared, "file", "files")} compared with '
            f'{_counted(check.rows_accepted, "listed hash", "listed hashes")}, ')
    if check.files_matched:
        text += _counted(check.files_matched, 'file matches.', 'files match.')
        if analysis.missing_malware_finding:
            text += ' The finding could not be created.'
    else:
        text += 'no match. No match does not mean a file is safe.'
    if check.rows_rejected:
        text += f' {_counted(check.rows_rejected, "line", "lines")} of the list could not be used.'
    return text


_DEFENDER_STATE = {
    'on': 'on.',
    'real_time_off': 'on, but real-time protection is off.',
    'passive': 'running only as a backup to another antivirus (passive mode). Check the records of that antivirus too.',
    'off': 'turned off. Check if another antivirus protects this PC. Malware can also turn Defender off.',
    'not_installed': 'not found, which is unusual on Windows 10 and 11. Check which antivirus protects this PC.',
    'unknown': 'its state could not be read.',
}


_NOT_ADMIN = 'IRSnapshot was not run as administrator, so run it as administrator'
_ADMIN_UNKNOWN = 'It is not known if IRSnapshot was run as administrator, so run it as administrator'


def _definitions_text(check: DefenderCheck) -> str:
    age = check.definitions_age_days
    if age is None or age <= MAX_DEFINITIONS_AGE_DAYS:
        return ''
    return f' Its definitions were more than {age - 1:,} days old, so it may have missed newer malware.'


def _history_text(check: DefenderCheck) -> str:
    if check.state == 'not_installed':
        return ''
    if check.history == 'not_read':
        return (' Its earlier detections and the threats it is set to allow were not read.'
                if check.allowed_list == 'not_read' else ' Its earlier detections were not read.')
    if not check.detections:
        return {'read': ' No detections on record. That does not mean the PC is safe.',
                'partly_read': ' No detection could be read, but some records are missing.',
                'not_admin': f' No detections on record. {_NOT_ADMIN} to be sure.',
                'admin_unknown': f' No detections on record. {_ADMIN_UNKNOWN} to be sure.'}[check.history]
    text = (f' {_counted(check.detections, "detection", "detections")} on record, '
            f'{check.not_removed} not confirmed as removed.')
    if check.superseded:
        text += f' {superseded_text(check.superseded)}'
    return text + {'read': '', 'partly_read': ' Some records are missing.',
                   'not_admin': f' {_NOT_ADMIN} to be sure that none are missing.',
                   'admin_unknown': f' {_ADMIN_UNKNOWN} to be sure that none are missing.'}[check.history]


def _allowed_text(check: DefenderCheck) -> str:
    text = ''
    if check.allowed_threats or check.allowed_levels:
        text = f' Defender is {allowed_text(check.allowed_threats, check.allowed_levels)}.'
    if check.allowed_list == 'partly_read':
        text += ' Some of the threats it is set to allow could not be read.'
    elif check.allowed_list == 'not_read' and check.history != 'not_read':
        text += ' The threats it is set to allow were not read.'
    return text


def defender_text(check: DefenderCheck | None) -> str:
    """Describe Defender's state and records in one line. None means the analysis predates it."""
    if check is None or check.state == 'not_captured':
        return 'Microsoft Defender: this snapshot was made before Defender checks existed.'
    return (f'Microsoft Defender: {_DEFENDER_STATE[check.state]}{_definitions_text(check)}{_history_text(check)}'
            f'{_allowed_text(check)}')


def defender_result_text(analysis: AnalysisResult) -> str:
    """Add to the Defender line what the rest of the analysis knows about it."""
    text = defender_text(analysis.defender_check)
    if any(map(analysis.rule_failed, DEFENDER_RULE_IDS)):
        text += ' Not every finding could be created.'
    if analysis.file_check and 'blocked_by_antivirus' in analysis.file_check.reasons:
        text += ' Antivirus blocked a file after these records were read. Run IRSnapshot again to see any new record.'
    return text


def finding_detections(finding: Finding, snapshot: SystemSnapshot) -> list[DefenderDetection]:
    """The detections a finding is about, the newest first."""
    wanted = set(finding.artifact_ids)
    found = [item for item in snapshot.defender_detections if item.artifact_id in wanted]
    return sorted(found, key=lambda item: (item.changed_at is not None, item.changed_at and item.changed_at.timestamp(),
                                           item.artifact_id.int), reverse=True)


def finding_allowed(finding: Finding, snapshot: SystemSnapshot) -> list[DefenderAllowed]:
    """The allowed threats and levels a finding is about, in the order they were read."""
    wanted = set(finding.artifact_ids)
    return [item for item in snapshot.defender_allowed if item.artifact_id in wanted]


def detection_name(item: DefenderDetection | DefenderAllowed) -> str:
    if isinstance(item, DefenderAllowed) and item.threat_level is not None:
        return f'Every threat of level {item.threat_level}'
    return item.threat_name or f'Name not available (threat ID {"unknown" if item.threat_id is None else item.threat_id})'


def detection_ran_text(item: DefenderDetection) -> str:
    return {True: 'Yes, according to Defender', False: 'No, according to Defender',
            None: 'Not recorded'}[item.did_execute]


def detection_limits_text(item: DefenderDetection) -> str | None:
    """Say what is missing from a record that was too long to keep in full."""
    parts = []
    if item.resources_left_out:
        parts.append(f'Files or locations left out: {item.resources_left_out:,}.')
    if item.text_shortened:
        parts.append('Long text was shortened.')
    return ' '.join(parts) or None


def not_reached_text(summary: FileCheckSummary) -> str:
    missed = summary.sources_not_reached
    return f'{missed} ' + ('process or startup entry' if missed == 1 else 'processes or startup entries')


def nothing_unread_text(summary: FileCheckSummary) -> str:
    """What to say when no file is recorded as unread, which is not always good news."""
    if summary.sources_not_reached:
        return f'No unread files on record, but the check did not reach {not_reached_text(summary)}.'
    return 'Every file on record was read.' if summary.read else 'No files on record.'


def report_outcome(report: InvestigationReport) -> Literal['partial', 'limited', 'complete']:
    """partial: something failed. limited: finished, but some checks were not run."""
    if not report.analysis.complete or any(run.status != CollectionStatus.OK for run in report.snapshot.collector_runs):
        return 'partial'
    files = report.analysis.file_check
    if (files is None or files.state != 'checked' or not files.read or files.not_read
            or files.sources_not_reached):
        return 'limited'
    defender = report.analysis.defender_check
    # Defender's allow list needs no check here: when it was not read, the run is partial.
    if (defender is None or (defender.state, defender.history) != ('on', 'read')
            or defender.definitions_age_days is None or defender.definitions_age_days > MAX_DEFINITIONS_AGE_DAYS):
        return 'limited'
    listed = report.analysis.malware_list
    if listed is None or listed.state != 'checked' or listed.rows_rejected:
        return 'limited'
    return 'complete'


_UNFINISHED_DEFENDER = {
    'real_time_off': 'the real-time protection of Microsoft Defender was off',
    'passive': 'Microsoft Defender was only a backup to another antivirus',
    'off': 'Microsoft Defender was turned off',
    'not_installed': 'Microsoft Defender was not found',
    'unknown': 'the state of Microsoft Defender could not be read',
}


def unfinished_text(report: InvestigationReport) -> str:
    """Name what kept the outcome from being complete, or return an empty text."""
    analysis, runs = report.analysis, report.snapshot.collector_runs
    parts = []
    if missing := sum(run.status != CollectionStatus.OK for run in runs):
        parts.append(f'{missing} of {len(runs)} evidence sources {"was" if missing == 1 else "were"} not read completely')
    if not analysis.complete:
        parts.append('part of the analysis did not finish')
    files, defender, listed = analysis.file_check, analysis.defender_check, analysis.malware_list
    if files is None or files.state != 'checked':
        parts.append('program files were not checked')
    elif not files.read:
        parts.append('no program file was read')
    elif files.not_read or files.sources_not_reached:
        parts.append('some program files were not read')
    if listed is None or listed.state != 'checked':
        parts.append('no files were compared with a known-malware list')
    elif listed.rows_rejected:
        parts.append('part of the known-malware list could not be used')
    if defender is None or defender.state == 'not_captured':
        parts.append('Microsoft Defender was not checked')
    else:
        if defender.state != 'on':
            parts.append(_UNFINISHED_DEFENDER[defender.state])
        if defender.history != 'read' and defender.state != 'not_installed':
            records = 'were not read' if defender.history == 'not_read' else 'may be incomplete'
            parts.append(f"Microsoft Defender's records {records}")
        if defender.state == 'on' and (defender.definitions_age_days is None
                                       or defender.definitions_age_days > MAX_DEFINITIONS_AGE_DAYS):
            parts.append("the age of Microsoft Defender's definitions is not known" if defender.definitions_age_days is None
                         else "Microsoft Defender's definitions were old")
    return ' and '.join(filter(None, (', '.join(parts[:-1]), parts[-1]))) if parts else ''


def launcher_note(path: str | None) -> str | None:
    """Return a note when the file only starts other code, so its own hash says little."""
    name = ntpath.basename((path or '').strip('"')).lower().removesuffix('.exe')
    return LAUNCHER_NOTE if name in _LAUNCHERS else None


def unchecked_text(summary: FileCheckSummary | None) -> str | None:
    """Explain why there is no file list, or None when files were checked."""
    return UNCHECKED_TEXT.get('not_captured' if summary is None else summary.state)


def source_label(source: ProcessArtifact | PersistenceArtifact) -> str:
    """Name the process or startup entry that points to a file."""
    if isinstance(source, ProcessArtifact):
        return f'{source.name or "unknown"} (PID {source.pid})'
    return f'{source.entry_name or "unnamed"} ({source.kind.replace("_", " ")})'


def size_text(size: int) -> str:
    """Show a readable size and the exact number of bytes."""
    exact = f'{size:,} byte' + ('' if size == 1 else 's')
    value, units = float(size), iter(('KiB', 'MiB', 'GiB', 'TiB', 'PiB'))
    unit = None
    while round(value, 1) >= 1024 and (larger := next(units, None)):
        value, unit = value / 1024, larger
    return f'{value:,.1f} {unit} ({exact})' if unit else exact
