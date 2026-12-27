"""SHA-256 of the files behind running processes and startup entries.

Collection ends with this step because reading a file can make antivirus software
remove it. Every source gets a record, including those whose file could not be read.
"""
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
import logging
import ntpath
import re
import signal
from threading import Event, Thread, current_thread, main_thread
import time
from uuid import UUID

from pydantic_core import to_json

from irsnapshot.analyzers.paths import classify_path, expand_path, file_path_problem
from irsnapshot.analyzers.persistence import parse_persistence_command, parse_task_action
from irsnapshot.collectors.base import CollectionContext, RunBuilder
from irsnapshot.collectors.contracts import FileReading
from irsnapshot.models import (INCOMPLETE_FILE_REASONS, LONE_SURROGATE, CollectionIssue, CollectionStatus, CollectorName,
                               CollectorResult, CollectorRun, FileArtifact, FileReason, PathContext,
                               PersistenceArtifact, ProcessArtifact, ScheduledTaskArtifact,
                               TaskAction, path_key)

logger = logging.getLogger(__name__)

SCOPE = ['files of running processes, Run keys, Startup folders, services and scheduled tasks; '
         'local disks only; not DLLs, drivers or other users\' startup entries']

_FILE_SUFFIXES = ('.exe', '.com', '.scr', '.pif', '.bat', '.cmd', '.ps1', '.vbs', '.vbe', '.js',
                  '.jse', '.wsf', '.wsh', '.hta', '.msi', '.cpl')
_LOCATION_ORDER = {'temp': 0, 'appdata': 1, 'profile': 2}
_PROCESS_ORDER = 3
_PERSISTENCE_ORDER = {'run_key': 4, 'startup_folder': 4, 'service': 5, 'scheduled_task': 6}

# Category and wording of the run issue for each reason that leaves the check incomplete.
_ISSUES = {
    'path_too_long': ('unavailable', 'the path was too long, or too much path text was collected'),
    'too_large': ('unavailable', 'larger than the size limit'),
    'access_denied': ('access_denied', 'access was denied'),
    'in_use': ('unavailable', 'in use by another program'),
    'read_error': ('unavailable', 'Windows reported an error'),
    'blocked_by_antivirus': ('unavailable', 'blocked by antivirus software'),
    'changed': ('unavailable', 'the file changed while it was being read'),
    'timed_out': ('timeout', 'reading took too long'),
    'time_limit': ('timeout', 'the time limit for all files was reached'),
    'stopped': ('unavailable', 'the file check was stopped with Ctrl+C'),
}


@dataclass(frozen=True)
class FileLimits:
    files: int = 2000
    file_bytes: int = 512 * 1024 * 1024
    path_characters: int = 4096
    all_path_bytes: int = 4 * 1024 * 1024
    file_seconds: float = 30
    all_seconds: float = 120
    shortest_wait: float = 1  # Less than this is only given when nothing more is left.


@dataclass
class _Planned:
    path: str | None
    reason: FileReason | None  # None means the file can be opened.
    order: int
    sources: list[UUID] = field(default_factory=list)


class _Plan:
    """The files to record, one per path, with every source that points to them."""

    def __init__(self, paths: PathContext):
        self.paths = paths
        self.files: list[_Planned] = []
        self.by_path: dict[tuple[str, str], _Planned] = {}

    def add_reason(self, source: UUID, order: int, reason: FileReason) -> None:
        self.files.append(_Planned(None, reason, order, [source]))

    def add_path(self, source: UUID, order: int, captured: str, *, owner_sid: str | None = None,
                 literal: bool = False, command: bool = False) -> None:
        """literal: Windows reported the path itself, so % and quotes are not special."""
        path, reason, location = self._resolve(captured, owner_sid, literal)
        if command and reason is None and not ntpath.splitext(path)[1]:
            reason = 'unclear_command'  # Windows would look for the name with .exe added.
        order = min(order, _LOCATION_ORDER.get(location, order))
        planned = self.by_path.get(path_key(path))
        if planned is not None and planned.reason != reason:
            # The same text can be a real path in one source and unresolved in another.
            # Only one record may show the path, so the real one keeps it.
            if reason is not None:
                self.add_reason(source, order, reason)
                return
            planned.path = planned = None
        if planned is None:
            planned = self.by_path[path_key(path)] = _Planned(path, reason, order)
            self.files.append(planned)
        planned.order = min(planned.order, order)
        # One source is added in one go, so a repeat can only be the last entry.
        if planned.sources[-1:] != [source]:
            planned.sources.append(source)

    def _resolve(self, captured: str, owner_sid: str | None,
                 literal: bool) -> tuple[str, FileReason | None, str | None]:
        text = LONE_SURROGATE.sub('\ufffd', captured)
        path = text if literal else expand_path(text, self.paths, owner_sid)
        if path is None:
            path, reason = text, file_path_problem(text) or 'no_full_path'
        else:
            path = LONE_SURROGATE.sub('\ufffd', path)
            reason = file_path_problem(path)
        if reason is not None:
            return path, reason, None
        assessment = classify_path(path, self.paths, owner_sid, expand=False)
        if assessment.resolved_path is None:
            return path, 'no_full_path', None
        return assessment.resolved_path, None, assessment.category


def _first_token(command: str | None) -> str | None:
    """Return the file a command starts, or None when that would be a guess."""
    text = (command or '').strip(' \t')
    if text.startswith('"'):
        token, quote, rest = text[1:].partition('"')
        return token if token and quote and (not rest or rest[0] in ' \t') else None
    token = re.split('[ \t]', text)[0]
    return token if '"' not in token and token.lower().endswith(_FILE_SUFFIXES) else None


def _add_command(plan: _Plan, entry: PersistenceArtifact, order: int) -> str | None:
    program = _first_token(entry.command)
    if program is None:
        plan.add_reason(entry.artifact_id, order, 'unclear_command')
        return None
    plan.add_path(entry.artifact_id, order, program, owner_sid=entry.owner_sid, command=True)
    return program


def _add_script(plan: _Plan, entry: PersistenceArtifact, order: int, target) -> None:
    if target.kind == 'script' and target.path:
        plan.add_path(entry.artifact_id, order, target.path, owner_sid=entry.owner_sid, command=True)


def _add_task_action(plan: _Plan, entry: PersistenceArtifact, order: int, action: TaskAction | None) -> None:
    if action is not None and action.kind == 'com_handler':
        plan.add_reason(entry.artifact_id, order, 'com_task')
        return
    executable = (action.executable or '').strip() if action is not None and action.kind == 'exec' else ''
    if not executable:
        plan.add_reason(entry.artifact_id, order, 'unclear_command')
        return
    plan.add_path(entry.artifact_id, order, executable, command=True)
    if len(executable) > 2 and executable[0] == executable[-1] == '"':
        executable = executable[1:-1]
    _add_script(plan, entry, order, parse_task_action(action.model_copy(update={'executable': executable})))


def _plan_files(paths: PathContext, processes: list[ProcessArtifact],
                persistence: list[PersistenceArtifact], tasks: list[ScheduledTaskArtifact]) -> list[_Planned]:
    plan = _Plan(paths)
    for process in processes:
        # Some kernel processes report a bare name such as "Registry" in place of a path.
        if process.executable and ('\\' in process.executable or '/' in process.executable):
            plan.add_path(process.artifact_id, _PROCESS_ORDER, process.executable, literal=True)
        else:
            plan.add_reason(process.artifact_id, _PROCESS_ORDER, 'no_path')
    actions = {(task.artifact_id, index): action for task in tasks for index, action in enumerate(task.actions)}
    for entry in persistence:
        order = _PERSISTENCE_ORDER[entry.kind]
        if entry.kind == 'scheduled_task':
            _add_task_action(plan, entry, order, actions.get((entry.source_artifact_id, entry.action_index)))
        elif entry.kind == 'service':
            program = _add_command(plan, entry, order)
            if program and ntpath.basename(program).lower() == 'svchost.exe':
                plan.add_reason(entry.artifact_id, order, 'service_dll')
        elif entry.kind == 'run_key':
            _add_command(plan, entry, order)
            _add_script(plan, entry, order, parse_persistence_command(entry.command))
        else:
            plan.add_path(entry.artifact_id, order, entry.location, literal=True)
            if entry.target_path:
                plan.add_path(entry.artifact_id, order, entry.target_path, owner_sid=entry.owner_sid)
                _add_script(plan, entry, order, parse_persistence_command(entry.command))
            elif entry.location.lower().endswith(('.lnk', '.url')):
                plan.add_reason(entry.artifact_id, order, 'unclear_command')
    return sorted(plan.files, key=lambda planned: planned.order)


@contextmanager
def _first_interrupt_stops_reading() -> Iterator[Event]:
    """Turn the first Ctrl+C into a request to stop. The next one interrupts as usual."""
    requested = Event()
    if current_thread() is not main_thread() or signal.getsignal(signal.SIGINT) is not signal.default_int_handler:
        yield requested  # Handlers can only be set in the main thread, and another one is left alone.
        return

    def stop(signum, frame) -> None:
        signal.signal(signal.SIGINT, signal.default_int_handler)
        requested.set()

    signal.signal(signal.SIGINT, stop)
    try:
        yield requested
    finally:
        signal.signal(signal.SIGINT, signal.default_int_handler)


def _read_within(windows, path: str, max_bytes: int, seconds: float, stop_requested: Event) -> FileReading:
    """Read in a separate thread, because Windows gives no time limit for opening or reading.

    A thread that is still stuck keeps only its own result list, so a late answer is dropped.
    """
    stop, done = Event(), Event()
    results: list[FileReading] = []

    def read() -> None:
        try:
            results.append(windows.read_file(path, max_bytes=max_bytes, stop=stop))
        except Exception as exc:
            results.append(FileReading(reason='read_error', exception_type=type(exc).__name__))
        finally:
            done.set()

    deadline = time.monotonic() + seconds
    try:
        try:
            Thread(target=read, daemon=True).start()
        except RuntimeError as exc:
            return FileReading(reason='read_error', exception_type=type(exc).__name__)
        # On Windows, Ctrl+C is only noticed between waits.
        while not done.wait(max(0, min(0.2, deadline - time.monotonic()))):
            if stop_requested.is_set():
                return FileReading(reason='stopped')
            if time.monotonic() >= deadline:
                return FileReading(reason='timed_out')
    finally:
        stop.set()
    return results[0] if results else FileReading(reason='read_error')


class _PathSpace:
    """Limits how much space paths take in the saved snapshot, where some characters are escaped."""

    def __init__(self, limits: FileLimits):
        self.limits = limits
        self.used = 0

    def take(self, path: str) -> bool:
        size = len(to_json(LONE_SURROGATE.sub('\ufffd', path)))
        if len(path) > self.limits.path_characters or self.used + size > self.limits.all_path_bytes:
            return False
        self.used += size
        return True


def _seconds_for_one(limits: FileLimits, seconds_left: float) -> float:
    """Give one file at most a quarter of the time left, so a few stuck files cannot use it all."""
    return min(limits.file_seconds, seconds_left, max(limits.shortest_wait, seconds_left / 4))


def _count(number: int) -> str:
    return f'{number} file' if number == 1 else f'{number} files'


def collect(context: CollectionContext, processes: list[ProcessArtifact],
            persistence: list[PersistenceArtifact], tasks: list[ScheduledTaskArtifact],
            limits: FileLimits = FileLimits(), on_stop: Callable[[], None] | None = None):
    """Hash the planned files. The first Ctrl+C ends the reading, calls on_stop and keeps the results."""
    with _first_interrupt_stops_reading() as stop_requested:
        return _collect(context, processes, persistence, tasks, limits, stop_requested, on_stop)


def _announce(on_stop: Callable[[], None] | None) -> None:
    """Report the stop. A message that cannot be shown must not cost the files already read."""
    if on_stop is None:
        return
    try:
        on_stop()
    except Exception as exc:
        logger.warning('The stop message could not be shown (%s)', type(exc).__name__)


def _collect(context, processes, persistence, tasks, limits, stop_requested, on_stop):
    run = RunBuilder[FileArtifact](context, CollectorName.FILES, SCOPE)
    planned_files = _plan_files(context.path_context, processes, persistence, tasks)
    space = _PathSpace(limits)
    seconds_used = 0.0
    exception_types: dict[str, str] = {}
    announced = False
    for planned in planned_files[:limits.files]:
        path, opened = planned.path, None
        reading = FileReading(reason=planned.reason)
        if path is not None and not space.take(path):
            path, reading = None, FileReading(reason='path_too_long')
        elif path is not None and planned.reason is None:
            seconds_left = limits.all_seconds - seconds_used
            if stop_requested.is_set():
                reading = FileReading(reason='stopped')
            elif seconds_left <= 0:
                reading = FileReading(reason='time_limit')
            else:
                seconds = _seconds_for_one(limits, seconds_left)
                started = time.monotonic()
                reading = _read_within(context.windows, path, limits.file_bytes, seconds, stop_requested)
                seconds_used += time.monotonic() - started
                if reading.reason == 'timed_out' and seconds >= seconds_left:
                    # This wait used up the total, so the file may not have had its usual time.
                    reading = FileReading(reason='time_limit')
            if reading.reason == 'stopped' and not announced:
                announced = True
                _announce(on_stop)
            if reading.final_path is not None and path_key(reading.final_path) != path_key(path):
                opened = reading.final_path
                if not space.take(opened):
                    path, opened, reading = None, None, FileReading(reason='path_too_long')
        if reading.exception_type is not None:
            exception_types.setdefault(reading.reason, reading.exception_type)
        run.items.append(FileArtifact(
            artifact_id=context.id_factory(), observed_at=context.clock(), path=path, opened_path=opened,
            source_artifact_ids=planned.sources, state='read' if reading.reason is None else 'not_read',
            reason=reading.reason, size=reading.size, sha256=reading.sha256))
    if stop_requested.is_set() and not announced:
        _announce(on_stop)  # Nothing was left to stop, but the key press still gets an answer.
    counts = Counter(item.reason for item in run.items)
    for reason in INCOMPLETE_FILE_REASONS:
        if counts[reason]:
            category, wording = _ISSUES[reason]
            run.issue(category, f'{_count(counts[reason])} not read: {wording}.',
                      exception_type=exception_types.get(reason))
    left_out = len(planned_files) - len(run.items)
    if left_out:
        run.issue('unavailable', f'{_count(left_out)} left out: the limit is {_count(limits.files)}.')
    return run.finish()


def skipped(context: CollectionContext) -> CollectorResult[FileArtifact]:
    """Record that the person running the collection asked for files not to be read."""
    started_at = context.clock()
    finished_at = context.clock()
    return CollectorResult[FileArtifact](items=[], run=CollectorRun(
        collector=CollectorName.FILES, status=CollectionStatus.SKIPPED, started_at=started_at,
        finished_at=finished_at, item_count=0, scope=SCOPE, issues=[CollectionIssue(
            collector=CollectorName.FILES, category='unavailable', observed_at=finished_at,
            message='Files were not checked because --skip-file-check was used.')]))
