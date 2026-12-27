"""Bounded, isolated collection of the snapshot evidence sources."""
from __future__ import annotations

import logging
import traceback
from collections.abc import Callable
from datetime import datetime
from uuid import UUID

from irsnapshot import __version__
from irsnapshot.collectors import (defender, files, network, persistence, processes,
                                   scheduled_tasks, services, system, users)
from irsnapshot.collectors.base import CollectionContext, SystemInventory
from irsnapshot.models import (LONE_SURROGATE, CollectionIssue, CollectionStatus,
                               CollectorName, CollectorResult, CollectorRun,
                               DefenderArtifact, DefenderDetection, FileArtifact, Model, NetworkConnection, PersistenceArtifact,
                               ProcessArtifact, ScheduledTaskArtifact,
                               ServiceArtifact, SystemSnapshot,
                               UserArtifact, summarize_defender, validate_defender_records,
                               validate_file_records)
from irsnapshot.storage import SnapshotValidationError, snapshot_payload

logger = logging.getLogger(__name__)

_RESULT_TYPES = {
    CollectorName.SYSTEM: SystemInventory,
    CollectorName.PROCESSES: ProcessArtifact,
    CollectorName.NETWORK: NetworkConnection,
    CollectorName.USERS: UserArtifact,
    CollectorName.SERVICES: ServiceArtifact,
    CollectorName.SCHEDULED_TASKS: ScheduledTaskArtifact,
    CollectorName.PERSISTENCE: PersistenceArtifact,
    CollectorName.DEFENDER: DefenderArtifact,
    CollectorName.FILES: FileArtifact,
}
_SYSTEM_FIELDS = (
    "hostname", "windows_version", "architecture", "current_time", "boot_time",
    "collector_username", "collector_sid", "elevated",
)


def _replace_surrogates(value: object) -> object:
    """Copy a collected value, replacing lone surrogates in its text with U+FFFD."""
    if isinstance(value, str):
        return LONE_SURROGATE.sub('\ufffd', value) if LONE_SURROGATE.search(value) else value
    if isinstance(value, list):
        return [_replace_surrogates(item) for item in value]
    if isinstance(value, Model):
        return value.model_copy(update={
            field: _replace_surrogates(getattr(value, field)) for field in type(value).model_fields})
    return value


def _storable_result(name: CollectorName, raw: object) -> object:
    """Make a source's text safe to save, recording an issue if any had to change."""
    if not isinstance(raw, CollectorResult):
        return raw
    result = _replace_surrogates(raw)
    if result == raw:
        return raw
    result.run.issues.append(CollectionIssue(
        collector=name, category="invalid_data",
        message="Some captured text was not valid Unicode; the invalid characters were replaced.",
        observed_at=result.run.finished_at,
    ))
    if result.run.status == CollectionStatus.OK:
        result.run.status = CollectionStatus.PARTIAL
    return result


def _validated_result(name: CollectorName, raw: object, snapshot_started: datetime,
                      source_finished: datetime,
                      known_ids: set[UUID]) -> CollectorResult:
    result = CollectorResult[_RESULT_TYPES[name]].model_validate(raw)
    run = result.run
    if (run.collector != name or run.started_at < snapshot_started
            or run.finished_at > source_finished):
        raise ValueError("collector name or interval is inconsistent")
    if name == CollectorName.SYSTEM:
        if len(result.items) > 1 or (run.status in (CollectionStatus.OK, CollectionStatus.PARTIAL)
                                     and len(result.items) != 1):
            raise ValueError("system source must yield one item when available")
        artifacts = [item.system for item in result.items]
        if artifacts:
            system_artifact = artifacts[0]
            issue_fields = {issue.field for issue in run.issues
                            if issue.artifact_id == system_artifact.artifact_id}
            if any(getattr(system_artifact, field) is None and field not in issue_fields
                   for field in _SYSTEM_FIELDS):
                raise ValueError("system source omitted unavailable-field issues")
    else:
        artifacts = result.items
    item_ids = [item.artifact_id for item in artifacts]
    if len(set(item_ids)) != len(item_ids) or known_ids.intersection(item_ids):
        raise ValueError("collector returned duplicate artifact IDs")
    if name == CollectorName.PROCESSES:
        pids = [item.pid for item in artifacts]
        if len(set(pids)) != len(pids):
            raise ValueError("collector returned duplicate PIDs")
    item_index = set(item_ids)
    if any(not run.started_at <= item.observed_at <= run.finished_at for item in artifacts):
        raise ValueError("artifact lies outside its collector interval")
    if any(issue.artifact_id is not None and issue.artifact_id not in item_index
           for issue in run.issues):
        raise ValueError("issue references an absent artifact")
    return result


def _validate_persistence_sources(result: CollectorResult,
                                  results: dict[CollectorName, CollectorResult]) -> None:
    service_ids = {item.artifact_id for item in results[CollectorName.SERVICES].items}
    tasks = {item.artifact_id: item for item in results[CollectorName.SCHEDULED_TASKS].items}
    for item in result.items:
        if item.kind == "service" and item.source_artifact_id not in service_ids:
            raise ValueError("service persistence source is absent")
        if item.kind == "scheduled_task":
            task = tasks.get(item.source_artifact_id)
            if task is None or item.action_index >= len(task.actions):
                raise ValueError("scheduled-task persistence source or action is absent")


def _limited_result(name: CollectorName, result: CollectorResult,
                    results: dict[CollectorName, CollectorResult]) -> CollectorResult:
    """Record that persistence and files are only as complete as the sources they come from."""
    def missing(sources: tuple[CollectorName, ...], *complete: CollectionStatus) -> list[str]:
        return [source.value for source in sources if results[source].run.status not in complete]

    if result.run.status not in (CollectionStatus.OK, CollectionStatus.PARTIAL):
        return result
    if name == CollectorName.PERSISTENCE:
        limited_by = missing((CollectorName.SERVICES, CollectorName.SCHEDULED_TASKS), CollectionStatus.OK)
        message = f"Derived coverage limited by incomplete {', '.join(limited_by)} collection."
    else:
        limited_by = missing((CollectorName.PROCESSES, CollectorName.SERVICES, CollectorName.SCHEDULED_TASKS,
                              CollectorName.PERSISTENCE), CollectionStatus.OK, CollectionStatus.PARTIAL)
        message = f"File coverage limited by missing {', '.join(limited_by)} collection."
    if limited_by:
        result.run.issues.append(CollectionIssue(
            collector=name, category="unavailable", message=message, observed_at=result.run.finished_at))
        # With no source to take files from, nothing was checked.
        nothing_to_check = name == CollectorName.FILES and not result.items
        result.run.status = CollectionStatus.FAILED if nothing_to_check else CollectionStatus.PARTIAL
    return result


def _failed_result(context: CollectionContext, name: CollectorName,
                   started_at: datetime, exc: Exception) -> CollectorResult:
    finished_at = context.clock()
    # External exception text may contain captured commands or account data.
    issue = CollectionIssue(
        collector=name, category="invalid_data" if isinstance(exc, ValueError) else "unexpected_error",
        message="Collector result was invalid." if isinstance(exc, ValueError)
                else "Collector failed unexpectedly.",
        observed_at=finished_at, exception_type=type(exc).__name__,
    )
    return CollectorResult(items=[], run=CollectorRun(
        collector=name, status=CollectionStatus.FAILED,
        started_at=started_at, finished_at=finished_at, item_count=0,
        scope=[f"{name.value} source unavailable"], issues=[issue],
    ))


def _fits(snapshot: SystemSnapshot) -> bool:
    try:
        snapshot_payload(snapshot)
        return True
    except SnapshotValidationError:
        return False


def _replaced(snapshot: SystemSnapshot, name: CollectorName, items: list, status: CollectionStatus,
              message: str) -> SystemSnapshot:
    """Return the snapshot with other items for this source, and an issue that says why."""
    def updated(run: CollectorRun) -> CollectorRun:
        issue = CollectionIssue(collector=name, category="unavailable", message=message, observed_at=run.finished_at)
        kept = [] if status == CollectionStatus.FAILED else run.issues
        return run.model_copy(update={"status": status, "item_count": len(items), "issues": [*kept, issue]})
    return SystemSnapshot.model_validate(snapshot.model_copy(update={
        name.value: items,
        "collector_runs": [updated(run) if run.collector == name else run for run in snapshot.collector_runs]}))


def _small_enough_to_save(snapshot: SystemSnapshot) -> SystemSnapshot:
    """Leave out the file results, and then as much of the Defender results as needed, if it could not be saved with them."""
    if snapshot.files and not _fits(snapshot):
        snapshot = _replaced(snapshot, CollectorName.FILES, [], CollectionStatus.FAILED,
                             "File results were left out because the snapshot would be too large to save.")
    if snapshot.defender_detections and not _fits(snapshot):
        # Each detection keeps its name, status and times. Without its files it is judged on its own.
        items = [item if not isinstance(item, DefenderDetection) else item.model_copy(update={
            "resources": [], "resources_left_out": item.resources_left_out + len(item.resources),
            "process_name": None, "text_shortened": True}) for item in snapshot.defender]
        snapshot = _replaced(snapshot, CollectorName.DEFENDER, items, CollectionStatus.PARTIAL,
                             "Files and programs of Defender's detections were left out because the snapshot "
                             "would be too large to save. Each detection is judged on its own.")
        if not _fits(snapshot):
            check = summarize_defender(snapshot)
            snapshot = _replaced(snapshot, CollectorName.DEFENDER, [], CollectionStatus.FAILED,
                                 "Defender results were left out because the snapshot would be too large to save. "
                                 f"Detections: {check.detections}. Not confirmed as removed: {check.not_removed}. "
                                 f"Allowed threats and levels: {check.allowed_threats + len(check.allowed_levels)}.")
    return snapshot


def collect_snapshot(context: CollectionContext | None = None, *, check_files: bool = True,
                     on_files_stopped: Callable[[], None] | None = None) -> SystemSnapshot:
    """Collect local Windows evidence and retain coverage for failed sources.

    Files are read last, and only when check_files is true. Ctrl+C during that step ends the
    reading, calls on_files_stopped and keeps everything collected; at other times it interrupts.
    """
    context = context if context is not None else CollectionContext()
    context.windows.ensure_supported()
    started_at = context.clock()
    results: dict[CollectorName, CollectorResult] = {}
    known_ids: set[UUID] = set()
    modules = {
        CollectorName.SYSTEM: system,
        CollectorName.PROCESSES: processes,
        CollectorName.NETWORK: network,
        CollectorName.USERS: users,
        CollectorName.SERVICES: services,
        CollectorName.SCHEDULED_TASKS: scheduled_tasks,
        CollectorName.PERSISTENCE: persistence,
        CollectorName.DEFENDER: defender,
        CollectorName.FILES: files,
    }
    for name in CollectorName:
        source_started = context.clock()
        original_snapshot_id = context.snapshot_id
        original_clock = context.clock
        original_id_factory = context.id_factory
        original_windows = context.windows
        original_paths = context.path_context.model_copy(deep=True)
        original_sid = context.collector_sid
        try:
            if name == CollectorName.PERSISTENCE:
                raw = modules[name].collect(
                    context,
                    [item.model_copy(deep=True) for item in results[CollectorName.SERVICES].items],
                    [item.model_copy(deep=True) for item in results[CollectorName.SCHEDULED_TASKS].items],
                )
            elif name == CollectorName.FILES and not check_files:
                raw = files.skipped(context)
            elif name == CollectorName.FILES:
                raw = files.collect(context, *(
                    [item.model_copy(deep=True) for item in results[source].items]
                    for source in (CollectorName.PROCESSES, CollectorName.PERSISTENCE,
                                   CollectorName.SCHEDULED_TASKS)), on_stop=on_files_stopped)
            else:
                raw = modules[name].collect(context)
            context.snapshot_id = original_snapshot_id
            context.clock = original_clock
            context.id_factory = original_id_factory
            context.windows = original_windows
            source_finished = context.clock()
            result = _validated_result(name, _storable_result(name, raw), started_at, source_finished, known_ids)
            if name == CollectorName.PERSISTENCE:
                _validate_persistence_sources(result, results)
            if name == CollectorName.DEFENDER:
                validate_defender_records(result.items, result.run)
            if name == CollectorName.FILES:
                validate_file_records(result.items, result.run, results[CollectorName.PROCESSES].items,
                                      results[CollectorName.PERSISTENCE].items)
            if name in (CollectorName.PERSISTENCE, CollectorName.FILES):
                result = _validated_result(name, _limited_result(name, result, results),
                                           started_at, source_finished, known_ids)
            known_ids.update(item.system.artifact_id if name == CollectorName.SYSTEM
                             else item.artifact_id for item in result.items)
            if name == CollectorName.SYSTEM and result.items:
                # Later collectors open these paths, so they need the original text.
                captured = CollectorResult[SystemInventory].model_validate(raw).items[0]
                context.path_context = captured.path_context.model_copy(deep=True)
                context.collector_sid = captured.system.collector_sid
            else:
                context.path_context = original_paths
                context.collector_sid = original_sid
        except Exception as exc:
            formatted = ''.join(traceback.format_exception(exc, chain=True))
            safe_traceback = ''.join(
                char if char == '\n' or char.isprintable()
                else char.encode('unicode_escape').decode('ascii')
                for char in formatted
            )
            logger.error("%s collection failed\n%s", name.value, safe_traceback.rstrip('\n'))
            context.snapshot_id = original_snapshot_id
            context.clock = original_clock
            context.id_factory = original_id_factory
            context.windows = original_windows
            result = _failed_result(context, name, source_started, exc)
            context.path_context = original_paths
            context.collector_sid = original_sid
        results[name] = result
    snapshot = SystemSnapshot(
        snapshot_id=context.snapshot_id, tool_version=__version__,
        started_at=started_at, finished_at=context.clock(),
        system=(results[CollectorName.SYSTEM].items[0].system
                if results[CollectorName.SYSTEM].items else None),
        processes=results[CollectorName.PROCESSES].items,
        network=results[CollectorName.NETWORK].items,
        users=results[CollectorName.USERS].items,
        services=results[CollectorName.SERVICES].items,
        scheduled_tasks=results[CollectorName.SCHEDULED_TASKS].items,
        persistence=results[CollectorName.PERSISTENCE].items,
        defender=results[CollectorName.DEFENDER].items,
        files=results[CollectorName.FILES].items,
        path_context=_replace_surrogates(context.path_context.model_copy(deep=True)),
        collector_runs=[results[name].run for name in CollectorName],
    )
    return _small_enough_to_save(SystemSnapshot.model_validate(snapshot))
