"""Microsoft Defender Antivirus: its state, the detections in its records and the threats it is set to allow.

Only reads. It runs before any program file is opened, because opening one can make
Defender react and add new records.
"""
from pydantic import ValidationError

from irsnapshot.collectors.base import CollectionContext, RunBuilder, classify_exception, reported_time
from irsnapshot.collectors.contracts import DefenderReading, WindowsQuery
from irsnapshot.models import (DEFENDER_MAX_ALLOWED, DEFENDER_MAX_DETECTIONS, CollectorName, DefenderAllowed,
                               DefenderDetection, DefenderStatus, defender_state)

SCOPE = ['state of Microsoft Defender Antivirus, the detections in its records and the threats it is set to allow; '
         'not its other settings, its exclusions or other antivirus software']


def collect(context: CollectionContext):
    run = RunBuilder[DefenderStatus | DefenderDetection | DefenderAllowed](context, CollectorName.DEFENDER, SCOPE)
    service = None
    try:
        service = context.windows.defender_service()
    except Exception as exc:
        run.issue(classify_exception(exc), 'The state of the Defender service could not be read.',
                  exception_type=type(exc).__name__)
    # Without a clear answer about the service, Defender itself may still answer.
    can_ask = service not in ('stopped', 'not_installed')
    reading = DefenderReading()
    if can_ask:
        response = context.windows.run_query(WindowsQuery.DEFENDER_STATUS)
        run.adapter_issues(response.issues)
        reading = response.items[0] if response.items else reading
    status = _status(context, run, service, reading)
    if can_ask:
        status = _read_history(context, run, status)
        status = _read_allowed(context, run, status)
    state = defender_state(status)
    if state == 'unknown' and not run.issues:
        run.issue('unavailable', 'The state that Defender reported is not clear.')
    if state in ('on', 'real_time_off') and status.definitions_updated_at is None:
        run.issue('unavailable', 'Defender did not report when its definitions were updated.')
    run.items.insert(0, status)
    return run.finish()


def _time(value, observed_at):
    """Keep a time only if it can be true. The second value says whether it was dropped."""
    if value is None:
        return None, False
    try:
        return reported_time(value, observed_at), False
    except (ValueError, OverflowError, OSError):
        return None, True


def _status(context, run, service, reading) -> DefenderStatus:
    observed_at = context.clock()
    updated, dropped = _time(reading.definitions_updated_at, observed_at)
    if dropped:
        run.issue('invalid_data', 'The date of the Defender definitions is not valid.')
    values = reading.model_dump(exclude={'definitions_updated_at'})
    try:
        return DefenderStatus(artifact_id=context.id_factory(), observed_at=observed_at, service=service,
                              definitions_updated_at=updated, history='not_read', allowed_list='not_read', **values)
    except ValidationError as exc:
        run.issue('invalid_data', 'The state that Defender reported is not valid.', exception_type=type(exc).__name__)
        return DefenderStatus(artifact_id=context.id_factory(), observed_at=observed_at, history='not_read',
                              allowed_list='not_read')


def _read_history(context, run, status: DefenderStatus) -> DefenderStatus:
    query = WindowsQuery.DEFENDER_DETECTIONS
    response = context.windows.run_query(query, timeout_seconds=120)
    failed = any(issue.target == query.value for issue in response.issues)
    if failed and not response.items and defender_state(status) == 'off':
        return status  # Defender is off, so its records being out of reach is not a failure.
    run.adapter_issues(response.issues)
    observed_at = context.clock()  # After the query, so a new detection is not from the future.
    before, bad_times, bad_records = len(run.items), 0, 0
    for record in response.items[:DEFENDER_MAX_DETECTIONS]:
        values = record.model_dump()
        for field in ('detected_at', 'changed_at'):
            values[field], dropped = _time(values[field], observed_at)
            bad_times += dropped
        try:
            run.items.append(DefenderDetection(artifact_id=context.id_factory(), observed_at=observed_at, **values))
        except ValidationError:
            bad_records += 1
    left_out = len(response.items) - DEFENDER_MAX_DETECTIONS
    if left_out > 0:
        run.issue('unavailable', f'Detections left out because the limit is {DEFENDER_MAX_DETECTIONS}: {left_out}.')
    if bad_times:
        run.issue('invalid_data', f'Detection times that are not valid: {bad_times}.')
    if bad_records:
        run.issue('invalid_data', f'Detections that are not valid: {bad_records}.')
    if failed and len(run.items) == before:
        history = 'not_read'
    else:
        history = 'partly_read' if response.issues or left_out > 0 or bad_times or bad_records else 'read'
    return status.model_copy(update={'history': history})


def _read_allowed(context, run, status: DefenderStatus) -> DefenderStatus:
    query = WindowsQuery.DEFENDER_ALLOWED
    response = context.windows.run_query(query)
    failed = any(issue.target == query.value for issue in response.issues)
    if failed and not response.items and defender_state(status) == 'off':
        return status
    run.adapter_issues(response.issues)
    observed_at = context.clock()
    before, bad_records = len(run.items), 0
    names = {item.threat_id: item.threat_name for item in run.items if item.threat_id is not None}
    # Whole levels first, then threats that were detected on this PC.
    ordered = sorted(response.items, key=lambda item: (item.threat_level is None, item.threat_id not in names))
    for record in ordered[:DEFENDER_MAX_ALLOWED]:
        try:
            run.items.append(DefenderAllowed(artifact_id=context.id_factory(), observed_at=observed_at,
                                             threat_name=names.get(record.threat_id), **record.model_dump()))
        except ValidationError:
            bad_records += 1
    left_out = len(response.items) - DEFENDER_MAX_ALLOWED
    if left_out > 0:
        run.issue('unavailable', f'Allowed threats left out because the limit is {DEFENDER_MAX_ALLOWED}: {left_out}.')
    if bad_records:
        run.issue('invalid_data', f'Allowed threats that are not valid: {bad_records}.')
    if failed and len(run.items) == before:
        allowed_list = 'not_read'
    else:
        allowed_list = 'partly_read' if response.issues or left_out > 0 or bad_records else 'read'
    return status.model_copy(update={'allowed_list': allowed_list})
