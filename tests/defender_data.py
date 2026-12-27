"""Made-up Defender evidence shared by the tests. No value comes from a real PC."""
from uuid import UUID

STATUS = dict(kind='status', artifact_id=str(UUID(int=8000)), service='running', running_mode='Normal',
              service_enabled=True, antivirus_enabled=True, real_time_enabled=True,
              definitions_updated_at='2026-09-17T08:00:00Z', history='read')
NOTHING = dict(running_mode=None, service_enabled=None, antivirus_enabled=None, real_time_enabled=None,
               definitions_updated_at=None)
REMOVED = dict(status_id=3, action_succeeded=True, additional_actions=0, is_active=False)

# What makes a record count as removed. The Windows script that orders the records is tested with it too.
REMOVED_CASES = [
    *[({'status_id': code}, code in (2, 3, 4)) for code in (0, 1, 2, 3, 4, 5, 6, 7, 102, 103, 104, 105, 107, None)],
    ({'action_succeeded': False}, False), ({'action_succeeded': None}, False),
    *[({'additional_actions': code}, False) for code in (4, 8, 16, 32768, None)],
    ({'is_active': True}, False), ({'is_active': None}, False),
]


def detection(number=1, **fields):
    """A detection that Defender quarantined, unless the fields say something else."""
    return {**dict(kind='detection', artifact_id=str(UUID(int=8000 + number)), detection_id=f'made-up-{number}',
                   threat_id=7, threat_name='Made:Up/Example', did_execute=False,
                   process_name='C:\\Example\\browser.exe',
                   resources=['file:_C:\\Users\\ExampleUser\\Downloads\\example.exe'],
                   detected_at='2026-09-17T10:00:00Z', changed_at='2026-09-17T10:01:00Z'), **REMOVED, **fields}


def add_defender(data, detections=(), run_status='ok', issues=(), elevated=True, status=True, **fields):
    """Return the snapshot data with this Defender evidence. status=False leaves out the state."""
    end = data['finished_at']
    items = [{**STATUS, **fields}] if status else []
    data = {**data, 'system': {**data['system'], 'elevated': elevated} if data['system'] else None,
            'defender': [{**item, 'observed_at': end} for item in [*items, *detections]]}
    data['collector_runs'] = [run for run in data['collector_runs'] if run['collector'] != 'defender'] + [{
        'collector': 'defender', 'status': run_status, 'started_at': end, 'finished_at': end,
        'item_count': len(data['defender']), 'scope': ['fixture'],
        'issues': [{'collector': 'defender', 'category': 'unavailable', 'message': text, 'observed_at': end}
                   for text in issues]}]
    return data
