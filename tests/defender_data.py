"""Defender evidence shared by the tests. Everything is made up, except the values in the RECORDED constants."""
from uuid import UUID

STATUS = dict(kind='status', artifact_id=str(UUID(int=8000)), service='running', running_mode='Normal',
              service_enabled=True, antivirus_enabled=True, real_time_enabled=True,
              definitions_updated_at='2026-09-17T08:00:00Z', history='read', allowed_list='read')
NOTHING = dict(running_mode=None, service_enabled=None, antivirus_enabled=None, real_time_enabled=None,
               definitions_updated_at=None)
NOT_READ = dict(history='not_read', allowed_list='not_read')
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


def allowed(number=1, **fields):
    """A threat that Defender is set to allow, or a level when the fields have one."""
    target = {} if 'threat_level' in fields else dict(threat_id=7, threat_name='Made:Up/Example')
    return {**dict(kind='allowed', artifact_id=str(UUID(int=8500 + number)), action_id=6), **target, **fields}


# What Defender on Windows 11 reported after a standard antivirus test file was downloaded and removed, then allowed
# and downloaded again. The second file stayed on the PC without a detection. Only the paths and times are changed.
_FILE = 'C:\\Users\\ExampleUser\\Downloads\\'
RECORDED = [
    dict(status_id=4, action_succeeded=True, additional_actions=0, is_active=False, did_execute=False,
         process_name='Unknown', threat_id=threat_id, threat_name=name,
         resources=[f'file:_{_FILE}{file}', f'webfile:_{_FILE}{file}|https://example.test/{file}|pid:2964,ProcessStart:1'])
    for threat_id, name, file in ((2147519003, 'Virus:DOS/EICAR_Test_File', 'first.txt'),
                                  (17463, 'Tool:Win32/EICAR_Test_File', 'second.txt'))]
ALLOWED_RECORDED = [dict(threat_id=17463, threat_name='Tool:Win32/EICAR_Test_File', action_id=6),
                    dict(threat_id=2147519003, threat_name='Virus:DOS/EICAR_Test_File', action_id=6)]
# The same file after it was quarantined (status 3) and restored. The restore was 26 seconds after changed_at.
RESTORED_RECORDED = dict(status_id=7, action_succeeded=True, additional_actions=0, is_active=False, did_execute=False,
                         process_name='Unknown', threat_id=2147519003, threat_name='Virus:DOS/EICAR_Test_File',
                         resources=[f'file:_{_FILE}copy.txt'])


def add_defender(data, records=(), run_status='ok', issues=(), elevated=True, status=True, **fields):
    """Return the snapshot data with this Defender evidence. status=False leaves out the state."""
    end = data['finished_at']
    items = [{**STATUS, **fields}] if status else []
    data = {**data, 'system': {**data['system'], 'elevated': elevated} if data['system'] else None,
            'defender': [{**item, 'observed_at': end} for item in [*items, *records]]}
    data['collector_runs'] = [run for run in data['collector_runs'] if run['collector'] != 'defender'] + [{
        'collector': 'defender', 'status': run_status, 'started_at': end, 'finished_at': end,
        'item_count': len(data['defender']), 'scope': ['fixture'],
        'issues': [{'collector': 'defender', 'category': 'unavailable', 'message': text, 'observed_at': end}
                   for text in issues]}]
    return data
