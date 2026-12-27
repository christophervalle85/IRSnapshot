"""Explicit opt-in smoke test against the current Windows endpoint."""
from collections import Counter
import hashlib
import json
import os
import struct
import subprocess
import sys
from threading import Event

import pytest

from irsnapshot.models import CollectionStatus, CollectorName, InvestigationReport, SystemSnapshot, summarize_defender, summarize_files
from irsnapshot.pipeline import collect_snapshot
from irsnapshot.storage import load_snapshot, write_snapshot


@pytest.mark.windows_live
@pytest.mark.skipif(sys.platform != "win32" or struct.calcsize("P") != 8,
                    reason="live collection requires 64-bit Windows")
def test_live_local_accounts_import_from_trusted_system_module():
    """The bundled, versioned LocalAccounts module must actually enumerate accounts."""
    import ctypes
    from irsnapshot.collectors.contracts import WindowsQuery
    from irsnapshot.collectors.windows import WindowsAdapter

    if not ctypes.windll.shell32.IsUserAnAdmin():
        pytest.skip('Local-account availability regression requires an elevated test endpoint')
    response = WindowsAdapter().run_query(WindowsQuery.USERS, timeout_seconds=120)
    sources = {item.source for item in response.items}
    assert 'current_token' in sources
    assert 'local_account' in sources
    assert 'local_admin_member' in sources


@pytest.mark.windows_live
@pytest.mark.skipif(sys.platform != "win32" or struct.calcsize("P") != 8,
                    reason="live collection requires 64-bit Windows")
def test_live_read_only_snapshot_round_trip(tmp_path):
    snapshot = collect_snapshot()
    validated = SystemSnapshot.model_validate(snapshot)
    assert {run.collector for run in validated.collector_runs} == set(CollectorName)
    assert len(validated.collector_runs) == 9
    assert validated.system is not None and validated.system.hostname
    assert validated.processes
    # Counts only, so a failure cannot print what was collected.
    files, file_count = summarize_files(validated), len(validated.files)
    assert files.state == 'checked' and files.read > 0
    assert files.sources_not_reached == 0 or file_count == 2000
    # The state depends on the PC, but it must be known, and records are only missing with an issue.
    defender, run = summarize_defender(validated), next(
        run for run in validated.collector_runs if run.collector == CollectorName.DEFENDER)
    assert defender.state != 'unknown' or run.issues
    assert defender.history != 'not_read' or defender.state in ('off', 'not_installed') or run.issues
    destination = tmp_path / "live.snapshot.json"
    write_snapshot(validated, destination)
    assert load_snapshot(destination).snapshot_id == validated.snapshot_id


def _read_live(path, max_bytes=512 * 1024 * 1024):
    from irsnapshot.collectors.windows import WindowsAdapter
    return WindowsAdapter().read_file(os.path.normpath(path), max_bytes=max_bytes, stop=Event())


@pytest.fixture
def folder(tmp_path):
    """The real location, because a link anywhere in the path is refused."""
    return os.path.realpath(tmp_path)


@pytest.mark.windows_live
@pytest.mark.skipif(sys.platform != "win32" or struct.calcsize("P") != 8,
                    reason="live collection requires 64-bit Windows")
@pytest.mark.parametrize('source', ['python', 'system'])
def test_live_program_hash_matches_hashlib(source):
    # Windows' own files carry extended attributes, which other files usually do not.
    path = os.path.realpath(sys.executable if source == 'python' else
                            os.path.join(os.environ['SystemRoot'], 'System32', 'cmd.exe'))
    with open(path, 'rb') as stream:
        content = stream.read()
    reading = _read_live(path)
    # Compared outside the assertions, so a failure cannot print the path.
    reason, same_size = reading.reason, reading.size == len(content)
    same_hash = reading.sha256 == hashlib.sha256(content).hexdigest()
    assert reason is None
    assert same_size and same_hash


@pytest.mark.windows_live
@pytest.mark.skipif(sys.platform != "win32" or struct.calcsize("P") != 8,
                    reason="live collection requires 64-bit Windows")
def test_live_file_reasons(folder):
    import _winapi
    path = os.path.join(folder, 'made-up.exe')
    with open(path, 'wb') as stream:
        stream.write(b'made-up content')
    with open(path + ':stream', 'wb') as stream:
        stream.write(b'other')
    real, junction = os.path.join(folder, 'real'), os.path.join(folder, 'junction')
    os.mkdir(real)
    with open(os.path.join(real, 'a.exe'), 'wb') as stream:
        stream.write(b'x')
    _winapi.CreateJunction(real, junction)
    expected = {
        path: None, folder: 'not_a_file', junction: 'link', path + ':stream': 'unsupported_path',
        os.path.join(folder, 'missing.exe'): 'not_found', os.path.join(folder, 'missing', 'a.exe'): 'not_found',
        os.path.join(folder, 'NUL'): 'unsupported_path', os.path.join(real, 'a.exe'): None,
        os.path.join(junction, 'a.exe'): 'link'}
    try:
        os.symlink(path, os.path.join(folder, 'link.exe'))
    except OSError:
        pass  # Creating one needs a privilege; the junction above covers the same rule.
    else:
        expected[os.path.join(folder, 'link.exe')] = 'link'
    # Compared without the paths, so a failure cannot print them.
    reasons, wanted = [_read_live(item).reason for item in expected], list(expected.values())
    assert reasons == wanted
    same_hash = _read_live(path).sha256 == hashlib.sha256(b'made-up content').hexdigest()
    limited = _read_live(path, max_bytes=5).reason
    assert same_hash and limited == 'too_large'

    # Read access, no sharing, existing file only.
    handle = _winapi.CreateFile(path, 0x80000000, 0, 0, 3, 0, 0)
    try:
        locked = _read_live(path).reason
    finally:
        _winapi.CloseHandle(handle)
    released = _read_live(path).reason
    assert (locked, released) == ('in_use', None)


@pytest.mark.windows_live
@pytest.mark.skipif(sys.platform != "win32" or struct.calcsize("P") != 8,
                    reason="live collection requires 64-bit Windows")
def test_live_long_path_and_huge_sparse_file(folder):
    deep = '\\\\?\\' + os.path.join(folder, *['d' * 100] * 3)
    os.makedirs(deep)
    path = os.path.join(deep, 'a.exe')
    with open(path, 'wb') as stream:
        stream.write(b'deep')
    same_hash = _read_live(path[4:]).sha256 == hashlib.sha256(b'deep').hexdigest()
    assert same_hash

    huge = os.path.join(folder, 'huge.exe')
    with open(huge, 'wb'):
        pass
    fsutil = os.path.join(os.environ['SystemRoot'], 'System32', 'fsutil.exe')
    try:
        # Not truncate(): on Windows it fills the new length with real zeros.
        codes = [subprocess.run([fsutil, *arguments], capture_output=True, timeout=60).returncode for arguments in (
            ['sparse', 'setflag', huge], ['file', 'seteof', huge, str(1024 ** 4)])]
        assert codes == [0, 0]
        reading = _read_live(huge)
        found = reading.reason, reading.size
    finally:
        os.remove(huge)
    assert found == ('too_large', 1024 ** 4)


@pytest.mark.windows_live
@pytest.mark.skipif(sys.platform != "win32" or struct.calcsize("P") != 8,
                    reason="live collection requires 64-bit Windows")
def test_live_cli_investigation_preserves_evidence_and_reports_coverage(tmp_path, capsys):
    """Catch live CLI, serialization, reporting and no-clobber integration failures.

    CI runs this file with the installed wheel interpreter in isolated mode.
    Child output stays captured; only typed status/count summaries leave the host.
    """
    environment = {key: value for key, value in os.environ.items()
                   if key not in {'PYTHONPATH', 'PYTHONHOME'}}
    environment.update(PYTHONUTF8='1', PYTHONIOENCODING='utf-8', NO_COLOR='1', TERM='dumb')

    def invoke(*arguments):
        completed = subprocess.run(
            [sys.executable, '-X', 'utf8', '-I', '-m', 'irsnapshot', *map(str, arguments)],
            cwd=tmp_path, env=environment, stdin=subprocess.DEVNULL,
            capture_output=True, encoding='utf-8', timeout=600, check=False,
        )
        # No raw endpoint strings in assertion messages or CI diagnostics.
        assert 'Traceback' not in completed.stderr
        return completed.returncode

    source = tmp_path / 'snapshot.json'
    collect_exit = invoke('collect', '--output', source)
    assert collect_exit in {0, 3}
    snapshot = load_snapshot(source)
    assert {run.collector for run in snapshot.collector_runs} == set(CollectorName)
    assert snapshot.system is not None and snapshot.system.hostname
    assert snapshot.system.elevated is not None
    assert snapshot.processes
    expected_exit = 3 if any(run.status != CollectionStatus.OK for run in snapshot.collector_runs) else 0
    assert collect_exit == expected_exit
    original = source.read_bytes()
    assert invoke('collect', '--output', source) == 1
    assert source.read_bytes() == original

    skipped = tmp_path / 'skipped.json'
    assert invoke('collect', '--output', skipped, '--skip-file-check') == 3
    without_files = summarize_files(load_snapshot(skipped))
    assert (without_files.state, without_files.read, without_files.not_read) == ('skipped', 0, 0)

    analysis = tmp_path / 'analysis.json'
    html = tmp_path / 'report.html'
    assert invoke('analyze', source, '--output', analysis) == expected_exit
    report = InvestigationReport.model_validate_json(analysis.read_bytes())
    assert report.snapshot == snapshot and report.analysis.complete
    assert invoke('report', source, '--output', html) == expected_exit
    assert str(snapshot.snapshot_id) in html.read_text(encoding='utf-8')
    for command, output in [('analyze', analysis), ('report', html)]:
        before = output.read_bytes()
        assert invoke(command, source, '--output', output) == 1
        assert output.read_bytes() == before
        assert invoke(command, source, '--output', output, '--overwrite') == expected_exit
        assert output.read_bytes() == before
    assert source.read_bytes() == original

    # A harmless file from this PC stands in for malware: only its hash goes on the list.
    chosen = next(item.sha256 for item in snapshot.files if item.sha256 is not None)
    same = sum(item.sha256 == chosen for item in snapshot.files)
    for name, value, expected in (('listed.txt', chosen, same), ('other.txt', '0123456789abcdef' * 4, 0)):
        (tmp_path / name).write_text(value + '\n', encoding='utf-16')
        compared = tmp_path / f'{name}.json'
        assert invoke('analyze', source, '--output', compared, '--hash-list', tmp_path / name) == expected_exit
        result = InvestigationReport.model_validate_json(compared.read_bytes()).analysis
        assert (result.malware_list.list_name, result.malware_list.files_matched) == (name, expected)
        assert sum(finding.rule_id == 'IRS-F001' for finding in result.findings) == (1 if expected else 0)
    assert invoke('analyze', source, '--hash-list', 'NUL') in {1, 2}

    investigation = tmp_path / 'investigation'
    run_exit = invoke('run', '--output', investigation)
    assert run_exit in {0, 3}
    assert {path.name for path in investigation.iterdir()} == {
        'snapshot.json', 'analysis.json', 'report.html', 'irsnapshot.log',
    }
    captured = load_snapshot(investigation / 'snapshot.json')
    integrated = InvestigationReport.model_validate_json((investigation / 'analysis.json').read_bytes())
    assert integrated.snapshot == captured and integrated.analysis.complete
    assert captured.system is not None and captured.system.elevated == snapshot.system.elevated
    assert captured.processes
    assert run_exit == (3 if any(run.status != CollectionStatus.OK for run in captured.collector_runs) else 0)
    assert str(captured.snapshot_id) in (investigation / 'report.html').read_text(encoding='utf-8')
    assert (investigation / 'irsnapshot.log').stat().st_size > 0
    prior = {path.name: path.read_bytes() for path in investigation.iterdir()}
    assert invoke('run', '--output', investigation) == 1
    assert all((investigation / name).read_bytes() == content for name, content in prior.items())

    for label, evidence in [('collect', snapshot), ('run', captured)]:
        # These names, statuses and categories are closed model enums/literals.
        summary = {
            'command': label, 'elevated': evidence.system.elevated,
            'exit': collect_exit if label == 'collect' else run_exit,
            'collectors': {run.collector.value: {
                'status': run.status.value, 'items': run.item_count,
                'issues': dict(Counter(issue.category for issue in run.issues)),
            } for run in evidence.collector_runs},
            'files': summarize_files(evidence).model_dump(mode='json'),
            'defender': summarize_defender(evidence).model_dump(mode='json'),
        }
        with capsys.disabled():
            print('Live coverage: ' + json.dumps(summary, sort_keys=True), flush=True)
