"""File planning, limits and hung reads, with Windows replaced at the adapter."""
from collections import Counter
from datetime import UTC, datetime, timedelta
import hashlib
import signal
from threading import Event, Thread
import time
from uuid import UUID

import pytest

from irsnapshot.collectors.base import CollectionContext
from irsnapshot.collectors.contracts import FileReading
from irsnapshot.collectors.files import FileLimits, collect, skipped
from irsnapshot.models import (CollectionStatus, EnvironmentValue, KnownPath, PathContext,
                               PersistenceArtifact, ProcessArtifact, ScheduledTaskArtifact, TaskAction)

NOW = datetime(2026, 9, 17, 12, tzinfo=UTC)
SID = 'S-1-5-21-1'
PATHS = PathContext(
    known_paths=[KnownPath(kind='temp', path='C:\\Users\\Ana\\AppData\\Local\\Temp', source='fixture'),
                 KnownPath(kind='local_appdata', path='C:\\Users\\Ana\\AppData\\Local', source='fixture'),
                 KnownPath(kind='profile', path='C:\\Users\\Ana', source='fixture')],
    environment=[EnvironmentValue(name='SystemRoot', value='C:\\Windows'),
                 EnvironmentValue(name='LOCALAPPDATA', value='C:\\Users\\Ana\\AppData\\Local', owner_sid=SID)])
DIGEST = hashlib.sha256(b'data').hexdigest()


class Windows:
    """Answers with a fixed reading, or whatever a test sets for one path."""
    def __init__(self, answers=None):
        self.answers = answers or {}
        self.opened = []

    def read_file(self, path, *, max_bytes, stop):
        self.opened.append(path)
        answer = self.answers.get(path, FileReading(size=4, sha256=DIGEST, final_path=path))
        return answer(stop) if callable(answer) else answer


def run(processes=(), persistence=(), tasks=(), windows=None, limits=None, on_stop=None):
    ticks = iter(range(10 ** 6))
    context = CollectionContext(clock=lambda: NOW + timedelta(milliseconds=next(ticks)),
                                windows=windows or Windows(), path_context=PATHS)
    result = collect(context, list(processes), list(persistence), list(tasks), limits or FileLimits(), on_stop)
    reached = {source for item in result.items for source in item.source_artifact_ids}
    if len(result.items) < (limits or FileLimits()).files:
        assert reached == {item.artifact_id for item in [*processes, *persistence]}
    return result


def process(number, executable):
    return ProcessArtifact(artifact_id=UUID(int=number), observed_at=NOW, pid=number, executable=executable)


def run_key(command, number=500, owner_sid=SID):
    return PersistenceArtifact(artifact_id=UUID(int=number), observed_at=NOW, kind='run_key',
                               location='HKCU\\Run', entry_name='x', command=command, owner_sid=owner_sid)


def service(command, number=600):
    return PersistenceArtifact(artifact_id=UUID(int=number), observed_at=NOW, kind='service', location='svc',
                               entry_name='svc', command=command, source_artifact_id=UUID(int=number + 1))


def startup(location, target=None, command=None, number=700):
    return PersistenceArtifact(artifact_id=UUID(int=number), observed_at=NOW, kind='startup_folder',
                               location=location, entry_name='x', target_path=target, command=command)


def task(action, number=800):
    source = ScheduledTaskArtifact(artifact_id=UUID(int=number + 1), observed_at=NOW, name='job',
                                   task_path='\\job', actions=[action])
    entry = PersistenceArtifact(artifact_id=UUID(int=number), observed_at=NOW, kind='scheduled_task',
                                location='\\job', entry_name='job', target_path=action.executable,
                                source_artifact_id=source.artifact_id, action_index=0)
    return dict(persistence=[entry], tasks=[source])


def outcome(result):
    return [(item.path, item.reason) for item in result.items]


def test_process_path_is_hashed_with_its_original_case_and_linked():
    windows = Windows()
    result = run([process(1, 'C:\\Program Files\\Example\\Tool.exe')], windows=windows)
    item = result.items[0]
    assert windows.opened == [item.path] == ['C:\\Program Files\\Example\\Tool.exe']
    assert (item.state, item.size, item.sha256, item.opened_path) == ('read', 4, DIGEST, None)
    assert item.source_artifact_ids == [UUID(int=1)]
    assert result.run.status == CollectionStatus.OK and result.run.issues == []


@pytest.mark.parametrize('executable', [None, '', 'Registry', 'MemCompression'])
def test_process_without_a_path_is_recorded(executable):
    result = run([process(4, executable)])
    assert outcome(result) == [(None, 'no_path')]
    assert result.run.status == CollectionStatus.OK


def test_percent_signs_in_a_process_path_are_not_variables():
    windows = Windows()
    run([process(1, 'C:\\Users\\Ana\\%SystemRoot%\\a.exe')], windows=windows)
    assert windows.opened == ['C:\\Users\\Ana\\%SystemRoot%\\a.exe']


@pytest.mark.parametrize('command,path,reason', [
    ('"C:\\Program Files\\A B\\Run.exe" /x', 'C:\\Program Files\\A B\\Run.exe', None),
    ('C:\\Tools\\Run.exe /x "y z"', 'C:\\Tools\\Run.exe', None),
    ('C:/Tools/./x/../Run.exe', 'C:\\Tools\\Run.exe', None),
    ("\"C:\\Users\\O'Brien & Co\\run.exe\"", "C:\\Users\\O'Brien & Co\\run.exe", None),
    ('%localappdata%\\Tool\\Run.exe', 'C:\\Users\\Ana\\AppData\\Local\\Tool\\Run.exe', None),
    ('C:\\Tools\\start.CMD', 'C:\\Tools\\start.CMD', None),
    ('rundll32.exe C:\\x.dll,Go', 'rundll32.exe', 'no_full_path'),
    ('"tool" /x', 'tool', 'no_full_path'),
    ('C:tool.exe', 'C:tool.exe', 'no_full_path'),
    ('\\Tools\\run.exe', '\\Tools\\run.exe', 'no_full_path'),
    ('%NOTCAPTURED%\\run.exe', '%NOTCAPTURED%\\run.exe', 'no_full_path'),
    ('C:\\%NOTCAPTURED%\\run.exe', 'C:\\%NOTCAPTURED%\\run.exe', 'no_full_path'),
    (None, None, 'unclear_command'), ('', None, 'unclear_command'), ('""', None, 'unclear_command'),
    ('C:\\Program Files\\A\\run.exe', None, 'unclear_command'),
    ('C:\\Tools\\run.exe\u00a0x', None, 'unclear_command'),
    ('C:\\Tools\\run /x', None, 'unclear_command'),
    ('"C:\\Tools\\run.exe', None, 'unclear_command'),
    ('"C:\\Tools\\a"b.exe', None, 'unclear_command'),
    ('C:\\To"ols\\run.exe', None, 'unclear_command'),
    ('"C:\\Tools\\run" /x', 'C:\\Tools\\run', 'unclear_command'),
    ('"C:\\a.exe:hidden.exe"', 'C:\\a.exe:hidden.exe', 'unsupported_path'),
    ('"C:\\a.exe."', 'C:\\a.exe.', 'unsupported_path'),
    ('"C:\\dir \\a.exe"', 'C:\\dir \\a.exe', 'unsupported_path'),
    ('C:\\NUL\\a.exe', 'C:\\NUL\\a.exe', 'unsupported_path'),
    ('C:\\a\\com\u00b9.exe', 'C:\\a\\com\u00b9.exe', 'unsupported_path'),
    ('\\\\?\\C:\\a.exe', '\\\\?\\C:\\a.exe', 'unsupported_path'),
    ('\\\\.\\pipe\\a.exe', '\\\\.\\pipe\\a.exe', 'unsupported_path'),
    ('"C:\\a\x07.exe"', 'C:\\a\x07.exe', 'unsupported_path'),
    ('C:\\bad\ufffd.exe', 'C:\\bad\ufffd.exe', 'unsupported_path'),
    ('%NOTCAPTURED%\\bad\ufffd.exe', '%NOTCAPTURED%\\bad\ufffd.exe', 'unsupported_path'),
    ('\\\\server\\share\\a.exe', '\\\\server\\share\\a.exe', 'not_local'),
])
def test_run_key_and_service_commands_give_one_honest_record(command, path, reason):
    windows = Windows()
    result = run(persistence=[run_key(command)], windows=windows)
    assert outcome(result) == [(path, reason)]
    assert windows.opened == ([path] if reason is None else [])
    assert result.run.status == CollectionStatus.OK


def test_per_user_variables_are_not_used_for_services():
    assert outcome(run(persistence=[service('%LOCALAPPDATA%\\a.exe')])) == [('%LOCALAPPDATA%\\a.exe', 'no_full_path')]


def test_lone_surrogates_from_the_environment_become_an_unsupported_path():
    paths = PathContext(environment=[EnvironmentValue(name='HOME', value='C:\\u\ud800')])
    result = collect(CollectionContext(clock=lambda: NOW, windows=Windows(), path_context=paths),
                     [], [run_key('%HOME%\\a.exe')], [])
    assert outcome(result) == [('C:\\u\ufffd\\a.exe', 'unsupported_path')]


@pytest.mark.parametrize('command,script', [
    ('"C:\\Windows\\powershell.exe" -File C:\\Users\\Ana\\a.ps1', 'C:\\Users\\Ana\\a.ps1'),
    ('C:\\Windows\\wscript.exe //B "C:\\Users\\Ana\\a b.vbs"', 'C:\\Users\\Ana\\a b.vbs'),
])
def test_script_is_recorded_beside_its_host(command, script):
    result = run(persistence=[run_key(command)])
    assert {item.path for item in result.items} == {command.split('.exe')[0].strip('"') + '.exe', script}


def test_script_with_a_relative_path_is_recorded_as_not_read():
    result = run(persistence=[run_key('C:\\Windows\\cscript.exe a.js')])
    assert ('a.js', 'no_full_path') in outcome(result)


def test_svchost_service_also_records_its_unread_dll():
    result = run(persistence=[service('%SystemRoot%\\System32\\svchost.exe -k netsvcs'),
                              service('C:\\Windows\\System32\\SVCHOST.exe -k other', 620)])
    assert outcome(result) == [('C:\\Windows\\System32\\svchost.exe', None), (None, 'service_dll'), (None, 'service_dll')]
    assert result.items[0].source_artifact_ids == [UUID(int=600), UUID(int=620)]


def test_startup_entries_record_the_file_the_target_and_the_script():
    link = 'C:\\Users\\Ana\\Startup\\Go.lnk'
    result = run(persistence=[startup(link, 'C:\\Windows\\wscript.exe', 'C:\\Windows\\wscript.exe D:\\s.vbs')])
    assert {item.path for item in result.items} == {link, 'C:\\Windows\\wscript.exe', 'D:\\s.vbs'}
    assert outcome(run(persistence=[startup('C:\\S\\a.exe')])) == [('C:\\S\\a.exe', None)]


@pytest.mark.parametrize('path', ['C:\\S\\Go.LNK', 'C:\\S\\Go.Url'])
def test_shortcut_with_an_unknown_target_is_not_shown_as_fully_read(path):
    assert outcome(run(persistence=[startup(path)])) == [(path, None), (None, 'unclear_command')]


@pytest.mark.parametrize('action,expected', [
    (TaskAction(kind='com_handler', class_id='{x}'), [(None, 'com_task')]),
    (TaskAction(kind='other'), [(None, 'unclear_command')]),
    (TaskAction(kind='exec'), [(None, 'unclear_command')]),
    (TaskAction(kind='exec', executable=' '), [(None, 'unclear_command')]),
    (TaskAction(kind='exec', executable='C:\\Program Files\\A\\a.exe'), [('C:\\Program Files\\A\\a.exe', None)]),
    (TaskAction(kind='exec', executable='"%SystemRoot%\\a.exe"'), [('C:\\Windows\\a.exe', None)]),
    (TaskAction(kind='exec', executable='sc.exe', arguments='start x'), [('sc.exe', 'no_full_path')]),
    (TaskAction(kind='exec', executable='"C:\\Windows\\powershell.exe"', arguments='-File D:\\a.ps1'),
     [('C:\\Windows\\powershell.exe', None), ('D:\\a.ps1', None)]),
])
def test_task_actions(action, expected):
    assert outcome(run(**task(action))) == expected


def test_same_path_in_another_case_is_read_once_for_every_source():
    windows = Windows()
    result = run([process(1, 'C:\\A\\Tool.exe'), process(2, 'c:\\a\\TOOL.EXE')], [run_key('C:\\a\\tool.exe')], windows=windows)
    assert windows.opened == ['C:\\A\\Tool.exe']
    assert result.items[0].source_artifact_ids == [UUID(int=1), UUID(int=2), UUID(int=500)]


@pytest.mark.parametrize('other', ['stra\u00dfe.exe', '\u212aey.exe', '\u017fvc.exe'])
def test_names_that_only_look_equal_after_folding_are_read_separately(other):
    plain = {'stra\u00dfe.exe': 'strasse.exe', '\u212aey.exe': 'key.exe', '\u017fvc.exe': 'svc.exe'}[other]
    windows = Windows()
    run([process(1, 'C:\\' + plain), process(2, 'C:\\' + other)], windows=windows)
    assert windows.opened == ['C:\\' + plain, 'C:\\' + other]


def test_real_path_keeps_its_record_when_a_command_has_the_same_unresolved_text():
    text = 'C:\\%NOTCAPTURED%\\a.exe'
    windows = Windows()
    result = run(persistence=[run_key(text), startup(text)], windows=windows)
    assert outcome(result) == [(None, 'no_full_path'), (text, None)]
    result = run([process(1, text)], [run_key(text)], windows=windows)
    assert outcome(result) == [(text, None), (None, 'no_full_path')]


def test_files_in_user_folders_are_read_first():
    windows = Windows()
    com = task(TaskAction(kind='exec', executable='C:\\Users\\Ana\\AppData\\Local\\Temp\\t.exe'))
    run([process(1, 'C:\\p.exe')],
        [service('C:\\s.exe'), startup('C:\\u.exe'), run_key('C:\\Users\\Ana\\r.exe'),
         run_key('%LOCALAPPDATA%\\l.exe', 501), *com['persistence']], com['tasks'], windows)
    assert [path.rsplit('\\', 1)[1] for path in windows.opened] == ['t.exe', 'l.exe', 'r.exe', 'p.exe', 'u.exe', 's.exe']


def test_final_path_is_kept_only_when_it_differs():
    windows = Windows({'C:\\PROGRA~1\\a.exe': FileReading(size=1, sha256=DIGEST, final_path='C:\\Program Files\\a.exe'),
                       'C:\\b.exe': FileReading(size=1, sha256=DIGEST, final_path='c:\\B.EXE')})
    result = run([process(1, 'C:\\PROGRA~1\\a.exe'), process(2, 'C:\\b.exe')], windows=windows)
    assert [item.opened_path for item in result.items] == ['C:\\Program Files\\a.exe', None]


@pytest.mark.parametrize('reason,category', [
    ('too_large', 'unavailable'), ('access_denied', 'access_denied'), ('in_use', 'unavailable'),
    ('read_error', 'unavailable'), ('blocked_by_antivirus', 'unavailable'), ('changed', 'unavailable'),
    ('timed_out', 'timeout'), ('time_limit', 'timeout'), ('stopped', 'unavailable'),
])
def test_failed_reads_make_the_run_partial_with_one_issue_per_reason(reason, category):
    paths = ['C:\\a.exe', 'C:\\b.exe']
    windows = Windows({path: FileReading(reason=reason, final_path=path) for path in paths})
    result = run([process(1, paths[0]), process(2, paths[1]), process(3, 'C:\\ok.exe')], windows=windows)
    assert [item.reason for item in result.items] == [reason, reason, None]
    assert result.run.status == CollectionStatus.PARTIAL
    assert [(issue.category, issue.message.split(':')[0]) for issue in result.run.issues] == [(category, '2 files not read')]
    assert 'C:' not in result.run.model_dump_json()


@pytest.mark.parametrize('reason', ['not_local', 'link', 'cloud_only', 'not_a_file', 'not_found'])
def test_documented_limits_do_not_make_the_run_partial(reason):
    result = run([process(1, 'C:\\a.exe')], windows=Windows({'C:\\a.exe': FileReading(reason=reason)}))
    assert result.items[0].reason == reason
    assert result.run.status == CollectionStatus.OK


def test_unexpected_reader_error_keeps_the_other_files():
    def broken(stop):
        raise MemoryError('C:\\private')
    result = run([process(1, 'C:\\a.exe'), process(2, 'C:\\b.exe')], windows=Windows({'C:\\a.exe': broken}))
    assert outcome(result) == [('C:\\a.exe', 'read_error'), ('C:\\b.exe', None)]
    assert result.run.issues[0].exception_type == 'MemoryError'
    assert 'private' not in result.model_dump_json()


def test_thread_that_cannot_start_is_a_read_error(monkeypatch):
    import irsnapshot.collectors.files as files
    class NoThread:
        def __init__(self, **options): pass
        def start(self): raise RuntimeError("can't start new thread")
    monkeypatch.setattr(files, 'Thread', NoThread)
    assert outcome(run([process(1, 'C:\\a.exe')])) == [('C:\\a.exe', 'read_error')]


class Hung:
    """A read that is really stuck until the test releases it, then answers too late."""
    def __init__(self):
        self.release, self.finished, self.stop = Event(), Event(), None

    def __call__(self, stop):
        self.stop = stop
        self.release.wait(20)
        self.finished.set()
        return FileReading(size=9, sha256='f' * 64)


def test_hung_read_times_out_and_its_late_result_is_ignored():
    hung = Hung()
    started = time.monotonic()
    result = run([process(1, 'C:\\a.exe'), process(2, 'C:\\b.exe')], windows=Windows({'C:\\a.exe': hung}),
                 limits=FileLimits(file_seconds=0.1, all_seconds=10))
    assert time.monotonic() - started < 5
    assert outcome(result) == [('C:\\a.exe', 'timed_out'), ('C:\\b.exe', None)]
    assert hung.stop.is_set()
    before = result.model_dump_json()
    hung.release.set()
    assert hung.finished.wait(5)
    time.sleep(0.05)
    assert result.model_dump_json() == before


def test_total_limit_marks_the_remaining_files_but_not_ones_never_opened():
    hung = Hung()
    windows = Windows({'C:\\a.exe': hung})
    result = run([process(1, 'C:\\a.exe'), process(2, 'C:\\b.exe'), process(3, None)],
                 [run_key('\\\\server\\x\\a.exe')], windows=windows, limits=FileLimits(file_seconds=30, all_seconds=0.1))
    hung.release.set()
    assert windows.opened == ['C:\\a.exe']
    assert [item.reason for item in result.items] == ['time_limit', 'time_limit', 'no_path', 'not_local']


@pytest.fixture
def waits(monkeypatch):
    """Record how long each file may take, on a clock that only moves when a file uses its time."""
    import irsnapshot.collectors.files as files
    class Clock:
        def __init__(self): self.now, self.given = 0.0, []
        def monotonic(self): return self.now
    clock = Clock()
    def read(windows, path, max_bytes, seconds, stop_requested):
        clock.given.append(seconds)
        if 'stuck' not in path:
            return FileReading(size=1, sha256=DIGEST, final_path=path)
        clock.now += seconds
        return FileReading(reason='timed_out')
    monkeypatch.setattr(files, 'time', clock)
    monkeypatch.setattr(files, '_read_within', read)
    return clock.given


def test_a_few_stuck_files_leave_time_for_the_others(waits):
    paths = [f'C:\\stuck{number}.exe' for number in range(4)] + ['C:\\a.exe', 'C:\\b.exe']
    result = run([process(number, path) for number, path in enumerate(paths, 1)])
    assert waits[:4] == [30, 22.5, 16.875, 12.65625]
    assert [item.reason for item in result.items] == ['timed_out'] * 4 + [None, None]


def test_many_stuck_files_end_at_the_total_limit_without_waiting_for_each(waits):
    result = run([process(number, f'C:\\stuck{number}.exe') for number in range(1, 1001)])
    assert sum(waits) == pytest.approx(120) and len(waits) < 20
    assert all(seconds >= 1 for seconds in waits[:-1])
    reasons = [item.reason for item in result.items]
    assert reasons == ['timed_out'] * (len(waits) - 1) + ['time_limit'] * (1001 - len(waits))


def test_interrupt_leaves_a_hung_read_at_once(monkeypatch):
    import irsnapshot.collectors.files as files
    hung = Hung()
    class Interrupted(Event):
        def wait(self, timeout=None):
            assert timeout is not None and timeout <= 0.2
            super().wait(timeout)
            raise KeyboardInterrupt
    monkeypatch.setattr(files, 'Event', Interrupted)
    with pytest.raises(KeyboardInterrupt):
        run([process(1, 'C:\\a.exe')], windows=Windows({'C:\\a.exe': hung}))
    assert hung.stop.is_set()
    hung.release.set()


def press_ctrl_c(answer=None):
    """A read during which Ctrl+C is pressed. Without an answer it then hangs."""
    def read(stop):
        signal.raise_signal(signal.SIGINT)
        return answer or Hung()(stop)
    return read


def test_first_ctrl_c_stops_reading_and_keeps_the_results(usual_ctrl_c):
    calls = []
    windows = Windows({'C:\\b.exe': press_ctrl_c()})
    started = time.monotonic()
    result = run([process(1, 'C:\\a.exe'), process(2, 'C:\\b.exe'), process(3, 'C:\\c.exe'), process(4, None)],
                 windows=windows, on_stop=lambda: calls.append(1))
    assert time.monotonic() - started < 5
    assert windows.opened == ['C:\\a.exe', 'C:\\b.exe']
    assert [item.reason for item in result.items] == [None, 'stopped', 'stopped', 'no_path']
    assert result.items[0].sha256 == DIGEST
    assert result.run.status == CollectionStatus.PARTIAL
    assert [issue.message for issue in result.run.issues] == [
        '2 files not read: the file check was stopped with Ctrl+C.']
    assert calls == [1]
    assert signal.getsignal(signal.SIGINT) is signal.default_int_handler


def test_ctrl_c_keeps_a_file_that_was_already_read(usual_ctrl_c):
    done = FileReading(size=4, sha256=DIGEST, final_path='C:\\a.exe')
    result = run([process(1, 'C:\\a.exe'), process(2, 'C:\\b.exe')], windows=Windows({'C:\\a.exe': press_ctrl_c(done)}))
    assert result.items[1].reason == 'stopped'
    assert result.items[0].reason in (None, 'stopped')


def test_second_ctrl_c_interrupts_as_usual(usual_ctrl_c):
    reached = []
    def press_again():
        reached.append(1)
        signal.raise_signal(signal.SIGINT)
    with pytest.raises(KeyboardInterrupt):
        run([process(1, 'C:\\a.exe')], windows=Windows({'C:\\a.exe': press_ctrl_c()}), on_stop=press_again)
    assert reached == [1]
    assert signal.getsignal(signal.SIGINT) is signal.default_int_handler


def test_ctrl_c_works_as_usual_after_the_files_are_read(usual_ctrl_c):
    assert run([process(1, 'C:\\a.exe')]).run.status == CollectionStatus.OK
    with pytest.raises(KeyboardInterrupt):
        signal.raise_signal(signal.SIGINT)


def test_ctrl_c_with_nothing_left_to_stop_still_gets_an_answer(usual_ctrl_c):
    calls = []
    context = CollectionContext(windows=Windows(), path_context=PATHS)
    context.clock = lambda: (signal.raise_signal(signal.SIGINT) if not calls and signal.getsignal(
        signal.SIGINT) is not signal.default_int_handler else None, NOW)[1]
    result = collect(context, [process(1, None)], [], [], on_stop=lambda: calls.append(1))
    assert calls == [1]
    assert [item.reason for item in result.items] == ['no_path'] and result.run.status == CollectionStatus.OK


def test_stop_message_that_cannot_be_shown_loses_nothing(usual_ctrl_c, caplog):
    def broken():
        raise BrokenPipeError('gone')
    result = run([process(1, 'C:\\a.exe'), process(2, 'C:\\b.exe')],
                 windows=Windows({'C:\\b.exe': press_ctrl_c()}), on_stop=broken)
    assert [item.reason for item in result.items] == [None, 'stopped']
    assert 'BrokenPipeError' in caplog.text


def test_another_ctrl_c_handler_is_left_alone(usual_ctrl_c):
    pressed = []
    handler = lambda *_: pressed.append(1)
    signal.signal(signal.SIGINT, handler)
    done = FileReading(size=4, sha256=DIGEST, final_path='C:\\a.exe')
    result = run([process(1, 'C:\\a.exe')], windows=Windows({'C:\\a.exe': press_ctrl_c(done)}))
    assert signal.getsignal(signal.SIGINT) is handler
    assert pressed == [1] and result.run.status == CollectionStatus.OK


def test_files_are_read_outside_the_main_thread_too():
    results = []
    thread = Thread(target=lambda: results.append(run([process(1, 'C:\\a.exe')])))
    thread.start()
    thread.join(20)
    assert results[0].run.status == CollectionStatus.OK


def test_count_limit_reports_how_many_files_were_left_out():
    processes = [process(number, f'C:\\{number}.exe') for number in range(1, 6)]
    result = run(processes, windows=Windows(), limits=FileLimits(files=3))
    assert len(result.items) == 3
    assert result.run.status == CollectionStatus.PARTIAL
    assert [issue.message for issue in result.run.issues] == ['2 files left out: the limit is 3 files.']


def test_long_paths_and_too_much_path_text_are_not_stored():
    windows = Windows({'C:\\s.exe': FileReading(size=1, sha256=DIGEST, final_path='C:\\' + 'n' * 50)})
    result = run([process(1, 'C:\\' + 'a' * 60 + '.exe'), process(2, 'C:\\s.exe'), process(3, 'C:\\b.exe'),
                  process(4, 'C:\\' + 'c' * 30 + '.exe'), process(5, 'C:\\d.exe')], windows=windows,
                 limits=FileLimits(path_characters=50, all_path_bytes=40))
    assert outcome(result) == [(None, 'path_too_long'), (None, 'path_too_long'), ('C:\\b.exe', None),
                               (None, 'path_too_long'), ('C:\\d.exe', None)]
    assert all(item.sha256 is None for item in result.items if item.reason)
    assert result.run.issues[0].message.startswith('3 files not read: the path was too long')


@pytest.mark.parametrize('character', ['\\', '\x01', '\n', '"', '\u00e9', '\U0001f600', '\x7f', '\ufffd', 'a'])
def test_path_space_is_measured_as_saved(character):
    # Processes keep unusual characters, which take more space once they are escaped.
    path = 'C:\\' + (character + 'a') * 20
    record = run([process(1, path)], windows=Windows()).items[0]
    saved = len(record.model_dump_json().encode()) - len(record.model_copy(update={'path': ''}).model_dump_json().encode())
    assert record.path is not None and saved >= 20
    for limit, stored in ((saved + 2, True), (saved + 1, False)):
        result = run([process(1, path)], windows=Windows(), limits=FileLimits(all_path_bytes=limit))
        assert (result.items[0].path is not None) == stored


def test_saved_control_characters_stay_within_the_path_limit():
    processes = [process(number, 'C:\\' + '\x01' * 4000 + str(number)) for number in range(1, 301)]
    result = run(processes)
    assert sum(len(item.model_dump_json()) for item in result.items) < 4 * 1024 * 1024 + 300 * 400
    assert {item.reason for item in result.items} == {'unsupported_path', 'path_too_long'}


def test_opened_path_that_is_not_valid_unicode_can_be_measured():
    windows = Windows({'C:\\a.exe': FileReading(size=1, sha256=DIGEST, final_path='C:\\b\ud800.exe')})
    assert run([process(1, 'C:\\a.exe')], windows=windows).items[0].opened_path == 'C:\\b\ud800.exe'


def test_skipped_run_says_why():
    result = skipped(CollectionContext(clock=lambda: NOW, windows=Windows()))
    assert result.items == [] and result.run.status == CollectionStatus.SKIPPED
    assert '--skip-file-check' in result.run.issues[0].message


def test_two_thousand_sources_with_hostile_paths_finish_quickly_and_are_all_covered():
    paths = ['C:\\' + '..\\' * 500 + 'x{}.exe', '%SystemRoot%' * 40 + '{}.exe', '\\\\?\\{}', 'C:\\' + 'a' * 5000 + '{}.exe', '"' * 300]
    entries = [run_key(paths[number % 5].format(number), 1000 + number) for number in range(1500)]
    started = time.monotonic()
    result = run(persistence=entries)
    assert time.monotonic() - started < 20
    assert set(Counter(item.reason for item in result.items)) == {
        None, 'unsupported_path', 'path_too_long', 'unclear_command'}
