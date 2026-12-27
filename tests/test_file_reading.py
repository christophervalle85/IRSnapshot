"""Opening and hashing one file, with the Windows calls replaced by fakes.

These tests cover the decisions and the call arguments. Only the live Windows tests
show that Windows itself behaves as the fakes do.
"""
import ctypes
from ctypes import wintypes
import hashlib
from threading import Event
from types import SimpleNamespace

import pytest

from irsnapshot.collectors.windows import WindowsAdapter
from irsnapshot.collectors.windows_native import FileInformation, NativeWindows

PATH = 'C:\\Folder\\tool.exe'
MIB = 1024 * 1024


def windows_error(code):
    error = OSError('C:\\private')
    error.winerror = code
    return error


class Native:
    """One file with settable properties; every open handle must be closed again."""
    def __init__(self, content=b'data', **changes):
        self.content, self.size, self.attributes = content, len(content), 0x20
        self.drives, self.disk, self.final = {'C:\\': 3}, True, '\\\\?\\' + PATH
        self.errors, self.on_read = {}, None
        self.write_time, self.identity = 1, (7, 8)
        self.opened, self.requested, self.open_handles, self.position = [], [], set(), 0
        self.dialogs_hidden = False
        for name, value in changes.items():
            setattr(self, name, value)

    def _call(self, name):
        if name in self.errors:
            raise windows_error(self.errors[name])

    def architecture(self): return 'AMD64'

    def hide_error_dialogs(self):
        self._call('dialogs')
        self.dialogs_hidden = True

    def drive_type(self, root):
        assert self.dialogs_hidden or 'dialogs' in self.errors
        return self.drives.get(root, 1)

    def open_file(self, path):
        self.opened.append(path)
        self._call('open')
        self.open_handles.add(99)
        return 99

    def close_handle(self, handle): self.open_handles.remove(handle)

    def is_disk_file(self, handle):
        self._call('type')
        return self.disk

    def file_information(self, handle):
        self._call('information')
        return FileInformation(self.attributes, self.size, self.write_time, self.identity)

    def final_path(self, handle):
        self._call('final')
        return self.final

    def read_file(self, handle, size):
        self._call('read')
        self.requested.append(size)
        block = self.content[self.position:self.position + size]
        self.position += len(block)
        if self.on_read:
            self.on_read(self)
        return block


def read(native, path=PATH, *, max_bytes=512 * MIB, stop=None, attributes=None, lstat=None):
    """attributes maps a path to its file attributes; everything else is an ordinary folder or file."""
    looked_at = []
    def default_lstat(target):
        looked_at.append(target)
        value = (attributes or {}).get(target.removeprefix('\\\\?\\'), 0x20)
        if isinstance(value, Exception):
            raise value
        return SimpleNamespace(st_mode=0o100644, st_file_attributes=value)
    adapter = WindowsAdapter(native=native, platform_name='Windows', pointer_bits=64, lstat=lstat or default_lstat)
    result = adapter.read_file(path, max_bytes=max_bytes, stop=stop or Event())
    assert not native.open_handles
    assert (result.sha256 is None) == (result.reason is not None)
    result_looked_at.clear()
    result_looked_at.extend(looked_at)
    return result


result_looked_at = []


@pytest.mark.parametrize('size', [0, 1, MIB, 2 * MIB + 5])
def test_whole_file_is_hashed_in_blocks(size):
    content = bytes(range(256)) * (size // 256 + 1)
    native = Native(content[:size])
    result = read(native)
    assert (result.size, result.sha256) == (size, hashlib.sha256(content[:size]).hexdigest())
    assert result.final_path == PATH
    assert sum(native.requested) == size and max(native.requested, default=0) <= MIB
    assert native.opened == ['\\\\?\\' + PATH]
    assert result_looked_at == ['\\\\?\\C:\\Folder', '\\\\?\\' + PATH]


@pytest.mark.parametrize('path,reason', [
    ('C:\\a.exe:stream', 'unsupported_path'), ('C:\\NUL', 'unsupported_path'), ('C:\\a.exe.', 'unsupported_path'),
    ('C:\\a\\..\\b.exe', 'unsupported_path'), ('C:/a.exe', 'unsupported_path'), ('C:\\b\ufffd.exe', 'unsupported_path'),
    ('C:\\b\ud800.exe', 'unsupported_path'), ('\\\\?\\C:\\a.exe', 'unsupported_path'), ('C:\\a\x00.exe', 'unsupported_path'),
    ('\\\\server\\share\\a.exe', 'not_local'), ('tool.exe', 'no_full_path'),
])
def test_unsuitable_paths_are_refused_before_any_windows_call(path, reason):
    native = Native()
    assert read(native, path).reason == reason
    assert native.opened == [] and result_looked_at == []


@pytest.mark.parametrize('name', ['CON', 'prn.txt', 'aux', 'nul.tar.gz', 'COM0', 'com9.exe', 'LPT\u00b3', 'CONIN$',
                                  'conout$.log', 'NUL .txt'])
def test_reserved_names_are_refused_in_any_part(name):
    from irsnapshot.analyzers.paths import file_path_problem
    assert file_path_problem(f'C:\\{name}') == file_path_problem(f'C:\\{name}\\a.exe') == 'unsupported_path'


@pytest.mark.parametrize('name', ['CONSOLE.exe', 'com10.exe', 'nullable', 'aux1.exe', '.config', 'a b.c.exe', '100%.exe'])
def test_ordinary_names_are_accepted(name):
    from irsnapshot.analyzers.paths import file_path_problem
    assert file_path_problem(f'C:\\{name}') is None


@pytest.mark.parametrize('drive_type,reason', [(0, 'not_local'), (1, 'not_local'), (4, 'not_local'),
                                              (2, None), (3, None), (5, None), (6, None)])
def test_only_local_drives_are_opened(drive_type, reason):
    native = Native(drives={'C:\\': drive_type})
    assert read(native).reason == reason
    assert bool(native.opened) == (reason is None)


@pytest.mark.parametrize('attributes,reason', [
    ({'C:\\Folder': 0x410}, 'link'), ({'C:\\Folder': 0x1410}, 'link'), ({PATH: 0x420}, 'link'), ({PATH: 0x410}, 'link'),
    ({PATH: 0x10}, 'not_a_file'), ({PATH: 0x40}, 'not_a_file'),
    ({PATH: 0x1020}, 'cloud_only'), ({PATH: 0x400420}, 'cloud_only'),
    ({'C:\\Folder': windows_error(3)}, 'not_found'), ({PATH: windows_error(2)}, 'not_found'),
    ({PATH: windows_error(5)}, 'access_denied'), ({PATH: OSError('no code')}, 'read_error'),
])
def test_folders_and_file_are_checked_before_opening(attributes, reason):
    native = Native()
    assert read(native, attributes=attributes).reason == reason
    assert native.opened == []


def test_symbolic_link_mode_and_drive_root_are_refused():
    native = Native()
    assert read(native, lstat=lambda path: SimpleNamespace(st_mode=0o120777)).reason == 'link'
    assert read(native, 'C:\\').reason == 'not_a_file'
    assert native.opened == []


@pytest.mark.parametrize('changes,reason', [
    (dict(disk=False), 'not_a_file'), (dict(attributes=0x10), 'not_a_file'), (dict(attributes=0x420), 'link'),
    (dict(attributes=0x1020), 'cloud_only'), (dict(attributes=0x400020), 'cloud_only'),
    (dict(final='\\\\?\\UNC\\server\\share\\a.exe'), 'not_local'), (dict(final='\\\\?\\Volume{1}\\a.exe'), 'not_local'),
    (dict(final='C:\\a.exe'), 'not_local'), (dict(final='\\\\?\\Z:\\a.exe'), 'not_local'),
])
def test_open_file_is_checked_again_before_reading(changes, reason):
    native = Native(**changes)
    assert read(native).reason == reason
    assert native.opened and native.requested == []


def test_extended_attributes_do_not_make_a_file_look_online_only():
    assert read(Native(attributes=0x40020)).reason is None


@pytest.mark.parametrize('step', ['open', 'read'])
@pytest.mark.parametrize('code,reason', [(2, 'not_found'), (3, 'not_found'), (5, 'access_denied'), (32, 'in_use'), (33, 'in_use'),
                                         (21, 'not_local'), (225, 'blocked_by_antivirus'), (226, 'blocked_by_antivirus'), (1392, 'read_error')])
def test_windows_errors_give_their_own_reason(step, code, reason):
    result = read(Native(errors={step: code}))
    assert result.reason == reason
    assert 'private' not in result.model_dump_json()


@pytest.mark.parametrize('step', ['type', 'information', 'final'])
def test_errors_after_opening_never_say_the_file_is_missing_or_read(step):
    assert read(Native(errors={step: 1})).reason == 'read_error'
    if step == 'final':
        assert read(Native(errors={step: 3})).reason == 'read_error'


def test_file_is_read_even_when_error_dialogs_cannot_be_turned_off():
    result = read(Native(errors={'dialogs': 87}))
    assert (result.reason, result.sha256) == (None, hashlib.sha256(b'data').hexdigest())


def test_huge_sparse_file_is_refused_by_its_size_without_reading():
    native = Native(size=1024 ** 4)
    result = read(native)
    assert (result.reason, result.size, native.requested) == ('too_large', 1024 ** 4, [])
    assert read(Native(b'12345'), max_bytes=5).reason is None
    assert read(Native(b'123456'), max_bytes=5).reason == 'too_large'


def grow(native): native.size += 1
def rewrite(native): native.write_time += 1
def replace(native): native.identity = (7, 9)
def shrink(native): native.content = native.content[:native.position]


@pytest.mark.parametrize('change', [grow, rewrite, replace, shrink])
def test_file_that_changes_while_reading_has_no_hash(change):
    native = Native(b'x' * (MIB + 10), on_read=change)
    assert read(native).reason == 'changed'
    assert sum(native.requested) <= MIB + 20


def test_growing_file_is_never_read_past_its_first_size():
    def endless(native):
        native.content += b'x' * MIB
        native.size += MIB
    native = Native(b'x' * 10, on_read=endless)
    assert read(native, max_bytes=10).reason == 'changed'
    assert native.requested == [10]


def test_abandoned_read_stops_at_the_next_block():
    stop = Event()
    native = Native(b'x' * (3 * MIB), on_read=lambda native: stop.set())
    assert read(native, stop=stop).reason == 'timed_out'
    assert native.requested == [MIB]


class FakeKernel32:
    """Records each call; a function's argument types must be set before it is used."""
    def __init__(self, **behaviors):
        self.calls = []
        for name, behavior in behaviors.items():
            setattr(self, name, self._function(name, behavior))

    def _function(self, name, behavior):
        def call(*arguments):
            assert len(call.argtypes) == len(arguments) and hasattr(call, 'restype')
            self.calls.append((name, arguments))
            return behavior(*arguments)
        return call


@pytest.fixture
def native_with(monkeypatch):
    """The last error is only correct if nothing else runs between the call and reading it."""
    state = SimpleNamespace(error=0)
    monkeypatch.setattr(ctypes, 'get_last_error', lambda: state.error, raising=False)
    monkeypatch.setattr(ctypes, 'set_last_error', lambda value: setattr(state, 'error', value), raising=False)
    monkeypatch.setattr(ctypes, 'WinError', windows_error, raising=False)
    def make(**behaviors):
        native, kernel32 = NativeWindows(), FakeKernel32(**behaviors)
        monkeypatch.setattr(native, '_dll', lambda name: {'kernel32.dll': kernel32}[name])
        return native, kernel32, state
    return make


def test_open_asks_for_read_access_only_and_returns_a_64_bit_handle(native_with):
    handle = 0x1234_5678_9ABC
    native, kernel32, _ = native_with(CreateFileW=lambda *arguments: handle)
    assert native.open_file('\\\\?\\C:\\a.exe') == handle
    assert kernel32.calls == [('CreateFileW', (
        '\\\\?\\C:\\a.exe', 0x80000000, 7, None, 3, 0x08300000, None))]
    # Open the link itself, never fetch online contents, read from start to end.
    assert 0x08300000 == 0x00200000 | 0x00100000 | 0x08000000
    assert kernel32.CreateFileW.restype is wintypes.HANDLE
    assert ctypes.sizeof(wintypes.HANDLE) == ctypes.sizeof(ctypes.c_void_p)


@pytest.mark.parametrize('returned', [None, ctypes.c_void_p(-1).value])
def test_invalid_handles_raise_with_the_windows_error(native_with, returned):
    native, _, state = native_with(CreateFileW=lambda *arguments: returned)
    state.error = 32
    with pytest.raises(OSError) as caught:
        native.open_file('C:\\a.exe')
    assert caught.value.winerror == 32


def test_error_dialogs_are_hidden_for_the_calling_thread(native_with):
    native, kernel32, state = native_with(SetThreadErrorMode=lambda *arguments: 1)
    native.hide_error_dialogs()
    assert kernel32.calls == [('SetThreadErrorMode', (1, None))]
    assert kernel32.SetThreadErrorMode.argtypes == [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    assert kernel32.SetThreadErrorMode.restype is wintypes.BOOL
    native, _, state = native_with(SetThreadErrorMode=lambda *arguments: 0)
    state.error = 87
    with pytest.raises(OSError) as caught:
        native.hide_error_dialogs()
    assert caught.value.winerror == 87


def test_file_type_tells_an_unknown_type_from_an_error(native_with):
    for returned, error, expected in [(1, 0, True), (2, 0, False), (0, 0, False)]:
        native, _, state = native_with(GetFileType=lambda handle: returned)
        state.error = 5  # Left over from an earlier call.
        assert native.is_disk_file(9) is expected
    def fail(handle):
        state.error = 6
        return 0
    native, _, state = native_with(GetFileType=fail)
    with pytest.raises(OSError):
        native.is_disk_file(9)


def test_file_information_joins_the_32_bit_halves(native_with):
    def fill(handle, pointer):
        info = pointer._obj
        info.attributes, info.size_high, info.size_low = 0x20, 1, 2
        info.written_high, info.written_low, info.volume, info.index_high, info.index_low = 3, 4, 5, 6, 7
        return 1
    native, kernel32, _ = native_with(GetFileInformationByHandle=fill)
    assert native.file_information(9) == FileInformation(0x20, (1 << 32) + 2, (3 << 32) + 4, (5, (6 << 32) + 7))
    structure = kernel32.GetFileInformationByHandle.argtypes[1]._type_
    assert ctypes.sizeof(structure) == 52
    assert [(name, getattr(structure, name).offset) for name in ('attributes', 'written_low', 'volume', 'size_high',
                                                               'size_low', 'index_high', 'index_low')] == [
        ('attributes', 0), ('written_low', 20), ('volume', 28), ('size_high', 32), ('size_low', 36),
        ('index_high', 44), ('index_low', 48)]


def test_final_path_and_read_return_only_what_windows_wrote(native_with):
    def final(handle, buffer, size, flags):
        buffer.value = '\\\\?\\C:\\a.exe'
        return 12
    def fill(handle, buffer, size, count, overlapped):
        buffer[0:3] = b'a\x00b'
        count._obj.value = 3
        return 1
    native, kernel32, state = native_with(GetFinalPathNameByHandleW=final, ReadFile=fill)
    assert native.final_path(9) == '\\\\?\\C:\\a.exe'
    assert native.read_file(9, 10) == b'a\x00b'
    assert kernel32.calls[1][1][2] == 10


def test_failed_calls_raise(native_with):
    fail = lambda *arguments: 0
    native, _, state = native_with(GetFinalPathNameByHandleW=fail, ReadFile=fail, GetFileInformationByHandle=fail)
    state.error = 225
    for call in (lambda: native.final_path(9), lambda: native.read_file(9, 1), lambda: native.file_information(9)):
        with pytest.raises(OSError) as caught:
            call()
        assert caught.value.winerror == 225
