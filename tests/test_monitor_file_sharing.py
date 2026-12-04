"""Monitor sampling must not block other applications' file operations (Windows file-sharing correction).

On Windows the monitor's sample open used to deny delete sharing, so another application's delete, rename or
replace of a file being sampled failed (WinError 32 or 5). The legacy opener below reproduces that behaviour
as a negative control. Each "during sampling" operation is performed by the test (the external actor) from
inside the monitor's own read call, so the monitor's descriptor is open at that moment by construction,
not by timing.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import zipfile
import io
from pathlib import Path
from unittest import mock

import pytest

import ciphersentry.monitor as monitor_module
from ciphersentry.monitor import FolderMonitor

WINDOWS = sys.platform == "win32"
windows_only = pytest.mark.skipif(not WINDOWS, reason="Windows file-sharing semantics")
LEGACY_FLAGS = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
ORIGINAL = b"original document content\n" * 300


def _legacy_open(path):
    """The sampling open before the correction (a98c279): the C runtime's sharing on Windows."""
    return os.open(path, LEGACY_FLAGS)


class _Monitor(FolderMonitor):
    COLLECT_CHI_SQUARE = True   # every supplementary calculation runs, so all are covered


def _monitor(root, errors=None):
    return _Monitor(root, lambda event: None, (errors if errors is not None else []).append)


def _outcome(action):
    try:
        action()
        return {"ok": True}
    except OSError as error:
        return {"ok": False, "winerror": getattr(error, "winerror", None), "error": type(error).__name__}


def _during_read(action):
    """Patch os.read so that ``action`` runs once, while the monitor's descriptor is open, before the read."""
    real_read, record = os.read, {}

    def read(descriptor, size):
        if "outcome" not in record:
            record["outcome"] = _outcome(action)
        return real_read(descriptor, size)
    return mock.patch("ciphersentry.monitor.os.read", read), record


def _write(path, mode, data):
    with open(path, mode) as handle:
        handle.write(data)


def _replace_file_api(replaced, replacement):
    """Windows ReplaceFileW, the safe-save primitive used by many editors."""
    import ctypes
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.ReplaceFileW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                                      ctypes.c_void_p, ctypes.c_void_p]
    kernel32.ReplaceFileW.restype = wintypes.BOOL
    if not kernel32.ReplaceFileW(str(replaced), str(replacement), None, 0, None, None):
        code = ctypes.get_last_error()
        raise OSError(0, ctypes.FormatError(code), str(replaced), code)


def _actions(directory, target):
    temporary = directory / "~save.tmp"
    return {
        "delete": lambda: os.remove(target),
        "rename": lambda: os.rename(target, directory / "renamed.docx"),
        # Temporary-file save, two steps: delete the original, then rename the temporary file over its name.
        "temporary_file_save": lambda: (temporary.write_bytes(b"saved by an editor" * 40), os.remove(target),
                                        os.rename(temporary, target)),
        "replace_file_api": lambda: (temporary.write_bytes(b"saved by an editor" * 40),
                                     _replace_file_api(target, temporary)),
        "replace_by_rename": lambda: (temporary.write_bytes(b"saved by an editor" * 40), os.replace(temporary, target)),
        "concurrent_read": lambda: target.read_bytes(),
        "concurrent_write": lambda: _write(target, "r+b", b"X"),
        "concurrent_append": lambda: _write(target, "ab", b"tail"),
    }


# --- the correction itself ----------------------------------------------------------

@windows_only
@pytest.mark.parametrize("operation", ["delete", "rename", "temporary_file_save", "replace_file_api",
                                       "concurrent_read", "concurrent_write", "concurrent_append"])
def test_other_applications_operations_succeed_while_the_monitor_samples(tmp_path, operation):
    root = tmp_path.resolve()
    target = root / "target.docx"
    target.write_bytes(ORIGINAL)
    expected = _monitor(root)._sample(target)
    errors = []
    patch, record = _during_read(_actions(root, target)[operation])
    with patch:
        sample = _monitor(root, errors)._sample(target)
    assert record["outcome"] == {"ok": True}
    assert sample is not None and errors == []
    if operation in {"delete", "rename", "temporary_file_save", "replace_file_api", "concurrent_read"}:
        # The open handle still refers to the original file, so the sample is its real content: identical to a
        # sample taken without interference. Nothing is fabricated. (In-place writes change the bytes read.)
        assert sample == expected


@windows_only
@pytest.mark.parametrize("operation,refused_with", [("delete", {32}), ("rename", {32}), ("temporary_file_save", {32}),
                                                    ("replace_file_api", {32, 1175, 1176, 1177}),
                                                    ("replace_by_rename", {5})])
def test_negative_control_the_legacy_open_refuses_them_until_it_closes(tmp_path, operation, refused_with):
    root = tmp_path.resolve()
    target = root / "target.docx"
    target.write_bytes(ORIGINAL)
    action = _actions(root, target)[operation]
    patch, record = _during_read(action)
    with patch, mock.patch.object(monitor_module, "_open_sample_descriptor", _legacy_open):
        _monitor(root)._sample(target)
    assert record["outcome"]["ok"] is False and record["outcome"]["winerror"] in refused_with
    if operation == "temporary_file_save":
        # The temporary file was written before the refused delete; finish the same save.
        action = (lambda: (os.remove(target), os.rename(root / "~save.tmp", target)))
    assert _outcome(action) == {"ok": True}   # the same operation succeeds once the sample is closed


@windows_only
def test_remaining_limitation_a_rename_onto_the_file_being_sampled_is_still_refused(tmp_path):
    """Observed in the tested environment (Windows 11, NTFS): os.replace (MoveFileExW with REPLACE_EXISTING) onto
    a file the monitor holds open is refused with WinError 5, even with the corrected share modes. The correction
    only shortens the time the file is open. ReplaceFileW and two-step saves were not refused. Other rename APIs
    and file systems were not tested."""
    root = tmp_path.resolve()
    target = root / "target.docx"
    target.write_bytes(ORIGINAL)
    action = _actions(root, target)["replace_by_rename"]
    patch, record = _during_read(action)
    errors = []
    with patch:
        sample = _monitor(root, errors)._sample(target)
    assert record["outcome"] == {"ok": False, "winerror": 5, "error": "PermissionError"}
    assert sample is not None and errors == []        # the monitor's own sample is unaffected
    assert _outcome(action) == {"ok": True}            # succeeds as soon as the sample is closed


@windows_only
@pytest.mark.parametrize("opener,succeeds", [("corrected", True), ("legacy", False)])
def test_another_process_can_delete_the_file_being_sampled(tmp_path, opener, succeeds):
    root = tmp_path.resolve()
    target = root / "target.docx"
    target.write_bytes(ORIGINAL)
    code = "import os,sys\ntry:\n os.remove(sys.argv[1]); print('ok')\nexcept OSError as e:\n print(e.winerror)"

    def child_delete():
        printed = subprocess.run([sys.executable, "-I", "-c", code, str(target)], capture_output=True, text=True,
                                 timeout=60).stdout.strip()
        if printed != "ok":
            raise OSError(0, "refused in child", str(target), int(printed))
    patch, record = _during_read(child_delete)
    replacement = monitor_module._open_sample_descriptor if opener == "corrected" else _legacy_open
    with patch, mock.patch.object(monitor_module, "_open_sample_descriptor", replacement):
        _monitor(root)._sample(target)
    assert record["outcome"]["ok"] is succeeds
    if not succeeds:
        assert record["outcome"]["winerror"] == 32


@windows_only
def test_the_open_requests_read_access_existing_files_and_all_share_modes_only(tmp_path):
    root = tmp_path.resolve()
    target = root / "target.docx"
    target.write_bytes(ORIGINAL)
    calls, real = [], monitor_module._CreateFileW

    def create(*args):
        calls.append(args[1:])
        return real(*args)
    with mock.patch.object(monitor_module, "_CreateFileW", create), \
            mock.patch("ciphersentry.monitor.os.open", side_effect=AssertionError("os.open must not be used")):
        assert _monitor(root)._sample(target) is not None
    GENERIC_READ, SHARE_READ_WRITE_DELETE, OPEN_EXISTING = 0x80000000, 0x7, 3
    # Read access only (no write, delete or attribute-write rights), no security attributes (not inheritable),
    # existing files only (never creates), no template.
    assert calls == [(GENERIC_READ, SHARE_READ_WRITE_DELETE, None, OPEN_EXISTING, 0x80, None)]


@windows_only
def test_handle_is_not_inheritable_and_is_owned_by_the_descriptor(tmp_path):
    import ctypes
    import msvcrt
    from ctypes import wintypes
    target = tmp_path / "target.docx"
    target.write_bytes(ORIGINAL)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetHandleInformation.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetHandleInformation.restype = wintypes.BOOL
    descriptor = monitor_module._open_sample_descriptor(target)
    handle, flags = msvcrt.get_osfhandle(descriptor), wintypes.DWORD()
    assert kernel32.GetHandleInformation(handle, ctypes.byref(flags)) and flags.value & 1 == 0   # HANDLE_FLAG_INHERIT
    os.close(descriptor)
    assert not kernel32.GetHandleInformation(handle, ctypes.byref(flags))   # closing the descriptor closed it


# --- other applications' restrictions are respected -----------------------------------

@windows_only
def test_an_exclusive_holder_still_prevents_sampling_and_is_reported_without_retry(tmp_path):
    import ctypes
    root = tmp_path.resolve()
    target = root / "locked.docx"
    target.write_bytes(ORIGINAL)
    holder = monitor_module._CreateFileW(str(target), 0x80000000 | 0x40000000, 0, None, 3, 0x80, None)   # no sharing
    assert holder not in (None, monitor_module._INVALID_HANDLE_VALUE)
    errors, opens, real = [], [], monitor_module._open_sample_descriptor
    try:
        with mock.patch.object(monitor_module, "_open_sample_descriptor", lambda p: opens.append(p) or real(p)):
            assert _monitor(root, errors)._sample(target) is None
        assert len(opens) == 1                                     # tried once, not retried
        assert len(errors) == 1 and errors[0].startswith("Could not sample locked.docx: ")
        assert "being used by another process" in errors[0]
        written = ctypes.c_ulong()
        assert ctypes.windll.kernel32.WriteFile(ctypes.c_void_p(holder), b"Z", 1, ctypes.byref(written), None)
    finally:
        assert monitor_module._CloseHandle(holder)                  # the holder's handle was never touched
    assert target.read_bytes()[:1] == b"Z"


@windows_only
@pytest.mark.skipif(shutil.which("icacls") is None, reason="icacls unavailable")
def test_a_file_the_user_may_not_read_is_reported_unavailable(tmp_path):
    root = tmp_path.resolve()
    target = root / "private.docx"
    target.write_bytes(ORIGINAL)
    user = os.environ.get("USERNAME")
    if not user:
        pytest.skip("USERNAME unavailable")
    denied = subprocess.run(["icacls", str(target), "/deny", f"{user}:(RD)"], capture_output=True, timeout=60)
    if denied.returncode != 0:
        pytest.skip("cannot change the test file's ACL")
    errors = []
    try:
        assert _monitor(root, errors)._sample(target) is None
        assert len(errors) == 1 and errors[0].startswith("Could not sample private.docx: Access is denied")
    finally:
        subprocess.run(["icacls", str(target), "/remove:d", user], capture_output=True, timeout=60)
    assert _monitor(root)._sample(target) is not None


def test_a_file_that_disappears_gives_no_sample_and_no_report(tmp_path):
    root = tmp_path.resolve()
    errors = []
    assert _monitor(root, errors)._sample(root / "gone.docx") is None
    with pytest.raises(FileNotFoundError) as raised:
        monitor_module._open_sample_descriptor(root / "gone.docx")   # vanished between the type check and open
    if WINDOWS:
        assert raised.value.winerror == 2
    assert errors == []


@windows_only
def test_native_open_refuses_directories_and_embedded_nulls(tmp_path):
    with pytest.raises(PermissionError) as raised:
        monitor_module._open_sample_descriptor(tmp_path)
    assert raised.value.winerror == 5
    with pytest.raises(ValueError):
        monitor_module._open_sample_descriptor(Path(str(tmp_path / "a") + "\0b"))
    assert _monitor(tmp_path.resolve())._sample(tmp_path.resolve()) is None


@pytest.mark.skipif(WINDOWS, reason="POSIX open path")
def test_posix_keeps_the_original_no_follow_and_nonblocking_open(tmp_path):
    root = tmp_path.resolve()
    target = root / "target.docx"
    target.write_bytes(ORIGINAL)
    real, flags = os.open, []
    with mock.patch("ciphersentry.monitor.os.open", lambda path, mode: flags.append(mode) or real(path, mode)):
        assert _monitor(root)._sample(target) is not None
    assert flags == [LEGACY_FLAGS]
    assert not hasattr(monitor_module, "_CreateFileW")


# --- path safety ----------------------------------------------------------------------

@windows_only
@pytest.mark.parametrize("where", ["outside", "inside"])
def test_a_junction_swapped_in_after_the_path_checks_is_not_read(tmp_path, where):
    import _winapi
    base = tmp_path.resolve()
    root = base / "watched"
    root.mkdir()
    target_dir = base / "private" if where == "outside" else root / "elsewhere"
    target_dir.mkdir()
    (target_dir / "note.docx").write_bytes(b"not to be read" * 100)
    _winapi.CreateJunction(str(target_dir), str(root / "link"))
    candidate = root / "link" / "note.docx"
    errors, reads, real_read = [], [], os.read
    monitor = _monitor(root, errors)
    try:
        if where == "outside":
            assert monitor._safe_path(candidate) is None   # the ordinary pre-open check already refuses it
        # Simulate the race: the junction appears after _safe_path accepted the path.
        with mock.patch.object(monitor, "_safe_path", lambda value: Path(value).absolute()), \
                mock.patch("ciphersentry.monitor.os.read", lambda d, n: reads.append(n) or real_read(d, n)):
            assert monitor._sample(candidate) is None
    finally:
        os.rmdir(root / "link")
    assert reads == []                                       # nothing was read through the junction
    if where == "outside":
        assert len(errors) == 1 and "outside the selected folder" in errors[0]
    else:
        assert errors == []                                  # in scope: skipped like a moved file, not reported


@windows_only
@pytest.mark.parametrize("change,reported", [("deleted", False), ("deleted_and_recreated", False),
                                             ("renamed_within_folder", False), ("moved_out_of_folder", True)])
def test_a_file_changed_between_open_and_handle_check_is_not_read(tmp_path, change, reported):
    base = tmp_path.resolve()
    root = base / "watched"
    root.mkdir()
    target = root / "target.docx"
    target.write_bytes(ORIGINAL)
    actions = {
        "deleted": lambda: os.remove(target),
        "deleted_and_recreated": lambda: (os.remove(target), target.write_bytes(b"new file")),
        "renamed_within_folder": lambda: os.rename(target, root / "renamed.docx"),
        "moved_out_of_folder": lambda: os.rename(target, base / "moved-out.docx"),
    }
    real_final_path, reads, real_read, errors = monitor_module._final_path_of_descriptor, [], os.read, []

    def change_then_check(descriptor):
        actions[change]()                                     # the external actor, while the descriptor is open
        return real_final_path(descriptor)
    with mock.patch.object(monitor_module, "_final_path_of_descriptor", change_then_check), \
            mock.patch("ciphersentry.monitor.os.read", lambda d, n: reads.append(n) or real_read(d, n)):
        assert _monitor(root, errors)._sample(target) is None
    assert reads == []
    if reported:
        assert len(errors) == 1 and "outside the selected folder" in errors[0]
    else:
        assert errors == []


@windows_only
def test_a_root_spelled_in_different_letter_case_causes_no_false_redirect_report(tmp_path):
    root = tmp_path.resolve()
    (root / "Sub Folder").mkdir()
    target = root / "Sub Folder" / "Doc.docx"
    target.write_bytes(ORIGINAL)
    respelled = Path(str(root).upper())
    errors = []
    sample = _monitor(respelled, errors)._sample(respelled / "SUB FOLDER" / "doc.DOCX")
    assert sample is not None and errors == []


def test_unicode_file_names_are_sampled_like_any_other(tmp_path):
    root = tmp_path.resolve()
    target = root / "résumé-文件-Ω.docx"
    try:
        target.write_bytes(ORIGINAL)
    except (OSError, UnicodeEncodeError):
        pytest.skip("file system cannot store this name")
    errors = []
    sample = _monitor(root, errors)._sample(target)
    with mock.patch.object(monitor_module, "_open_sample_descriptor", _legacy_open):
        legacy = _monitor(root)._sample(target)
    assert sample is not None and sample == legacy and errors == []


# --- descriptor ownership and lifetime ----------------------------------------------------

def _close_counter():
    real_close, closed = os.close, []
    return mock.patch("ciphersentry.monitor.os.close", lambda d: closed.append(d) or real_close(d)), closed


@pytest.mark.parametrize("failure", [None, "fstat", "read", "final_path", "redirect", "delete_pending"])
def test_every_open_is_closed_exactly_once(tmp_path, failure):
    if failure in {"final_path", "redirect", "delete_pending"} and not WINDOWS:
        pytest.skip("Windows handle-based path check")
    root = tmp_path.resolve()
    target = root / "target.docx"
    target.write_bytes(ORIGINAL)
    opened, real_open = [], monitor_module._open_sample_descriptor
    patches = [mock.patch.object(monitor_module, "_open_sample_descriptor",
                                 lambda p: opened.append(real_open(p)) or opened[-1])]
    boom = OSError(5, "Input/output error")
    if failure == "fstat":
        patches.append(mock.patch("ciphersentry.monitor.os.fstat", side_effect=boom))
    elif failure == "read":
        patches.append(mock.patch("ciphersentry.monitor.os.read", side_effect=boom))
    elif failure == "final_path":
        patches.append(mock.patch.object(monitor_module, "_final_path_of_descriptor", side_effect=boom))
    elif failure == "redirect":
        patches.append(mock.patch.object(monitor_module, "_final_path_of_descriptor", return_value="C:\\elsewhere"))
    elif failure == "delete_pending":
        patches.append(mock.patch.object(monitor_module, "_final_path_of_descriptor", return_value="C:\\elsewhere"))
        patches.append(mock.patch.object(monitor_module, "_delete_pending", side_effect=boom))
    if WINDOWS:
        patches.append(mock.patch.object(monitor_module, "_CloseHandle", side_effect=AssertionError("double close")))
    close_patch, closed = _close_counter()
    errors = []
    with close_patch:
        for patch in patches:
            patch.start()
        try:
            sample = _monitor(root, errors)._sample(target)
        finally:
            for patch in reversed(patches):
                patch.stop()
    assert len(opened) == 1 and closed == opened               # one open, one close, of that descriptor
    assert (sample is not None) == (failure is None)
    assert (len(errors) == 1) == (failure is not None)


@windows_only
def test_a_failed_descriptor_conversion_closes_the_native_handle_once(tmp_path):
    root = tmp_path.resolve()
    target = root / "target.docx"
    target.write_bytes(ORIGINAL)
    handles, real_close_handle, real_create = [], monitor_module._CloseHandle, monitor_module._CreateFileW
    closed_native = []
    close_patch, closed = _close_counter()
    errors = []
    with close_patch, \
            mock.patch.object(monitor_module, "_CreateFileW", lambda *a: handles.append(real_create(*a)) or handles[-1]), \
            mock.patch.object(monitor_module, "_CloseHandle", lambda h: closed_native.append(h) or real_close_handle(h)), \
            mock.patch.object(monitor_module.msvcrt, "open_osfhandle", side_effect=OSError(24, "Too many open files")):
        assert _monitor(root, errors)._sample(target) is None
    assert len(handles) == 1 and closed_native == handles and closed == []
    assert errors == ["Could not sample target.docx: Too many open files"]
    os.remove(target)                                          # nothing is left holding the file


@windows_only
def test_repeated_sampling_leaks_no_handles(tmp_path):
    import ctypes
    from ctypes import wintypes
    root = tmp_path.resolve()
    good = root / "good.docx"
    good.write_bytes(ORIGINAL)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.GetProcessHandleCount.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]

    def handle_count():
        count = wintypes.DWORD()
        assert kernel32.GetProcessHandleCount(kernel32.GetCurrentProcess(), ctypes.byref(count))
        return count.value
    monitor = _monitor(root)
    monitor._sample(good)                                     # warm-up (root resolution, lazy imports)
    before = handle_count()
    with mock.patch.object(monitor_module.msvcrt, "open_osfhandle", side_effect=OSError(24, "Too many open files")):
        for _ in range(100):
            monitor._sample(good)                              # conversion failures
    for _ in range(300):
        monitor._sample(good)                                  # successes
        monitor._sample(root / "missing.docx")                 # open failures
    assert handle_count() - before <= 3                         # allow unrelated runtime handles


def test_content_calculations_run_only_after_the_file_is_closed(tmp_path):
    root = tmp_path.resolve()
    target = root / "target.docx"
    target.write_bytes(os.urandom(70000))
    order, real_close = [], os.close

    def traced(name, function):
        return lambda *args, **kwargs: order.append(name) or function(*args, **kwargs)
    patches = {name: traced(name, getattr(monitor_module, name))
               for name in ("classify", "shannon_entropy", "measure_sample_with_counts", "measure_counts", "byte_counts")}
    for blocks in (True, False):
        order.clear()

        class Monitor(_Monitor):
            COLLECT_BLOCK_ENTROPY = blocks
        with mock.patch.multiple(monitor_module, **patches), \
                mock.patch("ciphersentry.monitor.os.close", lambda d: order.append("close") or real_close(d)):
            assert Monitor(root, lambda event: None)._sample(target) is not None
        assert order[0] == "close" and order.count("close") == 1 and len(order) >= 3, order


# --- content and evidence equivalence ----------------------------------------------------

def _zip_bytes():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("word/document.xml", "<w:document/>" * 500)
    return buffer.getvalue()


FIXTURES = {
    "empty.txt": b"",
    "tiny.txt": b"abc",
    "text.docx": b"quarterly budget report draft " * 400,
    "random.bin": bytes((index * 7919 + 13) % 256 for index in range(9000)),
    "large-random.bin": os.urandom(200_000),
    "zip.docx": _zip_bytes(),
    "ole.doc": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 3000,
    "doc.pdf": b"%PDF-1.7\n" + b"stream data " * 500,
}


def test_corrected_and_legacy_opens_produce_identical_samples_and_evidence(tmp_path):
    root = tmp_path.resolve()
    for name, data in FIXTURES.items():
        (root / name).write_bytes(data)
    for collect_blocks in (True, False):
        class Monitor(_Monitor):
            COLLECT_BLOCK_ENTROPY = collect_blocks
        for name in FIXTURES:
            path = root / name
            corrected = Monitor(root, lambda event: None)._sample(path)
            with mock.patch.object(monitor_module, "_open_sample_descriptor", _legacy_open):
                legacy = Monitor(root, lambda event: None)._sample(path)
            assert corrected is not None and corrected == legacy, name
            assert corrected.size == len(FIXTURES[name]) and corrected.mtime_ns == path.stat().st_mtime_ns
