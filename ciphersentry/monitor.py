"""Bounded, read-only folder observation with explicitly unknown process identity.

Watchdog filesystem notifications do not identify the writer. This adapter never
invents a PID and cannot authorize process containment. Entropy is estimated from
the first 64 KiB of each file, rather than reading entire user documents.
"""

from __future__ import annotations

import ntpath
import os
import queue
import stat
import sys
import threading
import time
from pathlib import Path
from typing import Callable, NamedTuple

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from .block_entropy import BlockSample, block_evidence, measure_sample_with_counts
from .chi_square import ChiSquareSide, byte_counts, chi_square_evidence, measure_counts
from .engine import FileEvent, shannon_entropy
from .file_header import classify, header_evidence, header_side
from .operation_correlation import CorrelationTracker
from .telemetry import WATCHDOG_CAPABILITIES

# --- Opening a file for one bounded, read-only sample ----------------------------
#
# POSIX: os.open with O_NOFOLLOW (never follow a final-component symlink) and
# O_NONBLOCK (a special file swapped in after the type check cannot block).
#
# Windows: os.open goes through the C runtime, which opens files with
# FILE_SHARE_READ | FILE_SHARE_WRITE but without FILE_SHARE_DELETE. While the
# monitor held its sample open, another application's delete, rename or
# replace of that file failed (WinError 32 or 5). The file is therefore opened
# with CreateFileW: read access only, existing files only, and all three share
# modes, so the monitor does not block compatible operations by other
# applications. Sharing never overrides other applications: a file they hold
# without read sharing still cannot be sampled (WinError 32), and the sample is
# reported as unavailable. The handle is not inheritable (no security
# attributes). Ownership passes to a C runtime descriptor; from then on only
# os.close() closes it. os.open on Windows already follows reparse points
# (there is no O_NOFOLLOW), so FolderMonitor._read_sample additionally checks,
# on the opened handle, that the file it refers to is the expected path inside
# the selected folder, before anything is read (one GetFinalPathNameByHandleW
# metadata query per sample; after a mismatch, one more query distinguishes a
# file deleted while open).
_POSIX_SAMPLE_FLAGS = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)

if sys.platform == "win32":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    _GENERIC_READ = 0x80000000
    _FILE_SHARE_READ_WRITE_DELETE = 0x00000001 | 0x00000002 | 0x00000004
    _OPEN_EXISTING = 3
    _FILE_ATTRIBUTE_NORMAL = 0x00000080
    _INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    # A private kernel32 instance, so these signatures cannot affect, or be
    # affected by, other ctypes users of ctypes.windll.kernel32.
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _CreateFileW = _kernel32.CreateFileW
    _CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                             wintypes.DWORD, wintypes.HANDLE]
    _CreateFileW.restype = wintypes.HANDLE
    _CloseHandle = _kernel32.CloseHandle
    _CloseHandle.argtypes = [wintypes.HANDLE]
    _CloseHandle.restype = wintypes.BOOL
    _GetFinalPathNameByHandleW = _kernel32.GetFinalPathNameByHandleW
    _GetFinalPathNameByHandleW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    _GetFinalPathNameByHandleW.restype = wintypes.DWORD
    _GetFileInformationByHandleEx = _kernel32.GetFileInformationByHandleEx
    _GetFileInformationByHandleEx.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    _GetFileInformationByHandleEx.restype = wintypes.BOOL
    _FILE_STANDARD_INFO_CLASS = 1

    class _FileStandardInfo(ctypes.Structure):
        _fields_ = [("AllocationSize", ctypes.c_longlong), ("EndOfFile", ctypes.c_longlong),
                    ("NumberOfLinks", wintypes.DWORD), ("DeletePending", wintypes.BOOLEAN),
                    ("Directory", wintypes.BOOLEAN)]

    def _windows_error(path: str | None) -> OSError:
        """OSError for the calling thread's last Windows error (subclass and errno mapped from winerror)."""
        code = ctypes.get_last_error()
        return OSError(0, ctypes.FormatError(code), path, code)

    def _open_shared_read(path: str) -> int:
        if "\0" in path:
            raise ValueError("embedded null character in path")
        handle = _CreateFileW(path, _GENERIC_READ, _FILE_SHARE_READ_WRITE_DELETE, None, _OPEN_EXISTING,
                              _FILE_ATTRIBUTE_NORMAL, None)
        if handle is None or handle == _INVALID_HANDLE_VALUE:
            raise _windows_error(path)
        try:
            descriptor = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_NOINHERIT)
        except BaseException:
            # Ownership was not transferred: release the native handle here.
            _CloseHandle(handle)
            raise
        # Ownership transferred: os.close(descriptor) now closes the handle.
        return descriptor

    def _final_path_of_descriptor(descriptor: int) -> str:
        """The normalized path of the file an open descriptor refers to (metadata query; no data read)."""
        handle = msvcrt.get_osfhandle(descriptor)   # borrowed; the descriptor keeps ownership
        size = 512
        while True:
            buffer = ctypes.create_unicode_buffer(size)
            length = _GetFinalPathNameByHandleW(handle, buffer, size, 0)   # FILE_NAME_NORMALIZED | VOLUME_NAME_DOS
            if length == 0:
                raise _windows_error(None)
            if length < size:
                return _strip_extended_prefix(buffer.value)
            size = length + 1

    def _delete_pending(descriptor: int) -> bool:
        """Whether the open file has been deleted (metadata query; used only after a path mismatch).

        Since the open allows delete sharing, another application may delete the file while it is open;
        NTFS then reports the handle's path under \\$Extend\\$Deleted.
        """
        information = _FileStandardInfo()
        if not _GetFileInformationByHandleEx(msvcrt.get_osfhandle(descriptor), _FILE_STANDARD_INFO_CLASS,
                                             ctypes.byref(information), ctypes.sizeof(information)):
            raise _windows_error(None)
        return bool(information.DeletePending)


def _strip_extended_prefix(path: str) -> str:
    """Convert ``\\\\?\\C:\\x`` to ``C:\\x`` and ``\\\\?\\UNC\\server\\share`` to ``\\\\server\\share``, as ntpath.realpath does."""
    if path.startswith("\\\\?\\UNC\\"):
        return "\\\\" + path[8:]
    if path.startswith("\\\\?\\"):
        return path[4:]
    return path


def _open_sample_descriptor(path: Path) -> int:
    """Open an existing file read-only for one bounded sample.

    Returns a descriptor the caller owns and must close exactly once with os.close().
    """
    if sys.platform == "win32":
        return _open_shared_read(os.fspath(path))
    return os.open(path, _POSIX_SAMPLE_FLAGS)


class _Sample(NamedTuple):
    """One read of a file. ``blocks`` and ``header`` are evidence only and are not scored.

    ``blocks_missing`` says why ``blocks`` is None for a sample that was read:
    "not_measured" (collection switched off) or "deferred_under_load".
    ``header`` is the file-header label of the first 1,024 sampled bytes and
    ``header_examined`` how many bytes it examined; both are None when header
    collection was off. ``chi`` is the chi-square observation of the sample;
    ``chi_missing`` says why it is None ("not_collected" or
    "deferred_under_load"). No sampled bytes or byte counts are kept.
    """
    entropy: float
    size: int
    mtime_ns: int
    blocks: BlockSample | None = None
    blocks_missing: str | None = None
    header: str | None = None
    header_examined: int | None = None
    chi: ChiSquareSide | None = None
    chi_missing: str | None = None


def _same_state(before: _Sample | None, after: _Sample | None) -> bool:
    """The pre-Step-1 duplicate test: whole-sample entropy, size and mtime only.

    Block measurements are deliberately excluded so that collecting them cannot
    change which notifications become events.
    """
    if before is None or after is None:
        return before is after
    return before[:3] == after[:3]


class _Notifications(FileSystemEventHandler):
    def __init__(self, monitor: "FolderMonitor") -> None:
        self.monitor = monitor

    def on_any_event(self, event) -> None:
        if not event.is_directory and event.event_type in {"created", "modified", "deleted", "moved"}:
            self.monitor._enqueue(event.event_type, event.src_path, getattr(event, "dest_path", ""))


class FolderMonitor:
    """Observe a selected real directory; callbacks execute on a background thread.

    ``start`` takes an initial bounded baseline synchronously. Call it on a
    background thread for very large directories. The monitor only reads files;
    symlinks and paths escaping the selected root are excluded. A missed baseline
    means entropy_before=None, never an assumed zero-entropy original file.
    """

    MAX_BASELINE_FILES = 5000
    MAX_SAMPLE_BYTES = 64 * 1024
    MAX_PENDING_EVENTS = 2048
    DEBOUNCE_SECONDS = 0.06
    # Record 4 KiB block entropy from the same sample (M3B Step 1, evidence only).
    COLLECT_BLOCK_ENTROPY = True
    # Overload criterion for block evidence. When the notification being sampled
    # is older than this, the monitor is backlogged: the sample keeps the original
    # whole-sample entropy calculation, block measurement is skipped, and the
    # event records "deferred_under_load". Healthy delivery is about 0.1 s and
    # observations become Unscored after the 10 s window, so 2 s means "seriously
    # behind" while leaving most of the window. Collection resumes automatically
    # as soon as queued notifications are younger again.
    BLOCK_DEFER_AGE_SECONDS = 2.0
    # Record the file-header signature label of the same sample (M3B Step 1b,
    # evidence only; never scored). On by default since Step 1b-E, after its
    # performance and coverage validation (Step 1b-D and follow-up). It reuses the
    # bytes already read and is independent of block deferral: whenever a sample
    # exists, its header label is recorded.
    COLLECT_FILE_HEADER = True
    # Record operation-correlation evidence (M3B Step 2, evidence only; never
    # scored): the move source reported by the notification, the monitor's cached
    # sample of a move destination, and bounded same-path history. Path strings
    # only: no file I/O. History is chained while consecutive observations are
    # within the correlation window (by default the 10 s evidence window; the
    # Controller sets its engine's window). At most MAX_CORRELATION_PATHS paths are
    # kept: twice the notification queue bound, so a full queue of distinct paths
    # drained within one window is not evicted; removals of in-window records are
    # counted. Reset with the rest of the session state in start().
    COLLECT_OPERATION_CORRELATION = True
    CORRELATION_WINDOW_SECONDS = 10.0
    MAX_CORRELATION_PATHS = 4096
    # Record Pearson chi-square evidence for the same sample (M3B Step 3A,
    # chi-square-v1, evidence only; never scored). Off by default until its
    # implementation and performance evidence are reviewed. It reuses the bytes
    # already read (and the block pass's byte counts when blocks are measured);
    # a stored sample keeps only the statistic and p-values. Under the same
    # overload criterion as block evidence (BLOCK_DEFER_AGE_SECONDS) it is
    # skipped and recorded as "deferred_under_load".
    COLLECT_CHI_SQUARE = False
    capabilities = WATCHDOG_CAPABILITIES

    def __init__(
        self,
        path: Path,
        callback: Callable[[FileEvent], None],
        on_error: Callable[[str], None] | None = None,
    ) -> None:
        self.path = Path(path).absolute()
        self.callback = callback
        self.on_error = on_error or (lambda message: None)
        self._baseline: dict[str, _Sample] = {}
        self._pending: queue.Queue[tuple[str, str, str, float]] = queue.Queue(self.MAX_PENDING_EVENTS)
        self._stop = threading.Event()
        self._observer = None
        self._worker: threading.Thread | None = None
        self._running = False
        self._dropped = 0
        self._block_deferred = 0
        self._chi_deferred = 0
        self._last_lag = 0.0
        self._max_lag = 0.0
        self._baseline_warning_sent = False
        self._lock = threading.RLock()
        self._lifecycle_lock = threading.RLock()
        self._resolved_root: str | None = None
        self.correlation_window_seconds = self.CORRELATION_WINDOW_SECONDS
        self._correlation = CorrelationTracker(self.correlation_window_seconds, self.MAX_CORRELATION_PATHS)

    @property
    def running(self) -> bool:
        return self._running

    @property
    def baseline_count(self) -> int:
        with self._lock:
            return len(self._baseline)

    @property
    def dropped_events(self) -> int:
        return self._dropped

    @property
    def block_deferred_count(self) -> int:
        """Emitted observations whose block evidence was deferred under load (either side)."""
        return self._block_deferred

    @property
    def chi_square_deferred_count(self) -> int:
        """Emitted observations whose chi-square evidence was deferred under load (either side)."""
        return self._chi_deferred

    @property
    def correlation_tracked_paths(self) -> int:
        """Paths currently held in the operation-correlation history (bounded)."""
        return len(self._correlation)

    @property
    def correlation_evicted_count(self) -> int:
        """In-window correlation records removed by the capacity limit (history incomplete)."""
        return self._correlation.evicted

    @property
    def pending_count(self) -> int:
        """Notifications queued but not yet sampled (approximate, thread-safe)."""
        return self._pending.qsize()

    @property
    def last_lag_seconds(self) -> float:
        """Delay between notification and delivery for the latest emitted event."""
        return self._last_lag

    @property
    def max_lag_seconds(self) -> float:
        """Largest notification-to-delivery delay seen by this monitor."""
        return self._max_lag

    def _report(self, message: str) -> None:
        try:
            self.on_error(message)
        except Exception:
            # An observer must survive a GUI callback that has already closed.
            pass

    def _safe_path(self, value: str | Path) -> Path | None:
        candidate = Path(value).absolute()
        try:
            candidate.relative_to(self.path)
            candidate.resolve(strict=False).relative_to(self.path)
        except (ValueError, OSError, RuntimeError):
            return None
        current = candidate
        while current != self.path:
            if current.is_symlink():
                return None
            current = current.parent
        return candidate

    def _chi_side(self, data: bytes, counts: list[int] | None, file_size: int, defer: bool):
        """Chi-square observation of bytes already read: ``(side, missing reason)``. No I/O."""
        if not self.COLLECT_CHI_SQUARE:
            return None, "not_collected"
        if defer:
            return None, "deferred_under_load"
        return measure_counts(counts if counts is not None else byte_counts(data), file_size), None

    def _expected_final_path(self, path: Path) -> str:
        """Where ``path`` must be found by a handle-based check: the resolved root plus the lexical relative part.

        The root is resolved once per monitor (start() already requires a resolved root; this also covers
        direct use and 8.3 short names in the root). Comparison is case-insensitive, as on NTFS.
        """
        return ntpath.normcase(ntpath.join(self._root_for_handle_checks(), *path.relative_to(self.path).parts))

    def _root_for_handle_checks(self) -> str:
        if self._resolved_root is None:
            self._resolved_root = os.fspath(self.path.resolve())
        return self._resolved_root

    def _inside_root(self, final_path: str) -> bool:
        """Whether a normalized handle path lies inside the (resolved) selected folder."""
        root = ntpath.normcase(self._root_for_handle_checks()).rstrip("\\")
        return final_path == root or final_path.startswith(root + "\\")

    def _read_sample(self, path: Path) -> tuple[os.stat_result, bytes] | None:
        """Read the metadata and at most MAX_SAMPLE_BYTES of one regular file, then close it.

        Every successful open is matched by exactly one os.close(), before this method returns, so no
        content calculation runs while the file is open. The file is never written or read twice.
        """
        descriptor = None
        try:
            # Inspect the type before opening: a FIFO can block an ordinary open.
            # On POSIX, O_NONBLOCK also closes the race if a special file replaces it.
            if not stat.S_ISREG(path.lstat().st_mode):
                return None
            descriptor = _open_sample_descriptor(path)
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode):
                return None
            if sys.platform == "win32":
                final_path = ntpath.normcase(_final_path_of_descriptor(descriptor))
                if final_path != self._expected_final_path(path):
                    # The handle does not refer to the file at this path, so nothing is read. A file deleted
                    # or renamed within the folder while open is ordinary activity, treated like a file that
                    # disappeared (no report; a rename produces its own event). A file outside the selected
                    # folder (reached through a symbolic link or junction, or moved out) is reported.
                    if not _delete_pending(descriptor) and not self._inside_root(final_path):
                        self._report(f"Could not sample {path.name}: the opened file is outside the selected "
                                     "folder (redirected by a link or moved out while sampling); it was not read")
                    return None
            return metadata, os.read(descriptor, self.MAX_SAMPLE_BYTES)
        except (FileNotFoundError, IsADirectoryError):
            return None
        except OSError as error:
            self._report(f"Could not sample {path.name}: {error.strerror or type(error).__name__}")
            return None
        finally:
            if descriptor is not None:
                os.close(descriptor)

    def _sample(self, path: Path, *, defer_blocks: bool = False, defer_chi: bool = False) -> _Sample | None:
        candidate = self._safe_path(path)   # absolute, lexically inside the root, no symlinked component
        if candidate is None:
            return None
        read = self._read_sample(candidate)
        if read is None:
            return None
        # The file is closed. Everything below uses only the bytes already read.
        metadata, data = read
        # Header label from the bytes already read (no further I/O), taken
        # whether or not block measurement is deferred below.
        header, examined = classify(data, metadata.st_size) if self.COLLECT_FILE_HEADER else (None, None)
        counts = None
        if not self.COLLECT_BLOCK_ENTROPY:
            whole, blocks, blocks_missing = shannon_entropy(data), None, "not_measured"
        elif defer_blocks:
            # Same 64 KiB sample and original whole-sample calculation; only
            # the extra block measurement is skipped, and that is recorded.
            whole, blocks, blocks_missing = shannon_entropy(data), None, "deferred_under_load"
        else:
            # One pass over the bytes already read (the file is not reread). The
            # whole-sample value is bit-identical to shannon_entropy(data).
            whole, blocks, counts = measure_sample_with_counts(data, metadata.st_size)
            blocks_missing = None
        # Chi-square from the same bytes, reusing the block pass's counts when
        # it ran (no further I/O).
        chi, chi_missing = self._chi_side(data, counts, metadata.st_size, defer_chi)
        return _Sample(whole, metadata.st_size, metadata.st_mtime_ns, blocks, blocks_missing, header, examined,
                       chi, chi_missing)

    def _block_evidence(self, before: _Sample | None, after: _Sample | None, operation: str):
        """Block evidence for one event, or None when collection is switched off."""
        if not self.COLLECT_BLOCK_ENTROPY:
            return None
        return block_evidence(
            before.blocks if before is not None else None,
            after.blocks if after is not None else None,
            operation,
            before_unmeasured=before.blocks_missing if before is not None and before.blocks is None else None,
            after_unmeasured=after.blocks_missing if after is not None and after.blocks is None else None,
        )

    def _header_evidence(self, before: _Sample | None, after: _Sample | None, operation: str):
        """File-header evidence for one event, or None when collection is switched off.

        "Before" is the stored sample of the source path and "after" the current
        sample of the event path; they are not proven to be the same physical file.
        """
        if not self.COLLECT_FILE_HEADER:
            return None
        return header_evidence(
            header_side(before.header, before.header_examined, before.size) if before is not None else None,
            header_side(after.header, after.header_examined, after.size) if after is not None else None,
            operation,
            before_sampled=before is not None,
            after_sampled=after is not None,
        )

    def _chi_evidence(self, before: _Sample | None, after: _Sample | None, operation: str):
        """Chi-square evidence for one event, or None when collection is switched off.

        As with header evidence, "before" is the stored sample of the source path;
        for a move it is never replaced by the destination's cached sample.
        """
        if not self.COLLECT_CHI_SQUARE:
            return None
        return chi_square_evidence(
            before.chi if before is not None else None,
            after.chi if after is not None else None,
            operation,
            before_unmeasured=before.chi_missing if before is not None and before.chi is None else None,
            after_unmeasured=after.chi_missing if after is not None and after.chi is None else None,
        )

    def _remember(self, path: str, sample: _Sample | None) -> None:
        if sample is None:
            return
        warning = False
        with self._lock:
            if path in self._baseline or len(self._baseline) < self.MAX_BASELINE_FILES:
                self._baseline[path] = sample
            elif not self._baseline_warning_sent:
                self._baseline_warning_sent = True
                warning = True
        if warning:
            self._report(f"Baseline limit of {self.MAX_BASELINE_FILES:,} files reached; additional files have no before-entropy baseline.")

    def _build_baseline(self) -> None:
        def walk_error(error: OSError) -> None:
            self._report(f"Baseline directory inaccessible: {error.filename}: {error.strerror}. Coverage is incomplete.")

        for directory, dirs, files in os.walk(self.path, followlinks=False, onerror=walk_error):
            if self._stop.is_set():
                return
            dirs[:] = sorted(d for d in dirs if not (Path(directory) / d).is_symlink())
            for name in sorted(files):
                if self._stop.is_set():
                    return
                path = Path(directory) / name
                self._remember(str(path), self._sample(path))
                if self.baseline_count >= self.MAX_BASELINE_FILES:
                    self._report(f"Baseline limited to {self.MAX_BASELINE_FILES:,} files. Additional activity is still observed with unknown initial entropy.")
                    self._baseline_warning_sent = True
                    return

    def start(self) -> None:
        with self._lifecycle_lock:
            if self._running:
                return
            if not self.path.is_dir():
                raise ValueError("Choose an existing folder to monitor.")
            if self.path.resolve() != self.path or self.path.is_symlink():
                raise ValueError("Choose a real folder, rather than a symbolic link.")
            self._stop.clear()
        with self._lock:
            self._baseline.clear()
        self._baseline_warning_sent = False
        self._dropped = 0
        self._block_deferred = 0
        self._chi_deferred = 0
        self._correlation = CorrelationTracker(self.correlation_window_seconds, self.MAX_CORRELATION_PATHS)
        while not self._pending.empty():
            try:
                self._pending.get_nowait()
            except queue.Empty:
                break
        self._build_baseline()
        with self._lifecycle_lock:
            if self._stop.is_set():
                return
            observer = Observer()
            observer.schedule(_Notifications(self), str(self.path), recursive=True)
            self._observer = observer
            self._worker = threading.Thread(target=self._consume, name="CipherSentry-folder-monitor", daemon=True)
            self._running = True
            try:
                observer.start()
                self._worker.start()
            except Exception:
                self._running = False
                self._stop.set()
                observer.stop()
                if observer.is_alive():
                    observer.join(timeout=2)
                raise

    def stop(self) -> None:
        with self._lifecycle_lock:
            self._stop.set()
            self._running = False
            observer = self._observer
            if observer is not None:
                observer.stop()
                if observer.is_alive() and observer is not threading.current_thread():
                    observer.join(timeout=2)
            worker = self._worker
            if worker is not None and worker.is_alive() and worker is not threading.current_thread():
                worker.join(timeout=2)
            self._observer = None
            self._worker = None

    def _enqueue(self, operation: str, source: str, destination: str = "") -> None:
        if self._stop.is_set():
            return
        try:
            self._pending.put_nowait((operation, source, destination, time.time()))
        except queue.Full:
            self._dropped += 1
            if self._dropped == 1 or self._dropped % 100 == 0:
                self._report(f"Monitor backlog is full; {self._dropped:,} notifications dropped. Coverage is incomplete.")

    def _consume(self) -> None:
        recent: dict[tuple[str, str], float] = {}
        while not self._stop.is_set():
            try:
                operation, source, destination, observed_at = self._pending.get(timeout=0.1)
            except queue.Empty:
                continue
            if operation in {"modified", "created"}:
                # Let a short write finish before sampling its contents. The
                # delay is measured from the notification, not applied per item:
                # a backlog that is already older than the debounce is sampled
                # immediately instead of accumulating 60 ms per queued event.
                remaining = observed_at + self.DEBOUNCE_SECONDS - time.time()
                if remaining > 0 and self._stop.wait(remaining):
                    break
            path = self._safe_path(destination if operation == "moved" else source)
            old_path = self._safe_path(source)
            if path is None or old_path is None:
                continue
            now = time.time()
            key = (str(path), operation)
            with self._lock:
                before = self._baseline.get(str(old_path))
                # Cached sample of a move destination, read before it is replaced
                # below; reported separately, never as the event's before side.
                replaced = self._baseline.get(str(path)) if operation == "moved" else None
            # Overload criterion (see BLOCK_DEFER_AGE_SECONDS): the age of this
            # notification. Only the extra block and chi-square measurements are deferred.
            backlogged = now - observed_at > self.BLOCK_DEFER_AGE_SECONDS
            defer_blocks = self.COLLECT_BLOCK_ENTROPY and backlogged
            defer_chi = self.COLLECT_CHI_SQUARE and backlogged
            after = None if operation == "deleted" else self._sample(path, defer_blocks=defer_blocks,
                                                                      defer_chi=defer_chi)
            if operation == "modified" and _same_state(before, after):
                continue
            if operation == "created" and _same_state(before, after) and key in recent:
                continue
            correlation = None
            if self.COLLECT_OPERATION_CORRELATION:
                correlation = self._correlation.observe(
                    operation, str(path), observed_at,
                    move_source=str(old_path) if operation == "moved" else None,
                    destination_cached=(replaced.entropy, replaced.size) if replaced is not None else None)
            if operation in {"deleted", "moved"}:
                with self._lock:
                    self._baseline.pop(str(old_path), None)
            self._remember(str(path), after)
            recent[key] = now
            if len(recent) > self.MAX_PENDING_EVENTS:
                recent = {k: t for k, t in recent.items() if now - t < 1.0}
            evidence = self._block_evidence(before, after, operation)
            if evidence is not None and "deferred_under_load" in (evidence.before_missing, evidence.after_missing):
                self._block_deferred += 1
            header = self._header_evidence(before, after, operation)
            chi = self._chi_evidence(before, after, operation)
            if chi is not None and "deferred_under_load" in (chi.before_missing, chi.after_missing):
                self._chi_deferred += 1
            event = FileEvent(
                timestamp=observed_at,
                path=str(path),
                operation=operation,
                pid=None,
                process_name="Unattributed folder activity",
                entropy_before=before[0] if before is not None else None,
                entropy_after=after[0] if after is not None else None,
                source="folder",
                attribution="unavailable",
                observed_at=observed_at,
                process_context=None,
                block_entropy=evidence,
                file_header=header,
                operation_correlation=correlation,
                chi_square=chi,
            )
            lag = max(0.0, time.time() - observed_at)
            self._last_lag = lag
            if lag > self._max_lag:
                self._max_lag = lag
            try:
                self.callback(event)
            except Exception as error:
                self._report(f"Event consumer failed: {type(error).__name__}: {error}")
