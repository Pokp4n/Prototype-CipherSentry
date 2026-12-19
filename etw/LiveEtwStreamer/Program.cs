using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;

// CipherSentry M5 - experimental ETW -> Python JSON Lines producer (stream schema 2).
// Read-only. Streams only named Write events inside ONE explicitly configured root.
// STDOUT: ONLY schema-2 JSON Lines (session_start, Write, session_end).
// STDERR: all diagnostics. Does NOT score ransomware or control/terminate processes.
// Each reported ETW PID is UNVERIFIED evidence, never action authorization.
//
// Usage:
//   LiveEtwStreamer --self-test [--root <absolute folder>]
//       Synthetic records only: starts NO ETW session and performs NO file I/O.
//   LiveEtwStreamer --root <existing absolute folder> [--duration <1-600 seconds>]
//       Live kernel FileIO capture. Requires an explicitly authorized
//       Administrator terminal; this program never requests elevation.

const string SessionName = "CipherSentry-LiveEtwStreamer";
const string CollectorVersion = "m5.1";
const int SchemaVersion = 2;
const int DefaultDurationSeconds = 45;
const int MaxDurationSeconds = 600;
const int MaxRootLength = 1024;
const int FlushEveryMilliseconds = 250;
const int ChannelCapacity = 8192;
const int MaxKnownNames = 65536;
const string SelfTestRoot = @"C:\CipherSentry-SelfTest";

Console.OutputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

static string Utc(DateTime value) =>
    value.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);

static int Fail(string message)
{
    Console.Error.WriteLine(message);
    Console.Error.WriteLine("Usage: LiveEtwStreamer --self-test [--root <absolute folder>]");
    Console.Error.WriteLine("       LiveEtwStreamer --root <existing absolute folder> [--duration <1-600>]");
    return 2;
}

static string JsonStart(string sessionId, string mode, string root, int durationSeconds, DateTime started) =>
    JsonSerializer.Serialize(new
    {
        schema = SchemaVersion,
        kind = "session_start",
        session_id = sessionId,
        collector = "LiveEtwStreamer",
        collector_version = CollectorVersion,
        mode,
        root,
        duration_seconds = durationSeconds,
        operations = new[] { "Write" },
        started_utc = Utc(started),
    });

static string JsonWrite(string sessionId, long seq, DateTime eventTime, DateTime callbackTime, int pid,
    ulong fileKey, ulong fileObject, int ioSize, string? filename, bool priorMapping) =>
    JsonSerializer.Serialize(new
    {
        schema = SchemaVersion,
        kind = "Write",
        session_id = sessionId,
        seq,
        event_time_utc = Utc(eventTime),
        callback_time_utc = Utc(callbackTime),
        reported_pid = pid,
        file_key = $"0x{fileKey:X16}",
        file_object = $"0x{fileObject:X16}",
        io_size = ioSize,
        filename,
        details = priorMapping ? "reader-prior-key-candidate" : "no-reader-prior-key-candidate",
    });

static string JsonEnd(string sessionId, string status, long lastWriteSeq, long writesEmitted,
    long queueDropped, long totalWrites, long unnamedWrites, long outOfScopeWrites,
    int? eventsLost, string eventsLostSource, long nameCacheResets, string? failure, DateTime ended) =>
    JsonSerializer.Serialize(new
    {
        schema = SchemaVersion,
        kind = "session_end",
        session_id = sessionId,
        status,
        last_write_seq = lastWriteSeq,
        writes_emitted = writesEmitted,
        queue_dropped = queueDropped,
        total_write_callbacks = totalWrites,
        unnamed_write_callbacks = unnamedWrites,
        out_of_scope_write_callbacks = outOfScopeWrites,
        events_lost = eventsLost,
        events_lost_source = eventsLostSource,
        name_cache_resets = nameCacheResets,
        failure,
        ended_utc = Utc(ended),
    });

static bool IsInside(string path, string root)
{
    string relative = Path.GetRelativePath(root, path);
    return relative != ".." &&
           !relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal) &&
           !Path.IsPathRooted(relative);
}

static bool IsNamedFileInsideRoot(string? filename, string root)
{
    if (string.IsNullOrWhiteSpace(filename) || !Path.IsPathFullyQualified(filename))
        return false;
    try
    {
        string full = Path.GetFullPath(filename);
        return Path.GetRelativePath(root, full) != "." && IsInside(full, root);
    }
    catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
    {
        return false;
    }
}

// Validate the single approved monitoring root BEFORE any ETW session exists.
// Refuses relative, UNC/device, drive-root and Windows/program-directory scopes
// (broad or system monitoring requires a separate scope review).
static string? ValidateRoot(string? value, bool requireExisting, out string error)
{
    error = "";
    if (string.IsNullOrWhiteSpace(value) || value.Length > MaxRootLength || value.Contains('\0'))
    {
        error = "The monitoring root must be a non-empty path of at most 1024 characters.";
        return null;
    }
    if (value.StartsWith(@"\\", StringComparison.Ordinal) || !Path.IsPathFullyQualified(value))
    {
        error = "The monitoring root must be a fully qualified local path (no relative, UNC or device paths).";
        return null;
    }
    string full;
    try
    {
        full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(value));
    }
    catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
    {
        error = "The monitoring root is not a valid path.";
        return null;
    }
    string? driveRoot = Path.GetPathRoot(full);
    if (driveRoot is null || string.Equals(Path.TrimEndingDirectorySeparator(driveRoot), full, StringComparison.OrdinalIgnoreCase))
    {
        error = "Refusing a drive root: choose a dedicated folder.";
        return null;
    }
    foreach (var special in new[] { Environment.SpecialFolder.Windows, Environment.SpecialFolder.ProgramFiles,
                                    Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.CommonApplicationData })
    {
        string location = Environment.GetFolderPath(special);
        if (string.IsNullOrEmpty(location))
            continue;
        location = Path.TrimEndingDirectorySeparator(Path.GetFullPath(location));
        bool sameOrInside = string.Equals(full, location, StringComparison.OrdinalIgnoreCase) ||
                            IsInside(full.ToUpperInvariant(), location.ToUpperInvariant());
        bool contains = IsInside(location.ToUpperInvariant(), full.ToUpperInvariant());
        if (sameOrInside || contains)
        {
            error = "Refusing a Windows, program or shared system data location as the monitoring root.";
            return null;
        }
    }
    if (requireExisting)
    {
        var info = new DirectoryInfo(full);
        if (!info.Exists)
        {
            error = "The monitoring root must be an existing directory.";
            return null;
        }
        if (info.Attributes.HasFlag(FileAttributes.ReparsePoint))
        {
            error = "Refusing a symbolic link or junction as the monitoring root.";
            return null;
        }
    }
    return full;
}

// ---- Argument parsing (fail closed on anything unexpected) ----
string? rootArgument = null;
int durationSeconds = DefaultDurationSeconds;
bool durationGiven = false;
bool selfTest = false;
for (int i = 0; i < args.Length; i++)
{
    switch (args[i])
    {
        case "--self-test":
            if (selfTest)
                return Fail("--self-test was given twice.");
            selfTest = true;
            break;
        case "--root":
            if (rootArgument is not null || i + 1 >= args.Length)
                return Fail("--root requires exactly one folder argument.");
            rootArgument = args[++i];
            break;
        case "--duration":
            if (durationGiven || i + 1 >= args.Length ||
                !int.TryParse(args[++i], NumberStyles.None, CultureInfo.InvariantCulture, out durationSeconds) ||
                durationSeconds < 1 || durationSeconds > MaxDurationSeconds)
                return Fail($"--duration must be a whole number of seconds from 1 to {MaxDurationSeconds}.");
            durationGiven = true;
            break;
        default:
            return Fail("Unknown argument.");
    }
}

// ---- Synthetic self-test: NO ETW session, NO file I/O ----
if (selfTest)
{
    if (durationGiven)
        return Fail("--duration does not apply to --self-test.");
    string selfRoot = SelfTestRoot;
    if (rootArgument is not null)
    {
        string? validated = ValidateRoot(rootArgument, requireExisting: false, out string rootError);
        if (validated is null)
            return Fail(rootError);
        selfRoot = validated;
    }
    Console.Error.WriteLine("SELF-TEST ONLY - emitting synthetic JSONL, not real ETW data.");
    string id = RandomNumberGenerator.GetHexString(32, lowercase: true);
    var now = DateTime.UtcNow;
    string fake = Path.Combine(selfRoot, "synthetic-selftest", "etw-writer-test.txt");
    Console.Out.WriteLine(JsonStart(id, "self_test", selfRoot, 0, now.AddMilliseconds(-250)));
    Console.Out.WriteLine(JsonWrite(id, 1, now.AddMilliseconds(-200), now, 22208, 1, 2, 25, fake, priorMapping: true));
    Console.Out.WriteLine(JsonWrite(id, 2, now.AddMilliseconds(-180), now, 4, 1, 2, 4096, fake, priorMapping: true));
    Console.Out.WriteLine(JsonEnd(id, "completed", 2, 2, 0, 2, 0, 0, null, "not_applicable_self_test", 0, null, now));
    await Console.Out.FlushAsync();
    return 0;
}

// ---- Live mode: validate configuration BEFORE touching ETW ----
if (rootArgument is null)
    return Fail("Live mode requires --root <existing absolute folder>. No default scope is used.");
string? root = ValidateRoot(rootArgument, requireExisting: true, out string liveRootError);
if (root is null)
    return Fail(liveRootError);
if (!OperatingSystem.IsWindows() || TraceEventSession.IsElevated() != true)
    return Fail("Live ETW mode requires an explicitly authorized Administrator terminal on Windows. " +
                "No ETW session was started and elevation is never requested by this program.");
if (TraceEventSession.GetActiveSessionNames().Any(name =>
    string.Equals(name, SessionName, StringComparison.OrdinalIgnoreCase)))
    return Fail($"ETW session '{SessionName}' is already running. Not replacing or stopping it.");

// This bounded queue protects TraceEvent callbacks from blocking on Python stdout.
// A full queue is reported as stream loss (sequence gap + trailer count);
// records are never silently overwritten.
var channel = Channel.CreateBounded<string>(new BoundedChannelOptions(ChannelCapacity)
{
    SingleReader = true,
    SingleWriter = true,
    FullMode = BoundedChannelFullMode.Wait,
});

string sessionId = RandomNumberGenerator.GetHexString(32, lowercase: true);
long totalWrites = 0;
long unnamedWrites = 0;
long outOfScopeWrites = 0;
long lastWriteSeq = 0;
long queuedWrites = 0;
long queueDropped = 0;
long readerPriorCandidates = 0;
long nameEvents = 0;
long createNameEvents = 0;
long rundownNameEvents = 0;
long nameCacheResets = 0;
long flushRequests = 0;
var knownNames = new Dictionary<ulong, (DateTime timestamp, string name)>();
bool startEmitted = false;

var stopLock = new object();
bool stopRequested = false;
bool cancelled = false;
int? eventsLost = null;
string eventsLostSource = "unavailable";

void RememberName(ulong key, DateTime timestamp, string? name)
{
    if (string.IsNullOrWhiteSpace(name))
        return;
    if (knownNames.Count >= MaxKnownNames && !knownNames.ContainsKey(key))
    {
        knownNames.Clear(); // Bounded memory; later writes report no prior mapping.
        nameCacheResets++;
    }
    knownNames[key] = (timestamp, name);
}

// Read the documented real-time loss counter BEFORE the session is stopped.
void StopSession(TraceEventSession session, bool byCancel)
{
    lock (stopLock)
    {
        if (stopRequested)
            return;
        stopRequested = true;
        cancelled = byCancel;
        try
        {
            eventsLost = session.EventsLost;
            eventsLostSource = "TraceEventSession.EventsLost";
        }
        catch (Exception)
        {
            eventsLost = null;
            eventsLostSource = "unavailable";
        }
        session.Dispose(); // Stops only this program's own named session.
    }
}

// Any stdout exception is surfaced at the end of the session.
var sender = Task.Run(async () =>
{
    await foreach (string line in channel.Reader.ReadAllAsync())
    {
        await Console.Out.WriteLineAsync(line);
        await Console.Out.FlushAsync();
    }
});

Exception? sessionFailure = null;
bool endedUnexpectedly = false;
try
{
    using var session = new TraceEventSession(SessionName);
    using var stopTimer = new CancellationTokenSource();

    // Important: TraceEvent kernel provider must be enabled BEFORE source callbacks.
    session.EnableKernelProvider(
        KernelTraceEventParser.Keywords.Process |
        KernelTraceEventParser.Keywords.DiskFileIO |
        KernelTraceEventParser.Keywords.FileIO |
        KernelTraceEventParser.Keywords.FileIOInit);

    session.Source.Kernel.FileIOName += data =>
    {
        nameEvents++;
        RememberName(data.FileKey, data.TimeStamp, data.FileName);
    };
    session.Source.Kernel.FileIOFileCreate += data =>
    {
        createNameEvents++;
        RememberName(data.FileKey, data.TimeStamp, data.FileName);
    };
    session.Source.Kernel.FileIOFileRundown += _ => rundownNameEvents++;
    session.Source.Kernel.FileIOWrite += data =>
    {
        totalWrites++;
        string? filename = string.IsNullOrWhiteSpace(data.FileName) ? null : data.FileName;
        if (filename is null)
        {
            unnamedWrites++; // Cannot be scoped; counted, never streamed.
            return;
        }
        if (!IsNamedFileInsideRoot(filename, root))
        {
            outOfScopeWrites++; // Do not stream system-wide private file paths.
            return;
        }
        long seq = ++lastWriteSeq;
        bool hasPrior = knownNames.TryGetValue(data.FileKey, out var mapping) &&
                        mapping.timestamp <= data.TimeStamp;
        if (hasPrior)
            readerPriorCandidates++;

        // Reported PID and FileKey correlation are *observations*, not independently
        // verified identities or sufficient grounds for stopping an application.
        string line = JsonWrite(sessionId, seq, data.TimeStamp, DateTime.UtcNow, data.ProcessID,
            data.FileKey, data.FileObject, data.IoSize, filename, hasPrior);
        if (channel.Writer.TryWrite(line))
            queuedWrites++;
        else
            queueDropped++;
    };

    Console.CancelKeyPress += (_, e) =>
    {
        e.Cancel = true;
        StopSession(session, byCancel: true);
    };

    // The start record is queued before Process(), so it precedes every Write.
    if (!channel.Writer.TryWrite(JsonStart(sessionId, "live", root, durationSeconds, DateTime.UtcNow)))
        throw new InvalidOperationException("Could not queue the session start record.");
    startEmitted = true;

    Console.Error.WriteLine("=== CipherSentry LIVE ETW JSONL streamer (read-only, schema 2) ===");
    Console.Error.WriteLine($"Session id: {sessionId}");
    Console.Error.WriteLine($"Scoped folder: {root}");
    Console.Error.WriteLine($"Duration: {durationSeconds}s; periodic flush: {FlushEveryMilliseconds}ms");
    Console.Error.WriteLine("STDOUT is reserved for JSONL. Run only harmless, project-owned writers now.");
    Console.Error.WriteLine("Listening for events ...");

    var stopper = Task.Run(async () =>
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(durationSeconds), stopTimer.Token);
            StopSession(session, byCancel: false);
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
    });
    var flusher = Task.Run(async () =>
    {
        try
        {
            while (!stopTimer.IsCancellationRequested)
            {
                await Task.Delay(FlushEveryMilliseconds, stopTimer.Token);
                session.Flush();
                Interlocked.Increment(ref flushRequests);
            }
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Periodic ETW flushing stopped: {ex.GetType().Name}");
        }
    });

    try
    {
        session.Source.Process();
    }
    finally
    {
        lock (stopLock)
        {
            // Processing ended without this program stopping the session.
            endedUnexpectedly = !stopRequested;
        }
        stopTimer.Cancel();
    }
    await Task.WhenAll(stopper, flusher);
}
catch (Exception ex)
{
    sessionFailure = ex;
    Console.Error.WriteLine($"ETW streaming failed: {ex.GetType().Name}");
}
finally
{
    channel.Writer.TryComplete();
}

try
{
    await sender;
}
catch (Exception ex)
{
    sessionFailure ??= ex;
    Console.Error.WriteLine($"Python pipeline/stdout failed: {ex.GetType().Name}");
}

string status = sessionFailure is not null || endedUnexpectedly ? "failed" : cancelled ? "cancelled" : "completed";
string? failure = sessionFailure is not null ? sessionFailure.GetType().Name
                 : endedUnexpectedly ? "ETW processing ended before the configured duration" : null;

// The trailer is written only after every queued record, so it is always last.
if (startEmitted)
{
    try
    {
        await Console.Out.WriteLineAsync(JsonEnd(sessionId, status, lastWriteSeq, queuedWrites, queueDropped,
            totalWrites, unnamedWrites, outOfScopeWrites, eventsLost, eventsLostSource, nameCacheResets,
            failure, DateTime.UtcNow));
        await Console.Out.FlushAsync();
    }
    catch (Exception ex)
    {
        status = "failed";
        Console.Error.WriteLine($"Could not write the session end record: {ex.GetType().Name}");
    }
}

Console.Error.WriteLine("\n=== C# Live ETW Streamer Summary ===");
Console.Error.WriteLine($"Session status: {status}");
Console.Error.WriteLine($"All observed system Write callbacks: {totalWrites}");
Console.Error.WriteLine($"Unnamed (unscopable) Write callbacks: {unnamedWrites}");
Console.Error.WriteLine($"Named Write callbacks outside scope: {outOfScopeWrites}");
Console.Error.WriteLine($"Named Write callbacks inside scope: {lastWriteSeq}");
Console.Error.WriteLine($"JSONL records queued: {queuedWrites}");
Console.Error.WriteLine($"Stream queue records dropped: {queueDropped}");
Console.Error.WriteLine($"Kernel session events lost: {(eventsLost?.ToString(CultureInfo.InvariantCulture) ?? "unavailable")} ({eventsLostSource})");
Console.Error.WriteLine($"Reader-prior FileKey candidates inside scope: {readerPriorCandidates}");
Console.Error.WriteLine($"FileIOName: {nameEvents}; FileCreateName: {createNameEvents}; FileRundown: {rundownNameEvents}; name cache resets: {nameCacheResets}");
Console.Error.WriteLine($"Periodic flush calls completed: {flushRequests}");
Console.Error.WriteLine("No risk scoring; no process containment; event PID attribution remains UNVERIFIED.");
return status == "completed" && queueDropped == 0 && (eventsLost ?? 0) == 0 ? 0 : 1;
