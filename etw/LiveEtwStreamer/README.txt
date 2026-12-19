CipherSentry LiveEtwStreamer (M5): scoped ETW Write -> JSON Lines collector

Experimental, lab-only. Output is candidate evidence for the audit trail; it is
never scored and never authorizes containment. Contract and limitations:
 docs/ETW_EVIDENCE_INTEGRITY.md

Build (normal terminal; no elevation; keep build output outside the repo):
 dotnet build etw\LiveEtwStreamer\LiveEtwStreamer.csproj -c Release -o <folder outside the repo>

Synthetic self-test (no elevation, no ETW session, no file I/O):
 dotnet LiveEtwStreamer.dll --self-test [--root <absolute folder>]

Live mode (ONLY in an explicitly authorized Administrator terminal, on a
disposable folder, supervised; the program never requests elevation):
 dotnet LiveEtwStreamer.dll --root <absolute folder> [--duration 1-600]
   | python -u -m ciphersentry.etw_live_controller --root <same folder> --data-dir <new folder>

There is no default scope. Drive roots, UNC/device/relative paths, Windows,
Program Files and ProgramData locations are refused. Exit codes: 0 completed
without reported loss; 1 loss, cancelled or failed; 2 configuration or
privilege refusal (nothing written to stdout).

Stream schema 2: session_start, Write records with session_id and seq, and a
session_end trailer with queue drops and TraceEventSession.EventsLost (null
when unavailable; never invented). Python validates and reconciles it.

Caveats: the ETW event PID is not independently verified writer identity;
 FileKey can be ambiguous; not all writes carry filenames; queueing changes
 observed timing; live event-loss behaviour still needs authorized
 validation; not a production-grade ransomware detector.
