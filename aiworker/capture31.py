"""Stage31: bounded, non-interactive command capture, before transport truncation.
Only trusted local executor calls this module. No shell inference or replay."""
import hashlib, os, queue, signal, subprocess, threading, time
from pathlib import Path
from . import core, winjob

DEFAULT_LIMIT = 64 * 1024 * 1024
DEFAULT_TIMEOUT = 300

def capture(log, marker, argv, *, max_bytes=DEFAULT_LIMIT, timeout=DEFAULT_TIMEOUT, cancel_requested=None):
    log, marker = Path(log), Path(marker)
    if log.parent != marker.parent or not argv or not 1 <= max_bytes <= DEFAULT_LIMIT or not 0 < timeout <= 1800:
        raise ValueError("invalid capture parameters")
    if marker.exists() or log.is_symlink() or marker.is_symlink() or log.stat().st_size:
        raise ValueError("capture already started or unsafe path; no replay")
    # An exclusive durable admission marker prevents a second launch even after a crash.
    claim = log.with_name(log.name + ".capture-started")
    with claim.open("xb") as f:
        f.write(b"stage31\n"); f.flush(); os.fsync(f.fileno())
    cancel_requested = cancel_requested or (lambda: False)
    p = None
    closer = None
    reader = None
    stopped = threading.Event()
    messages = queue.Queue(maxsize=8)
    digest = hashlib.sha256()
    count = 0
    code = 125
    child_code = None
    reason = "capture_failed"
    deadline = time.monotonic() + timeout

    def put(kind, value):
        while not stopped.is_set():
            try:
                messages.put((kind, value), timeout=.1)
                return
            except queue.Full:
                pass

    def pump():
        try:
            while not stopped.is_set():
                data = p.stdout.read1(65536)
                if not data:
                    put("eof", None)
                    return
                put("data", data)
        except Exception:
            put("error", None)

    def terminate():
        if p is None:
            return
        if os.name == "nt":
            if closer is not None:
                closer()
            elif p.poll() is None:
                p.kill()
        else:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

    with log.open("ab", buffering=0) as out:
        try:
            if cancel_requested():
                code, reason = 130, "cancelled"
            else:
                p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, start_new_session=os.name != "nt")
                if os.name == "nt":
                    closer = winjob.attach(p)
                    if closer is None:
                        raise OSError("Windows job attachment unavailable")
                reader = threading.Thread(target=pump, daemon=True)
                reader.start()
                while True:
                    if cancel_requested():
                        code, reason = 130, "cancelled"
                        break
                    left = deadline - time.monotonic()
                    if left <= 0:
                        code, reason = 124, "timeout"
                        break
                    try:
                        kind, value = messages.get(timeout=min(left, .2))
                    except queue.Empty:
                        continue
                    if kind == "error":
                        break
                    if kind == "eof":
                        while True:
                            if cancel_requested():
                                code, reason = 130, "cancelled"
                                break
                            left = deadline - time.monotonic()
                            if left <= 0:
                                code, reason = 124, "timeout"
                                break
                            try:
                                child_code = p.wait(timeout=min(left,.2))
                                code, reason = child_code, "complete"
                                break
                            except subprocess.TimeoutExpired:
                                pass
                        break
                    room = max_bytes - count
                    part = value[:room]
                    if part:
                        n = out.write(part)
                        if n != len(part):
                            raise OSError("short write")
                        digest.update(part); count += n
                    if len(value) > room:
                        code, reason = 125, "output_limit"
                        break
        except OSError:
            if p is None:
                code, reason = 127, "launch_failed"
        finally:
            stopped.set()
            if p is not None:
                # Windows job closes even on success; this route is for bounded jobs, not persistent services.
                if reason != "complete" or os.name == "nt":
                    try: terminate()
                    except OSError: pass
                try: child_code = p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    code, reason = 125, "termination_unconfirmed"
                if reader is not None:
                    reader.join(timeout=1)
                if reader is None or not reader.is_alive():
                    p.stdout.close()
            if reason != "complete":
                note = ("\nERROR CG_CAPTURE_INCOMPLETE: " + reason + "; captured bytes=" + str(count) + "\n").encode()
                if out.write(note) != len(note):
                    raise OSError("short diagnostic write")
                digest.update(note)
            out.flush(); os.fsync(out.fileno())
    result = {"done": True, "exit_code": code, "child_exit_code": child_code,
              "capture_complete": reason == "complete", "reason": reason,
              "captured_bytes": count, "log_sha256": digest.hexdigest()}
    core.atomic(marker, result)
    return result
