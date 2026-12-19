"""Internal command capture with a deadline and an enforced stdout byte budget."""
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Mapping, Optional, Sequence


@dataclass
class CommandCapture:
    output: str = ""
    code: Optional[int] = None
    error: Optional[str] = None


def capture_command(args: Sequence[str], timeout: float = 5.0,
                    max_output_bytes: int = 1024 * 1024,
                    env: Optional[Mapping[str, str]] = None) -> CommandCapture:
    """Retain at most max_output_bytes; discard diagnostics and kill on overflow.

    The reader requests only the remaining budget plus one sentinel byte. It
    cannot first accumulate an unlimited result. No shell is used. Raw process
    metadata remains internal and must not be copied into domain observations.
    """
    if timeout <= 0 or max_output_bytes < 1:
        raise ValueError("Command limits must be positive")
    deadline = time.monotonic() + timeout
    try:
        proc = subprocess.Popen(list(args), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env=env)
    except FileNotFoundError:
        return CommandCapture(error="missing")
    except subprocess.TimeoutExpired:
        return CommandCapture(error="timeout")
    except (OSError, UnicodeError):
        return CommandCapture(error="unavailable")
    data = bytearray()
    read_error = []

    def stop():
        try:
            proc.kill()
        except OSError:
            pass

    def read():
        try:
            while True:
                chunk = proc.stdout.read1(min(65536, max_output_bytes - len(data) + 1))
                if not chunk:
                    break
                if len(data) + len(chunk) > max_output_bytes:
                    read_error.append("output-limit")
                    stop()
                    break
                data.extend(chunk)
        except (OSError, ValueError):
            read_error.append("unavailable")
            stop()

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    try:
        proc.wait(timeout=max(0, deadline - time.monotonic()))
        reader.join(timeout=max(0, deadline - time.monotonic()))
        if reader.is_alive():
            return CommandCapture(error="timeout")
        if read_error:
            return CommandCapture(error=read_error[0])
        try:
            text = data.decode("utf-8", errors="strict")
        except UnicodeError:
            return CommandCapture(error="decode")
        return CommandCapture(output=text, code=proc.returncode)
    except subprocess.TimeoutExpired:
        return CommandCapture(error="timeout")
    finally:
        if proc.poll() is None:
            stop()
        try:
            proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass
        # Avoid blocking close on a descendant that has inherited the pipe.
        reader.join(timeout=0.1)
        if not reader.is_alive():
            proc.stdout.close()
