"""PG-39/ADR-117/143 bounded, secret-free live CLI observation helpers."""
import hashlib
import json
import signal
import subprocess
import sys
import time


def status(binary, sock):
    result = subprocess.run(
        [binary, "status", "--socket", sock, "--timeout", "2s", "--json"],
        capture_output=True, timeout=3, check=False)
    if result.returncode != 0:
        raise ValueError()
    value = json.loads(result.stdout)
    state = value.get("state")
    if state not in ("down", "connecting", "abandoning"):
        raise ValueError()
    if value.get("gateOpen") is not False or value.get("controllerConnected") is not False:
        raise ValueError()
    if value.get("abandoning", False) is not (state == "abandoning"):
        raise ValueError()
    return state


def observe(binary, sock, network, key):
    # ADR-047/110: initial value for this stage deadline; no performance claim.
    deadline = time.monotonic() + 20
    seen = False
    worker = subprocess.Popen(
        [binary, "up", "--abandon-pending", "--socket", sock, "--network", network,
         "--preauth-key-file", key, "--timeout", "15s", "--json"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        while worker.poll() is None:
            if time.monotonic() >= deadline:
                raise ValueError()
            seen = status(binary, sock) == "abandoning" or seen
        if worker.returncode != 5 or time.monotonic() >= deadline:
            raise ValueError()
    finally:
        # P1-13: Popen.__exit__ would wait again without a timeout.
        if worker.poll() is None:
            worker.kill()
        worker.wait(timeout=3)
    if status(binary, sock) != "down":
        raise ValueError()
    print(json.dumps({"abandoning_observed": seen, "cleared": True,
                      "enrollment_refused": True}))


def main():
    # The runner stops owned processes with SIGTERM; the finally block of observe
    # must still reap its child.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "operation":
            # Compare bindings without retaining their contents as lab artifacts.
            with open(sys.argv[2], "rb") as pending:
                raw = pending.read(4097)
            if len(raw) > 4096:
                raise ValueError()
            operation = json.loads(raw)["client_op_id"]
            if not isinstance(operation, str) or not operation:
                raise ValueError()
            print(hashlib.sha256(operation.encode()).hexdigest())
        elif len(sys.argv) == 6 and sys.argv[1] == "observe":
            observe(*sys.argv[2:])
        else:
            raise ValueError()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        print("abandon: observation failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
