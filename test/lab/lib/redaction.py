"""AB-21: read only the private fixture tree owned by redaction.sh."""

import base64
import binascii
import ipaddress
import json
from pathlib import Path
import re
import sys


def require(ok, reason):
    if not ok:
        sys.exit(reason)


def read_key(path, size=32):
    data = path.read_bytes()
    require(len(data) == size, "wrong key file size")
    return data


def snapshot(root):
    # internal/agent/keys/records.go: ZHKEY v1, role, reserved byte, private material.
    records = {"machine": (1, 72), "node": (2, 88), "disco": (3, 72)}
    keys = {}
    for member in ("a", "b"):
        state = root / f"state-{member}"
        expected = {f"{name}.key" for name in records} | {"install-state.hmac.key"}
        require({p.name for p in state.glob("*.key")} == expected, "unexpected agent key inventory")
        require(not any((state / name).exists() for name in ("keys.next", "keys.commit")), "unfinished rotation")
        keys[f"{member}-hmac"] = read_key(state / "install-state.hmac.key")
        for name, (role, size) in records.items():
            record = read_key(state / f"{name}.key", size)
            require(record[:8] == b"ZHKEY\x01" + bytes([role, 0]), "wrong key header")
            keys[f"{member}-{name}-record"] = record
            keys[f"{member}-{name}"] = record[8:40]
            if name == "machine":
                # Go's Ed25519 private key contains both the seed and the public half.
                keys[f"{member}-machine-private"] = record[8:]

    # internal/relay/identity and internal/controller/relaykey persist raw seeds.
    identity = root / "relay-id"
    require(list(identity.glob("*.key")) == [identity / "identity.key"], "unexpected relay key inventory")
    keys["relay-identity"] = read_key(identity / "identity.key")
    signers = sorted((root / "relay-keys").glob("*.key"))
    require(signers, "missing relay signing key")
    for i, path in enumerate(signers):
        require(re.fullmatch(r"[0-9a-f]{16}\.key", path.name), "wrong signing key filename")
        keys[f"relay-signing-{i}"] = read_key(path)
    return keys


def inventory(root):
    before, keys = snapshot(root / "before"), snapshot(root)
    for name in ("a-node", "a-disco"):
        require(before[name] != keys[name], "A did not rotate both private keys")
    for name in ("a-machine", "b-machine", "b-node", "b-disco", "relay-identity"):
        require(before[name] == keys[name], "unexpected identity change")
    keys.update({"old-" + k: v for k, v in before.items() if keys.get(k) != v})
    keys["pepper"] = read_key(root / "pepper.key")
    for name in ("a", "b", "refused"):
        wire = (root / f"{name}.preauth").read_bytes().rstrip(b"\n")
        raw = base64.urlsafe_b64decode(wire[5:] + b"=")
        require(len(raw) == 32 and wire == b"zhpa_" + base64.urlsafe_b64encode(raw).rstrip(b"="),
                "invalid pre-auth credential")
        keys[f"{name}-preauth"] = raw
        keys[f"{name}-wire"] = wire
    # Eight agent secrets, two replacements, relay identity, signer, pepper and three credentials.
    require(len({v for v in keys.values() if len(v) == 32}) >= 16, "incomplete secret inventory")
    for role in ("controller", "relay"):
        pem = (root / f"{role}.key").read_bytes()
        keys[f"{role}-pem"] = pem
        keys[f"{role}-der"] = base64.b64decode(b"".join(pem.splitlines()[1:-1]), validate=True)
    keys["ping-payload"] = b"ZHLAB-CANARY0001"
    return keys


def encodings(value):
    lower = value.hex().encode()
    yield "raw", value
    yield "hex", lower
    yield "HEX", lower.upper()
    for name, encode in (("base64", base64.b64encode), ("base64url", base64.urlsafe_b64encode)):
        text = encode(value)
        yield name, text
        yield name + "-unpadded", text.rstrip(b"=")


def matches(data, patterns):
    return {pattern for pattern in patterns if pattern in data}


def self_check(log, keys, patterns):
    # Plant independently of encodings(). The unissued credential needs exactly one '='.
    raw, url = keys["refused-preauth"], keys["refused-wire"][5:]
    std = url.replace(b"-", b"+").replace(b"_", b"/")
    lower = binascii.hexlify(raw)
    planted = {raw, lower, lower.upper(), std, std + b"=", url, url + b"="}
    copy = log.read_bytes() + b"\n" + b"\n".join(planted)
    found = matches(copy, patterns) & planted
    require(len(found) == 7, "missed a planted encoding")
    print(log.name + ".copy: " + ", ".join(sorted(patterns[p] for p in found)))


def reject(hits):
    if hits:
        print(", ".join(sorted(hits)))
        sys.exit(1)


def check_metadata(files):
    private = {}
    for member in ("a", "b"):
        status = json.loads(files[f"status-{member}-initial.json"])
        for key in ("nodeID", "networkID"):
            value = status[key].lower().encode()
            private[value] = private[value.replace(b"-", b"")] = key
        for addr in status["addresses"]:
            ip = ipaddress.ip_interface(addr).ip
            private[ip.compressed.encode()] = private[ip.exploded.encode()] = "overlay"

    hits = set()
    ipv4 = re.compile(rb"(?:\d{1,3}\.){3}\d{1,3}")
    for name, data in files.items():
        if name.endswith((".log", ".metrics")):
            if ipv4.search(data) or re.search(rb"\[[0-9a-f:]+(?:%[\w-]+)?\]:\d+", data, re.I):
                hits.add(f"address {name}")
            if re.search(rb"[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}", data, re.I):
                hits.add(f"identifier {name}")
        elif name.startswith("netcheck-"):
            # Each STUN request leaves on that member's service link (ADR-191).
            own = b"198.18.1.2" if name.startswith("netcheck-a-") else b"198.18.2.2"
            if set(ipv4.findall(data)) - {own}:
                hits.add(f"foreign endpoint {name}")
        else:
            # Status includes the authorized peers' IDs and overlay addresses.
            if name.startswith("status-") and re.search(rb"(?:10\.77|198\.18)\.", data):
                hits.add(f"underlay {name}")
            continue
        hits.update(f"{private[p]} {name}" for p in matches(data.lower(), private))
    reject(hits)


def scan(directory, patterns):
    files = {p.name: p.read_bytes() for p in directory.iterdir() if p.name != "result.txt"}
    # A raw leak can itself make a JSON response unreadable.
    reject({f"{patterns[p]} {name}" for name, data in files.items() for p in matches(data, patterns)})
    check_metadata(files)
    for name in ("controller", "zedhubd-a", "zedhubd-b", "relay-initial", "relay-restarted"):
        require(files[f"{name}.log"], "empty process log")
    require(b"zedhub_agent_gate_open 0\n" in files["agent-a-refused.metrics"], "missing idle agent metrics")
    require(re.search(rb'zedhub_controller_challenges_total\{outcome="failure"\} [1-9]',
                      files["controller-refused.metrics"]), "missing refusal metric")
    for phase in ("relay", "direct", "restarted"):
        path = "direct" if phase == "direct" else "relay"
        for member in ("a", "b"):
            tag = f"{member}-{phase}"
            peers = json.loads(files[f"status-{tag}.json"])["peers"]
            require([p["path"] for p in peers] == [path], "wrong peer path")
            require(json.loads(files[f"netcheck-{tag}.json"])["relays"], "empty netcheck")
            require(b"zedhub_agent_gate_open 1\n" in files[f"agent-{tag}.metrics"], "missing agent metrics")
        require(b"zedhub_controller_streams_active 2\n" in files[f"controller-{phase}.metrics"], "missing control streams")
        require(b"zedhub_relay_forwarded_bytes_total{" in files[f"relay-{phase}.metrics"], "missing relay metrics")
    print(f"files={len(files)} patterns={len(patterns)} node and disco keys rotated, no hits")


def main(root):
    keys = inventory(root)
    patterns = {p: f"{kind}/{encoding}" for kind, value in keys.items() for encoding, p in encodings(value)}
    directory = root / "captures"
    if sys.argv[2:] == ["--self-check"]:
        self_check(directory / "zedhubd-a.log", keys, patterns)
    else:
        scan(directory, patterns)


if __name__ == "__main__":
    try:
        main(Path(sys.argv[1]))
    except (OSError, KeyError, ValueError, TypeError, IndexError):
        sys.exit("unreadable or malformed redaction input")
