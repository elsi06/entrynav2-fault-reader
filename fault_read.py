#!/usr/bin/env python3
"""EntryNav2 Store — Fault Reader: read-only DTC (fault memory) reader.

Standalone, no external dependencies. Connects to the vehicle gateway (ZGW)
over BMW ENET/HSFZ on the diagnostic data port and reads stored DTCs with
UDS ReadDTCInformation (SID 0x19, sub-function reportDTCByStatusMask 0x02).

READ-ONLY BY DESIGN. It never sends ClearDiagnosticInformation (0x14),
SecurityAccess (0x27), session control that unlocks writes, or any routine.
Use it to prove the HU -> ZGW tester path before building anything that writes.

Status today (see repo README / EntryEvo research notes):
  - Transport + UDS logic are ported from the working Bimmercode external
    tester, which talks to the ZGW as a laptop over its own ENET connector.
  - Running this ON the head unit still depends on two unproven things:
      1. The HU's own iptables OUTPUT policy (default DROP on untagged vbr0,
         only DHCP out) must allow outbound TCP to the ZGW. Needs a rule / root.
      2. The ZGW must accept the HU's internal source address as a tester.
    Test in the EntryEvo emulator first. A SYN-ACK from <host>:6801 plus a
    0x59 positive response means the path is open.

Usage:
  python3 fault_read.py --host 169.254.76.130            # read DTCs from ZGW (0x10)
  python3 fault_read.py --host 169.254.76.130 --ecu 0x12 # read DTCs from DME
  python3 fault_read.py --host 169.254.76.130 --scan     # sweep common ECU addresses
  python3 fault_read.py --host 169.254.76.130 --mask 0xFF # status mask (default 0xFF)
  python3 fault_read.py --host 169.254.76.130 --json      # machine-readable output
"""

import argparse
import json
import socket
import struct
import sys
import time

HSFZ_PORT = 6801
TESTER_ADDR = 0xF4
ZGW_ADDR = 0x10
DEFAULT_HOST = "169.254.76.130"

# UDS ReadDTCInformation sub-functions (SID 0x19)
RDTCI_BY_STATUS_MASK = 0x02  # reportDTCByStatusMask

NRC_NAMES = {
    0x10: "General Reject", 0x11: "Service Not Supported",
    0x12: "Sub-Function Not Supported", 0x13: "Incorrect Message Length",
    0x21: "Busy - Repeat Request", 0x22: "Conditions Not Correct",
    0x24: "Request Sequence Error", 0x25: "No Response From Sub-Net",
    0x31: "Request Out Of Range", 0x33: "Security Access Denied",
    0x35: "Invalid Key", 0x36: "Exceeded Attempts",
    0x37: "Required Time Delay Not Expired", 0x78: "Response Pending",
    0x92: "Voltage Too High", 0x93: "Voltage Too Low",
}

# Abbreviated ECU address -> name map (subset, for readable output).
ECU_NAMES = {
    0x10: "ZGW", 0x12: "DME", 0x14: "CAS", 0x18: "EGS", 0x20: "DSC",
    0x40: "CAS", 0x44: "IHKA", 0x50: "BDC", 0x60: "KOMBI", 0x63: "HU",
    0x70: "PDC", 0x78: "IHKA", 0x7A: "ACSM", 0xA0: "HKL", 0xC0: "DME",
    0xD0: "ICM", 0xE0: "GWS",
}

# ISO 14229 DTC status-byte bit meanings.
STATUS_BITS = [
    (0x01, "testFailed"),
    (0x02, "testFailedThisOperationCycle"),
    (0x04, "pendingDTC"),
    (0x08, "confirmedDTC"),
    (0x10, "testNotCompletedSinceLastClear"),
    (0x20, "testFailedSinceLastClear"),
    (0x40, "testNotCompletedThisOperationCycle"),
    (0x80, "warningIndicatorRequested"),
]

# Common gateway + powertrain + chassis addresses for --scan.
SCAN_ADDRESSES = [0x10, 0x12, 0x14, 0x18, 0x20, 0x40, 0x44, 0x50,
                  0x60, 0x63, 0x70, 0x78, 0x7A, 0xA0, 0xC0, 0xD0, 0xE0]


# ── HSFZ framing ─────────────────────────────────────────────────────────────

def build_diag_frame(ecu_addr, payload):
    """[LENGTH(4)][0x0001][src=0xF4][dst][UDS payload]"""
    length = len(payload) + 2  # src + dst + payload
    return (struct.pack(">I", length) + struct.pack(">H", 0x0001)
            + bytes([TESTER_ADDR, ecu_addr]) + payload)


def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("socket closed, got %d/%d bytes" % (len(data), n))
        data += chunk
    return data


def read_frame(sock, timeout):
    sock.settimeout(timeout)
    header = recv_exact(sock, 6)
    length = struct.unpack(">I", header[0:4])[0]
    ctrl = struct.unpack(">H", header[4:6])[0]
    has_src_dst = ctrl in (0x0001, 0x0002, 0x0012) or (0x0040 <= ctrl <= 0x0045)
    if has_src_dst and length >= 2:
        addr = recv_exact(sock, 2)
        src, dst, plen = addr[0], addr[1], length - 2
    else:
        src = dst = None
        plen = length
    payload = recv_exact(sock, plen) if plen > 0 else b""
    return {"ctrl": ctrl, "src": src, "dst": dst, "payload": payload}


def drain_auto_announce(sock, timeout=2.0):
    """ZGW sends vehicle-identification frames right after connect; absorb them."""
    deadline = time.time() + timeout
    sock.settimeout(timeout)
    while time.time() < deadline:
        try:
            read_frame(sock, timeout)
        except (socket.timeout, TimeoutError, ConnectionError):
            break


def read_uds_response(sock, timeout):
    """Return UDS payload bytes, following ACK and ResponsePending (0x78)."""
    retries = 0
    while True:
        resp = read_frame(sock, timeout)
        ctrl, payload = resp["ctrl"], resp["payload"]
        if 0x0040 <= ctrl <= 0x0045:
            raise IOError("HSFZ error frame ctrl=0x%04X (ZGW cannot route?)" % ctrl)
        if ctrl == 0x0002:   # ACK echo; real DIAG follows
            continue
        if ctrl != 0x0001:   # control response (T15/alive/etc.)
            return payload
        if len(payload) >= 3 and payload[0] == 0x7F and payload[2] == 0x78:
            retries += 1
            if retries > 10:
                return payload
            time.sleep(1.0)
            timeout = max(timeout, 10.0)
            continue
        return payload


def send_recv(sock, ecu_addr, payload, timeout=5.0):
    sock.sendall(build_diag_frame(ecu_addr, payload))
    try:
        return read_uds_response(sock, timeout)
    except (socket.timeout, TimeoutError) as exc:
        raise IOError("no DIAG response (%s)" % exc)


# ── DTC parsing ──────────────────────────────────────────────────────────────

def decode_status(status):
    return [name for bit, name in STATUS_BITS if status & bit]


def parse_dtc_response(payload):
    """Parse a 0x59 0x02 positive response into a list of DTC records.

    Layout: 59 02 <availabilityMask> [DTC_hi DTC_mid DTC_lo status] ...
    """
    if len(payload) >= 3 and payload[0] == 0x7F:
        nrc = payload[2]
        raise ValueError("negative response: %s (0x%02X)"
                         % (NRC_NAMES.get(nrc, "Unknown NRC"), nrc))
    if len(payload) < 3 or payload[0] != 0x59 or payload[1] != RDTCI_BY_STATUS_MASK:
        raise ValueError("unexpected response: %s" % payload.hex())
    records = []
    body = payload[3:]  # skip 59 02 availabilityMask
    for i in range(0, len(body) - 3, 4):
        dtc = (body[i] << 16) | (body[i + 1] << 8) | body[i + 2]
        status = body[i + 3]
        records.append({
            "dtc": "0x%06X" % dtc,
            "status": "0x%02X" % status,
            "flags": decode_status(status),
        })
    return records


def read_dtcs(sock, ecu_addr, mask, timeout):
    payload = bytes([0x19, RDTCI_BY_STATUS_MASK, mask])
    resp = send_recv(sock, ecu_addr, payload, timeout)
    return parse_dtc_response(resp)


# ── CLI ──────────────────────────────────────────────────────────────────────

def ecu_label(addr):
    name = ECU_NAMES.get(addr)
    return "0x%02X (%s)" % (addr, name) if name else "0x%02X" % addr


def main(argv=None):
    ap = argparse.ArgumentParser(description="Read-only DTC reader (EntryNav2 Store prototype)")
    ap.add_argument("--host", default=DEFAULT_HOST, help="ZGW IP (default %s)" % DEFAULT_HOST)
    ap.add_argument("--port", type=int, default=HSFZ_PORT, help="HSFZ data port (default 6801)")
    ap.add_argument("--ecu", type=lambda x: int(x, 0), default=ZGW_ADDR,
                    help="target ECU address, e.g. 0x12 (default 0x10 ZGW)")
    ap.add_argument("--mask", type=lambda x: int(x, 0), default=0xFF,
                    help="DTC status mask (default 0xFF = any)")
    ap.add_argument("--scan", action="store_true", help="sweep common ECU addresses")
    ap.add_argument("--timeout", type=float, default=5.0, help="per-request timeout seconds")
    ap.add_argument("--json", action="store_true", help="machine-readable JSON output")
    args = ap.parse_args(argv)

    targets = SCAN_ADDRESSES if args.scan else [args.ecu]
    results = {}

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5)
        sock.connect((args.host, args.port))
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError as exc:
        print("connect %s:%d failed: %s" % (args.host, args.port, exc), file=sys.stderr)
        return 2

    if not args.json:
        print("connected to %s:%d" % (args.host, args.port))

    with sock:
        drain_auto_announce(sock)
        for addr in targets:
            try:
                records = read_dtcs(sock, addr, args.mask, args.timeout)
                results[ecu_label(addr)] = records
                if not args.json:
                    print("\n%s — %d DTC(s)" % (ecu_label(addr), len(records)))
                    for r in records:
                        print("  %s  status=%s  %s"
                              % (r["dtc"], r["status"], ",".join(r["flags"]) or "-"))
            except (ValueError, IOError) as exc:
                results[ecu_label(addr)] = {"error": str(exc)}
                if not args.json:
                    print("\n%s — %s" % (ecu_label(addr), exc))

    if args.json:
        print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
