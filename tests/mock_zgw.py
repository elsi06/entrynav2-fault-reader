#!/usr/bin/env python3
"""Mock ZGW HSFZ/UDS responder — test fixture for fault_read.py.

NOT a vehicle and NOT the EntryEvo HU. It is a synthetic gateway that speaks
exactly the HSFZ frame format fault_read.py expects, so the prototype's transport
(auto-announce drain, ACK handling, ResponsePending 0x78, DTC parse, ECU scan,
unroutable-ECU errors) can be exercised end-to-end over a real TCP socket.

On connect it emits 3 IDENT auto-announce frames, then for each diagnostic
request:
  - ReadDTCInformation (19 02 <mask>) -> positive 59 02 with a canned DTC list
    for known ECUs; one ECU (DME 0x12) first returns 7F..78 (ResponsePending).
  - any write/unlock service (14/27/31/10>default) -> refused, logged as a
    red flag (a read-only client must never send these).
  - unknown ECU address -> HSFZ ERR_DEST (0x0043).

Run:  python3 mock_zgw.py --port 6801
Then: python3 fault_read.py --host 127.0.0.1 --port 6801 --scan
"""

import argparse
import socketserver
import struct
import sys

TESTER = 0xF4

# Canned fault memory per ECU address.  (dtc_24bit, status_byte)
FAULTS = {
    0x10: [(0xA0B102, 0x08), (0xD54400, 0x24)],          # ZGW
    0x12: [(0x801C66, 0x2F)],                             # DME (behind 0x78 pending)
    0x40: [],                                             # CAS: no faults stored
    0x60: [(0x48A7F0, 0x09), (0x48A7F1, 0x01)],          # KOMBI
}
PENDING_ONCE = {0x12}  # these ECUs answer 0x78 once before the real response

WRITE_SIDS = {0x14: "ClearDiagnosticInformation", 0x27: "SecurityAccess",
              0x31: "RoutineControl", 0x2E: "WriteDataByIdentifier"}


def frame(ctrl, src=None, dst=None, payload=b""):
    if src is not None:
        body = bytes([src, dst]) + payload
    else:
        body = payload
    return struct.pack(">I", len(body)) + struct.pack(">H", ctrl) + body


def dtc_response(mask, faults):
    body = bytes([0x59, 0x02, 0xFF])  # availability mask 0xFF
    for dtc, status in faults:
        if status & mask:
            body += bytes([(dtc >> 16) & 0xFF, (dtc >> 8) & 0xFF, dtc & 0xFF, status])
    return body


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        peer = sock.getpeername()
        print("[mock-zgw] tester connected from %s:%d" % peer)
        # Auto-announce: 3 IDENT frames the client must drain.
        for _ in range(3):
            sock.sendall(frame(0x0011, payload=b"DIAGADR169.254.76.130/VINWBAMOCK0PROTO123"))

        pending_seen = set()
        buf = b""
        while True:
            try:
                chunk = sock.recv(4096)
            except OSError:
                break
            if not chunk:
                break
            buf += chunk
            while len(buf) >= 6:
                length = struct.unpack(">I", buf[0:4])[0]
                if len(buf) < 6 + length:
                    break
                ctrl = struct.unpack(">H", buf[4:6])[0]
                body = buf[6:6 + length]
                buf = buf[6 + length:]
                if ctrl != 0x0001 or len(body) < 2:
                    continue
                src, dst, uds = body[0], body[1], body[2:]
                self.dispatch(sock, src, dst, uds, pending_seen)

    def dispatch(self, sock, src, dst, uds, pending_seen):
        sid = uds[0] if uds else None
        print("  RX diag src=0x%02X dst=0x%02X uds=%s" % (src, dst, uds.hex()))

        if dst not in FAULTS:
            print("    -> ERR_DEST (0x%02X not routable)" % dst)
            sock.sendall(frame(0x0043, src=dst, dst=TESTER))
            return

        if sid in WRITE_SIDS:
            print("    !! REJECTED write/unlock service %s (0x%02X) — "
                  "read-only client must not send this" % (WRITE_SIDS[sid], sid))
            sock.sendall(frame(0x0001, src=dst, dst=TESTER,
                               payload=bytes([0x7F, sid, 0x33])))  # SecurityAccessDenied
            return

        if sid == 0x19 and len(uds) >= 3 and uds[1] == 0x02:
            mask = uds[2]
            # ACK echo first (client must skip it).
            sock.sendall(frame(0x0002, src=TESTER, dst=dst, payload=uds))
            if dst in PENDING_ONCE and dst not in pending_seen:
                pending_seen.add(dst)
                print("    -> 0x78 ResponsePending, then final")
                sock.sendall(frame(0x0001, src=dst, dst=TESTER,
                                   payload=bytes([0x7F, 0x19, 0x78])))
            resp = dtc_response(mask, FAULTS[dst])
            print("    -> 59 02 with %d DTC(s)" % ((len(resp) - 3) // 4))
            sock.sendall(frame(0x0001, src=dst, dst=TESTER, payload=resp))
            return

        # Unknown service: service-not-supported.
        sock.sendall(frame(0x0001, src=dst, dst=TESTER,
                           payload=bytes([0x7F, sid or 0, 0x11])))


def main(argv=None):
    ap = argparse.ArgumentParser(description="Mock ZGW HSFZ/UDS responder")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=6801)
    args = ap.parse_args(argv)
    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer((args.host, args.port), Handler) as srv:
        print("[mock-zgw] listening on %s:%d (Ctrl-C to stop)" % (args.host, args.port))
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
