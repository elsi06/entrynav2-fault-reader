"""End-to-end and unit tests for the Fault Reader.

Runs the real client (fault_read.py) over a real TCP socket against the mock
ZGW responder (mock_zgw.py) in a background thread. No vehicle, no emulator.
"""

import os
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fault_read
import mock_zgw


def _start_mock():
    """Start mock ZGW on an ephemeral port; return (server, port)."""
    import socketserver
    socketserver.TCPServer.allow_reuse_address = True
    srv = socketserver.TCPServer(("127.0.0.1", 0), mock_zgw.Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


class ParseTests(unittest.TestCase):
    def test_positive_two_dtcs(self):
        payload = bytes([0x59, 0x02, 0xFF, 0xA0, 0xB1, 0x02, 0x08,
                         0xD5, 0x44, 0x00, 0x24])
        recs = fault_read.parse_dtc_response(payload)
        self.assertEqual(recs[0]["dtc"], "0xA0B102")
        self.assertIn("confirmedDTC", recs[0]["flags"])
        self.assertEqual(recs[1]["dtc"], "0xD54400")
        self.assertIn("pendingDTC", recs[1]["flags"])

    def test_empty_list(self):
        self.assertEqual(fault_read.parse_dtc_response(bytes([0x59, 0x02, 0xFF])), [])

    def test_negative_response_raises(self):
        with self.assertRaises(ValueError):
            fault_read.parse_dtc_response(bytes([0x7F, 0x19, 0x33]))

    def test_frame_builder(self):
        import struct
        f = fault_read.build_diag_frame(0x12, bytes([0x19, 0x02, 0xFF]))
        self.assertEqual(struct.unpack(">I", f[:4])[0], 5)
        self.assertEqual(f[6:8], bytes([0xF4, 0x12]))


class EndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv, cls.port = _start_mock()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def _read(self, ecu):
        import socket
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(3)
        sock.connect(("127.0.0.1", self.port))
        with sock:
            fault_read.drain_auto_announce(sock)
            return fault_read.read_dtcs(sock, ecu, 0xFF, 3.0)

    def test_zgw_dtcs(self):
        recs = self._read(0x10)
        self.assertEqual(len(recs), 2)

    def test_dme_response_pending_path(self):
        # DME (0x12) answers 0x78 once, then the final response.
        recs = self._read(0x12)
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["dtc"], "0x801C66")

    def test_empty_ecu(self):
        self.assertEqual(self._read(0x40), [])

    def test_unroutable_ecu_raises(self):
        with self.assertRaises(IOError):
            self._read(0x14)


if __name__ == "__main__":
    unittest.main()
