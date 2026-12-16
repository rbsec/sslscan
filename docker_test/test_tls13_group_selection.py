#!/usr/bin/env python3
"""Check that a TLSv1.3 group is only reported if the server selects it, without Docker.

Run after building sslscan: python3 docker_test/test_tls13_group_selection.py
"""

import os
from pathlib import Path
import socketserver
import struct
import subprocess
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET

SECP256R1, X25519 = 0x0017, 0x001d

# The random value that marks a ServerHello as a HelloRetryRequest (RFC 9846, section 4.2.3).
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


def extension(kind, data):
    return struct.pack("!HH", kind, len(data)) + data


def offered_groups(hello):
    """Returns the supported_groups list of a ClientHello handshake message."""
    pos = 38                                                   # handshake header, version, random
    pos += 1 + hello[pos]                                      # session ID
    pos += 2 + struct.unpack_from("!H", hello, pos)[0]         # ciphersuites
    pos += 1 + hello[pos]                                      # compression methods
    pos += 2                                                   # extensions length
    while pos < len(hello):
        kind, length = struct.unpack_from("!HH", hello, pos)
        if kind == 10:
            return list(struct.unpack_from(f"!{(length - 2) // 2}H", hello, pos + 6))
        pos += 4 + length
    return []


class Handler(socketserver.StreamRequestHandler):
    """Supports x25519, and asks for it when it is not offered, as wolfSSL did before v5.9.4.

    It answers secp256r1 with a HelloRetryRequest that only carries a cookie.
    """

    def handle(self):
        header = self.rfile.read(5)
        if len(header) < 5 or header[0] != 22:
            return
        hello = self.rfile.read(struct.unpack("!H", header[3:])[0])
        if not hello or hello[0] != 1:
            return
        groups = offered_groups(hello)
        extensions = extension(43, b"\x03\x04")                # supported_versions: TLSv1.3
        if X25519 in groups:
            random = bytes(32)
            extensions += extension(51, struct.pack("!HH", X25519, 32) + bytes(32))
        elif groups == [SECP256R1]:
            random = HRR_RANDOM
            extensions += extension(44, b"\x00\x01A")          # cookie
        else:
            random = HRR_RANDOM
            extensions += extension(51, struct.pack("!H", X25519))
        session_id = hello[38:39 + hello[38]]
        body = (b"\x03\x03" + random + session_id + b"\x13\x01\x00"
                + struct.pack("!H", len(extensions)) + extensions)
        message = b"\x02" + struct.pack("!I", len(body))[1:] + body
        self.wfile.write(b"\x16\x03\x03" + struct.pack("!H", len(message)) + message)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass                                                   # sslscan closes connections early


class GroupSelectionTest(unittest.TestCase):
    def test_only_selected_groups_are_reported(self):
        scanner = Path(os.environ.get("SSLSCAN", "./sslscan")).resolve()
        with Server(("127.0.0.1", 0), Handler) as server, tempfile.TemporaryDirectory() as tmp:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            report = Path(tmp) / "report.xml"
            result = subprocess.run(
                [str(scanner), "--no-colour", "--tls13", "--no-ciphersuites", "--no-heartbleed",
                 "--no-compression", "--no-fallback", "--no-renegotiation",
                 "--no-check-certificate", f"--xml={report}",
                 f"127.0.0.1:{server.server_address[1]}"],
                capture_output=True, text=True, timeout=60)
            server.shutdown()
            self.assertEqual(result.returncode, 0, result.stderr)
            groups = [int(g.get("id"), 16) for g in ET.parse(report).iter("group")]
            self.assertEqual(groups, [SECP256R1, X25519], result.stdout)


if __name__ == "__main__":
    unittest.main()
