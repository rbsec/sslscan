#!/usr/bin/env python3
"""Check TLS record framing in Heartbleed probes using a local mock server.

Run after building sslscan: python3 other_tests/test_heartbleed_framing.py
"""

import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import xml.etree.ElementTree as ET


def make_tls12_server_hello():
    body = b"\x03\x03" + (b"\x11" * 32) + b"\x00\x00\x2f\x00"
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake


def read_heartbleed_probe(conn):
    """Consume ClientHello (225 bytes) + Heartbeat request (8 bytes)."""
    conn.settimeout(1.0)
    total = 0
    while total < 233:
        try:
            chunk = conn.recv(4096)
        except socket.timeout:
            break
        if not chunk:
            break
        total += len(chunk)


class HeartbleedFramingTest(unittest.TestCase):
    def run_scan(self, heartbleed_handler):
        scanner = Path(os.environ.get("SSLSCAN", "./sslscan")).resolve()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(10)

        stop = threading.Event()
        conn_count = 0

        def serve():
            nonlocal conn_count
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                conn_count += 1
                idx = conn_count
                try:
                    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    conn.settimeout(2.0)
                    if idx == 1:
                        # testConnection()
                        pass
                    elif idx == 2:
                        # checkIfTLSVersionIsSupported(TLSv1_2)
                        conn.recv(4096)
                        conn.sendall(make_tls12_server_hello())
                    else:
                        # testHeartbleed(TLSv1_2)
                        read_heartbleed_probe(conn)
                        heartbleed_handler(conn)
                except OSError:
                    pass
                finally:
                    conn.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                report = Path(tmp) / "report.xml"
                result = subprocess.run(
                    [
                        str(scanner),
                        "--no-colour",
                        "--tls12",
                        "--no-ciphersuites",
                        "--no-groups",
                        "--no-compression",
                        "--no-fallback",
                        "--no-renegotiation",
                        "--no-check-certificate",
                        "--timeout=2",
                        f"--xml={report}",
                        f"127.0.0.1:{port}",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                hb = ET.parse(report).find(".//heartbleed[@sslversion='TLSv1.2']")
                self.assertIsNotNone(hb, result.stdout)
                return result, hb.attrib.get("vulnerable")
        finally:
            stop.set()
            srv.close()
            thread.join(timeout=2)

    def test_low_length_byte_high_bit_not_sign_extended(self):
        """A preceding record with length low byte >= 0x80 must not swallow Heartbeat."""
        def handler(conn):
            sh = make_tls12_server_hello()
            # 0x0180 (384 bytes): low length byte 0x80 has bit 7 set.
            cert = b"\x16\x03\x03\x01\x80" + (b"\x0b" + b"\x00" * 383)
            hb_resp = b"\x18\x03\x03\x00\x10" + b"LEAKEDSECRET1234"
            conn.sendall(sh + cert + hb_resp)
            time.sleep(0.05)

        result, vulnerable = self.run_scan(handler)
        self.assertEqual(vulnerable, "1", result.stdout)
        self.assertIn("TLSv1.2 vulnerable to heartbleed", result.stdout)

    def test_fragmented_certificate_record_no_false_positive(self):
        """A non-vulnerable fragmented Certificate containing 0x18 must not false-positive."""
        def handler(conn):
            sh = make_tls12_server_hello()
            # 3000-byte (0x0bb8) Certificate record split across two TCP writes.
            # Second segment begins with bytes resembling a Heartbeat record header.
            cert_hdr = b"\x16\x03\x03\x0b\xb8"
            part1 = b"\x0b" + b"\x00" * 999
            part2 = b"\x18\x03\x03\x00\x20" + b"\x41" * (2000 - 5)
            alert = b"\x15\x03\x03\x00\x02\x02\x0a"
            conn.sendall(sh + cert_hdr + part1)
            time.sleep(0.1)
            conn.sendall(part2 + alert)
            time.sleep(0.05)

        result, vulnerable = self.run_scan(handler)
        self.assertEqual(vulnerable, "0", result.stdout)
        self.assertIn("TLSv1.2 not vulnerable to heartbleed", result.stdout)

    def test_split_record_header_reads_full_header(self):
        """A 5-byte TLS record header split across TCP segments must stay framed."""
        def handler(conn):
            rec_hdr = b"\x16\x03\x03\x00\x20"
            rec_body = b"\x02" + b"\x00" * 31
            hb_resp = b"\x18\x03\x03\x00\x10" + b"LEAKEDSECRET1234"
            conn.sendall(rec_hdr[:2])
            time.sleep(0.05)
            conn.sendall(rec_hdr[2:] + rec_body + hb_resp)
            time.sleep(0.05)

        result, vulnerable = self.run_scan(handler)
        self.assertEqual(vulnerable, "1", result.stdout)
        self.assertIn("TLSv1.2 vulnerable to heartbleed", result.stdout)

    def test_zero_length_record_does_not_abort_scan(self):
        """A zero-length TLS record must not terminate Heartbleed scanning early."""
        def handler(conn):
            empty_rec = b"\x16\x03\x03\x00\x00"
            hb_resp = b"\x18\x03\x03\x00\x10" + b"LEAKEDSECRET1234"
            conn.sendall(empty_rec + hb_resp)
            time.sleep(0.05)

        result, vulnerable = self.run_scan(handler)
        self.assertEqual(vulnerable, "1", result.stdout)
        self.assertIn("TLSv1.2 vulnerable to heartbleed", result.stdout)

    def test_high_length_byte_high_bit_no_ub_or_false_positive(self):
        """A record with length >= 32768 (high byte >= 0x80) must not shift negative or desync."""
        def handler(conn):
            # 0x8000 (32768 bytes): high length byte 0x80 has bit 7 set.
            large_hdr = b"\x16\x03\x03\x80\x00"
            large_part1 = b"\x0b" + b"\x00" * 16383
            large_part2 = b"\x18\x03\x03\x00\x20" + b"\x42" * (16384 - 5)
            alert = b"\x15\x03\x03\x00\x02\x02\x0a"
            conn.sendall(large_hdr + large_part1)
            time.sleep(0.1)
            conn.sendall(large_part2 + alert)
            time.sleep(0.05)

        result, vulnerable = self.run_scan(handler)
        self.assertEqual(vulnerable, "0", result.stdout)
        self.assertIn("TLSv1.2 not vulnerable to heartbleed", result.stdout)
        self.assertNotIn("left shift of negative value -128", result.stderr)


if __name__ == "__main__":
    unittest.main()
