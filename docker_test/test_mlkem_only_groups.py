#!/usr/bin/env python3
"""Regression for issue #352 using a local OpenSSL s_server.

Run after building sslscan against OpenSSL >= 3.5:

  SSLSCAN=./sslscan python3 docker_test/test_mlkem_only_groups.py
"""

import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest


class MlkemOnlyGroupsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scanner = Path(os.environ.get("SSLSCAN", "./sslscan")).resolve()
        if not cls.scanner.exists():
            raise unittest.SkipTest(f"sslscan binary not found: {cls.scanner}")
        try:
            groups = subprocess.check_output(
                ["openssl", "list", "-groups"], text=True, stderr=subprocess.DEVNULL)
        except (subprocess.CalledProcessError, FileNotFoundError):
            raise unittest.SkipTest("openssl list -groups is unavailable")
        if "MLKEM768" not in groups:
            raise unittest.SkipTest("OpenSSL on PATH does not advertise MLKEM768")
        cls.has_secp_hybrid = "SecP256r1MLKEM768" in groups

    def _openssl(self, *args, cwd):
        subprocess.run(["openssl", *args], cwd=cwd, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    def _scan_group_only_server(self, group):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                          "-subj", "/CN=mlkem-only.example",
                          "-keyout", "leaf.key", "-out", "leaf.pem", cwd=root)
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            server = subprocess.Popen(
                ["openssl", "s_server", "-accept", f"127.0.0.1:{port}", "-tls1_3",
                 "-groups", group, "-key", str(root / "leaf.key"),
                 "-cert", str(root / "leaf.pem"), "-quiet"],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                for _ in range(100):
                    if server.poll() is not None:
                        self.fail("Local TLS server exited before the scan")
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            break
                    except OSError:
                        time.sleep(0.05)
                else:
                    self.fail("Local TLS server did not accept connections")
                # Allow the OpenSSL fallback path: openssl s_server historically
                # did not HelloRetryRequest cleanly for missing key shares (#331).
                result = subprocess.run(
                    [str(self.scanner), "--no-heartbleed", "--no-renegotiation",
                     "--no-compression", f"127.0.0.1:{port}"],
                    check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                return result.stdout
            finally:
                server.terminate()
                try:
                    server.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    server.kill()

    def test_pure_mlkem768_server_reports_tls13_and_group(self):
        output = self._scan_group_only_server("MLKEM768")
        self.assertRegex(output, r"TLSv1\.3\s+enabled")
        self.assertIn("MLKEM768", output)

    def test_secp256r1mlkem768_server_reports_group(self):
        if not self.has_secp_hybrid:
            self.skipTest("OpenSSL on PATH does not advertise SecP256r1MLKEM768")
        output = self._scan_group_only_server("SecP256r1MLKEM768")
        self.assertRegex(output, r"TLSv1\.3\s+enabled")
        self.assertIn("SecP256r1MLKEM768", output)


if __name__ == "__main__":
    unittest.main()
