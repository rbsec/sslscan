#!/usr/bin/env python3
"""Check the layout of the hybrid key shares sent during group enumeration.

A local TLS 1.3 server is put behind a recording proxy, and the key_share sent
with each single-group Client Hello is checked against the group's spec.

Run after building sslscan: python3 docker_test/test_key_shares.py
"""

import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
import unittest


MLKEM768_ENCAP_KEY_LEN = 1184
X25519_SHARE_LEN = 32


def mlkem768_encap_key_is_valid(key):
    """FIPS 203 section 7.2 modulus check: every 12-bit coefficient is below q."""
    if len(key) != MLKEM768_ENCAP_KEY_LEN:
        return False
    t = key[:384 * 3]
    for i in range(0, len(t), 3):
        if (t[i] | (t[i + 1] & 0x0f) << 8) >= 3329:
            return False
        if (t[i + 1] >> 4 | t[i + 2] << 4) >= 3329:
            return False
    return True


def parse_client_hello(data):
    """Returns (supported_groups, {group: key_exchange}) from a Client Hello record."""
    if len(data) < 9 or data[0] != 0x16 or data[5] != 0x01:
        return None
    p = 9 + 2 + 32
    p += 1 + data[p]
    p += 2 + int.from_bytes(data[p:p + 2], "big")
    p += 1 + data[p]
    end = p + 2 + int.from_bytes(data[p:p + 2], "big")
    p += 2
    groups, shares = [], {}
    while p + 4 <= end:
        ext_type = int.from_bytes(data[p:p + 2], "big")
        ext_len = int.from_bytes(data[p + 2:p + 4], "big")
        ext = data[p + 4:p + 4 + ext_len]
        if ext_type == 10:
            groups = [int.from_bytes(ext[i:i + 2], "big") for i in range(2, len(ext), 2)]
        elif ext_type == 51:
            q = 2
            while q + 4 <= len(ext):
                group = int.from_bytes(ext[q:q + 2], "big")
                share_len = int.from_bytes(ext[q + 2:q + 4], "big")
                shares[group] = ext[q + 4:q + 4 + share_len]
                q += 4 + share_len
        p += 4 + ext_len
    return groups, shares


class RecordingProxy:
    """Forwards connections to a backend and keeps the first record each client sends."""

    def __init__(self, backend_port):
        self.backend_port = backend_port
        self.client_hellos = []
        self.lock = threading.Lock()
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                client, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _handle(self, client):
        try:
            backend = socket.create_connection(("127.0.0.1", self.backend_port))
        except OSError:
            client.close()
            return
        first = bytearray()
        recorded = False

        def pump(src, dst, record):
            nonlocal recorded
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    if record and not recorded:
                        first.extend(data)
                        if len(first) >= 5 and len(first) >= 5 + int.from_bytes(first[3:5], "big"):
                            with self.lock:
                                self.client_hellos.append(bytes(first))
                            recorded = True
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                for s in (src, dst):
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass

        t = threading.Thread(target=pump, args=(backend, client, False), daemon=True)
        t.start()
        pump(client, backend, True)
        t.join(5)
        client.close()
        backend.close()

    def close(self):
        self.sock.close()


class KeyShareTest(unittest.TestCase):
    def scan_single_group_shares(self):
        scanner = Path(os.environ.get("SSLSCAN", "./sslscan")).resolve()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=localhost", "-keyout", "key.pem", "-out", "cert.pem"],
                           cwd=root, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            server = subprocess.Popen(
                ["openssl", "s_server", "-accept", f"127.0.0.1:{port}", "-tls1_3", "-key",
                 str(root / "key.pem"), "-cert", str(root / "cert.pem"), "-quiet"],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            proxy = None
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
                    self.fail("Local TLS server did not start")
                proxy = RecordingProxy(port)
                result = subprocess.run(
                    [str(scanner), "--no-colour", "--no-ciphersuites", "--no-heartbleed",
                     "--no-compression", "--no-fallback", "--no-renegotiation",
                     f"127.0.0.1:{proxy.port}"],
                    capture_output=True, text=True, timeout=120)
                self.assertEqual(result.returncode, 0, result.stderr)
            finally:
                if proxy is not None:
                    proxy.close()
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()

        shares = {}
        with proxy.lock:
            hellos = list(proxy.client_hellos)
        for hello in hellos:
            parsed = parse_client_hello(hello)
            if parsed is None:
                continue
            groups, key_shares = parsed
            if len(groups) == 1 and groups[0] in key_shares:
                shares[groups[0]] = key_shares[groups[0]]
        return shares

    def test_hybrid_key_share_layout(self):
        shares = self.scan_single_group_shares()

        # X25519MLKEM768: ML-KEM-768 encapsulation key, then X25519 (draft-ietf-tls-ecdhe-mlkem).
        share = shares.get(0x11ec)
        self.assertIsNotNone(share, "no X25519MLKEM768 probe seen")
        self.assertEqual(len(share), MLKEM768_ENCAP_KEY_LEN + X25519_SHARE_LEN)
        self.assertTrue(mlkem768_encap_key_is_valid(share[:MLKEM768_ENCAP_KEY_LEN]))

        # X25519Kyber768Draft00: X25519, then the Kyber768 public key (draft-tls-westerbaan-xyber768d00).
        share = shares.get(0x6399)
        self.assertIsNotNone(share, "no X25519Kyber768Draft00 probe seen")
        self.assertEqual(len(share), X25519_SHARE_LEN + MLKEM768_ENCAP_KEY_LEN)
        self.assertTrue(mlkem768_encap_key_is_valid(share[X25519_SHARE_LEN:]),
                        "Kyber768 public key does not follow the X25519 share")


if __name__ == "__main__":
    unittest.main()
