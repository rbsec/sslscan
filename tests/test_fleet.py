#!/usr/bin/env python3
"""Scans local servers with --baseline, --html and --fix, and checks the summary, as a user would combine them.

Run with `make check`.  Needs the openssl 3.5+ command line tool; set OPENSSL to choose which one.
"""

import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

SSLSCAN = str(Path(os.environ.get("SSLSCAN", "./sslscan")).resolve())
OPENSSL = os.environ.get("OPENSSL", "openssl")
TESTS = Path(__file__).resolve().parent


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class FleetTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls.tmp.name)
        subprocess.run([OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-days", "2", "-subj", "/CN=localhost",
                        "-keyout", cls.dir / "key.pem", "-out", cls.dir / "cert.pem"], check=True, capture_output=True)
        cls.good, cls.poor, cls.closed = free_port(), free_port(), free_port()
        cls.servers = {}
        cls.start(cls.good, "X25519MLKEM768/P-384")
        cls.start(cls.poor, "X25519")
        # No line end after the last host: it must be scanned all the same.
        (cls.dir / "hosts").write_text("\n".join(f"127.0.0.1:{p}" for p in (cls.good, cls.poor, cls.closed)))

    @classmethod
    def tearDownClass(cls):
        for port in list(cls.servers):
            cls.stop(port)
        cls.tmp.cleanup()

    @classmethod
    def start(cls, port, groups):
        cls.servers[port] = subprocess.Popen([OPENSSL, "s_server", "-accept", f"127.0.0.1:{port}", "-cert", cls.dir / "cert.pem", "-key", cls.dir / "key.pem",
                                              "-groups", groups, "-www", "-quiet"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("openssl s_server did not start")

    @classmethod
    def stop(cls, port):
        server = cls.servers.pop(port)
        server.terminate()
        server.wait()

    def scan(self, *args, code=0):
        r = subprocess.run([SSLSCAN, "--no-colour", *map(str, args)], capture_output=True, text=True, timeout=300)
        self.assertEqual(r.returncode, code, r.stdout[-2000:] + r.stderr)
        return r

    def fleet(self, *args, code=0):
        return self.scan("--pqc", f"--targets={self.dir / 'hosts'}", "--parallel=3", *args, code=code)

    def check_html(self, path):
        subprocess.run([sys.executable, TESTS / "check_report.py", path], check=True, capture_output=True)

    def test_summary(self):
        out = self.dir / "summary.json"
        text = self.fleet(f"--json={out}").stdout
        self.assertIn("1 of 3 hosts", text)
        doc = json.loads(out.read_text())
        self.assertEqual([r["port"] for r in doc["results"]], [self.good, self.poor, self.closed])
        self.assertEqual({r["protocol"] for r in doc["results"]}, {"tls"})
        s = doc["summary"]
        self.assertEqual((s["hosts"], s["unreachable"], s["assessed"], s["verdicts"]["not-ready"]), (3, 1, 2, 1))
        self.assertEqual(s["top_fixes"][0]["id"], "pq-key-exchange")
        self.assertNotIn("comparison", doc)
        self.assertNotIn("hosts have", self.scan("--pqc", f"127.0.0.1:{self.good}").stdout)  # One host needs no summary.

    def test_baseline(self):
        before, after, html = self.dir / "before.json", self.dir / "after.json", self.dir / "changes.html"
        self.fleet(f"--json={before}")
        # The file that is compared with may be replaced, so each run is compared with the one before it.
        self.fleet(f"--baseline={before}", f"--json={before}", "--fail-on=regressed")
        self.assertFalse((self.dir / "before.json.new").exists())
        doc = json.loads(before.read_text())
        self.assertEqual((doc["comparison"]["regressions"], doc["comparison"]["improvements"], doc["comparison"]["unchanged"]), (0, 0, 3))

        self.stop(self.good)
        self.start(self.good, "X25519")
        try:
            r = self.fleet(f"--baseline={before}", f"--json={after}", f"--html={html}", "--fail-on=regressed", code=3)
            self.assertIn("1 host regressed", r.stderr)
            self.assertIn("X25519MLKEM768", r.stdout[r.stdout.index("Regressed:"):])
            self.fleet(f"--baseline={before}", code=0)  # Only a difference, unless --fail-on asks for more.
            # Running it again must not pass, by comparing with the results that were bad.
            rolling, new = self.dir / "gate.json", self.dir / "gate.json.new"
            rolling.write_bytes(before.read_bytes())
            for _ in range(2):
                r = self.fleet(f"--baseline={rolling}", f"--json={self.dir}/./gate.json", "--fail-on=regressed", code=3)
                self.assertIn("keeps the earlier results", r.stderr)
                self.assertEqual(rolling.read_bytes(), before.read_bytes())
                self.assertIn("comparison", json.loads(new.read_text()))
            hosts = {h["port"]: h["change"] for h in json.loads(after.read_text())["comparison"]["hosts"]}
            self.assertEqual(hosts[self.good], "regressed")
            self.check_html(html)
            self.assertIn("egressed", html.read_text())
        finally:
            self.stop(self.good)
            self.start(self.good, "X25519MLKEM768:X25519")  # Without a preference for it.
        self.addCleanup(lambda: (self.stop(self.good), self.start(self.good, "X25519MLKEM768/P-384")))
        r = self.fleet(f"--baseline={after}", "--fail-on=regressed")
        self.assertIn("1 improved", r.stdout)  # Even though it now has a warning that needs post-quantum key exchange.
        self.assertIn("pq-preference (warn) applies now", r.stdout)

    def test_fix(self):
        out, html = self.dir / "fix.json", self.dir / "fix.html"
        text = self.fleet("--fix", f"--json={out}").stdout
        self.assertEqual(text, "".join(self.scan("--pqc", f"--targets={self.dir / 'hosts'}", "--fix").stdout))  # Also from a worker.
        self.assertIn("ssl_ecdh_curve X25519MLKEM768", text)
        good, poor, closed = json.loads(out.read_text())["results"]
        self.assertIn("nginx", [f["software"] for f in poor["fixes"]])
        self.assertNotIn("fixes", good)
        self.assertNotIn("fixes", closed)
        # The report has them anyway; the JSON only when asked.
        self.fleet(f"--html={html}", f"--json={out}")
        self.assertNotIn('"fixes"', out.read_text())
        self.check_html(html)
        self.assertIn("ssl_ecdh_curve", html.read_text())

        # Both together list each piece once.
        self.fleet("--fix", f"--html={html}", f"--json={out}")
        self.assertEqual(json.loads(out.read_text())["results"][1]["fixes"], poor["fixes"])

    def test_interrupted_scan_keeps_the_baseline(self):
        base, new = self.dir / "rolling.json", self.dir / "rolling.json.new"
        self.fleet(f"--json={base}")
        earlier = base.read_text()
        with socket.create_server(("127.0.0.1", 0)) as silent:  # Accepts connections, and never answers.
            (self.dir / "slow").write_text(f"127.0.0.1:{self.good}\n127.0.0.1:{silent.getsockname()[1]}\n")
            p = subprocess.Popen([SSLSCAN, "--no-colour", "--pqc", "--timeout=60", f"--targets={self.dir / 'slow'}", "--parallel=2", f"--baseline={base}",
                                  f"--json={base}", "--fail-on=regressed"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            time.sleep(4)
            p.send_signal(signal.SIGTERM)
            out, err = p.communicate(timeout=30)
        self.assertNotEqual(p.returncode, 0)
        self.assertNotIn("Compared with", out)
        self.assertIn("No comparison", out + err)
        self.assertIn("keeps the earlier results", err)
        self.assertEqual(base.read_text(), earlier)
        self.assertNotIn("comparison", json.loads(new.read_text()))
        new.unlink()
        # Nor does an empty list replace it.
        (self.dir / "empty").write_text("")
        self.scan("--pqc", f"--targets={self.dir / 'empty'}", f"--baseline={base}", f"--json={base}")
        self.assertEqual(base.read_text(), earlier)

    def test_crashed_scan_keeps_the_baseline(self):
        base = self.dir / "crash.json"
        self.fleet(f"--json={base}")
        earlier = base.read_text()
        with socket.create_server(("127.0.0.1", 0)) as silent:
            (self.dir / "crash").write_text(f"127.0.0.1:{silent.getsockname()[1]}\n")
            p = subprocess.Popen([SSLSCAN, "--no-colour", "--pqc", "--timeout=60", f"--targets={self.dir / 'crash'}", "--parallel=2", f"--baseline={base}",
                                  f"--json={base}"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            time.sleep(2)
            for line in subprocess.run(["ps", "-A", "-o", "pid=,ppid="], capture_output=True, text=True).stdout.splitlines():
                if line.split()[1] == str(p.pid):
                    os.kill(int(line.split()[0]), signal.SIGKILL)
            err = p.communicate(timeout=30)[1]
        self.assertEqual(p.returncode, 1, err)
        self.assertEqual(base.read_text(), earlier)

    def test_gate_sees_what_was_not_scanned(self):
        base = self.dir / "all.json"
        self.fleet(f"--json={base}")
        host = f"127.0.0.1:{self.good}"
        self.assertIn("2 hosts of", self.scan("--pqc", f"--baseline={base}", "--fail-on=regressed,removed", host, code=3).stderr)
        self.scan("--pqc", f"--baseline={base}", "--fail-on=regressed", host)
        (self.dir / "skips").write_text(f"127.0.0.1:{self.closed}\nssh://127.0.0.1\n")
        self.assertIn("skipped", self.scan("--starttls-smtp", "--fail-on=not-ready", "--pqc", f"--targets={self.dir / 'skips'}", code=3).stderr)
        self.scan("--pqc", "--fail-on=not-ready", "--xml=/nonexistent/x.xml", host, code=1)
        # nmap was stopped before it finished.
        cut = self.dir / "cut.gnmap"
        cut.write_text(f"# Nmap 7.95 scan initiated as: nmap -sV -oG cut.gnmap 127.0.0.1\nHost: 127.0.0.1 ()\tPorts: {self.good}/open/tcp//ssl|http///\n")
        earlier = base.read_text()
        self.scan("--pqc", f"--nmap={cut}", f"--baseline={base}", f"--json={base}", code=1)
        self.assertEqual(base.read_text(), earlier)

    @unittest.skipUnless((TESTS / "sslscan_short").exists(), "tests/sslscan_short was not built")
    def test_server_that_never_finishes(self):
        """Sends a TLS record one byte at a time, so no read ever times out."""
        def drip(connection):
            try:
                connection.recv(4096)
                connection.sendall(b"\x16\x03\x03\x3f\xff")
                while True:
                    connection.sendall(b"\x02")
                    time.sleep(0.2)
            except OSError:
                connection.close()

        def accept(server):
            while True:
                try:
                    threading.Thread(target=drip, args=(server.accept()[0],), daemon=True).start()
                except OSError:
                    return
        server = socket.create_server(("127.0.0.1", 0), backlog=64)
        self.addCleanup(server.close)
        threading.Thread(target=accept, args=(server,), daemon=True).start()
        (self.dir / "drip").write_text(f"127.0.0.1:{server.getsockname()[1]}\n127.0.0.1:{self.good}\n")
        for mode in (["--pqc"], ["--pqc", "--parallel=2"], []):
            with self.subTest(mode=mode):
                r = subprocess.run([TESTS / "sslscan_short", *mode, "--json", f"--targets={self.dir / 'drip'}"], capture_output=True, text=True, timeout=120)
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertIn("too long", r.stderr)
                slow, good = json.loads(r.stdout)["results"]
                self.assertTrue(any("too long" in e for e in slow["errors"]), slow["errors"])
                self.assertEqual(good["errors"], [])

    def test_server_that_goes_away(self):
        """During a normal scan.  Only that host fails, and the next one is still scanned."""
        for parallel in ([], ["--parallel=2"]):
            with self.subTest(parallel=parallel):
                server = socket.create_server(("127.0.0.1", 0), backlog=64)
                port = server.getsockname()[1]

                def serve():
                    for _ in range(5):
                        server.accept()[0].close()
                    server.close()
                threading.Thread(target=serve, daemon=True).start()
                (self.dir / "away").write_text(f"127.0.0.1:{port}\n127.0.0.1:{self.good}\n")
                r = self.scan("--json", f"--targets={self.dir / 'away'}", *parallel, code=1)
                self.assertIn("lost a connection", r.stderr)
                away, good = json.loads(r.stdout)["results"]
                self.assertTrue(any("not complete" in e for e in away["errors"]), away["errors"])
                self.assertEqual(good["errors"], [])
                self.assertTrue(good["ciphers"])

    def test_starttls_gets_no_web_server_config(self):
        r = self.scan("--pqc", "--rdp", "--fix", "--json", f"127.0.0.1:{self.closed}")
        host = json.loads(r.stdout)["results"][0]
        self.assertEqual(host["starttls"], "rdp")

    def test_html_on_stdout(self):
        r = self.scan("--pqc", "--html=-", f"127.0.0.1:{self.good}")
        self.assertTrue(r.stdout.startswith("<!DOCTYPE html>") and r.stdout.rstrip().endswith("</html>"), r.stdout[:100])

    def test_mistakes(self):
        base = self.dir / "mistakes.json"
        base.write_text('{"format": 1, "results": []}')
        host = f"127.0.0.1:{self.good}"
        self.assertIn("overwrite", self.scan("--pqc", f"--baseline={base}", f"--html={base}", host, code=1).stderr)
        self.assertIn("overwrite", self.scan("--pqc", f"--baseline={base}", f"--html={self.dir}/./mistakes.json", host, code=1).stderr)
        self.assertEqual(base.read_text(), '{"format": 1, "results": []}')
        self.assertIn("--baseline", self.scan("--pqc", "--fail-on=regressed", host, code=1).stderr)
        self.assertIn("--fix", self.scan("--fix", host, code=1).stderr)
        for text in ("", "{", "[]", '{"format": 2, "results": []}', '{"format": 1}'):
            base.write_text(text)
            r = self.scan("--pqc", f"--baseline={base}", "--json", host, code=1)
            self.assertIn("--baseline", r.stderr)
            self.assertEqual(r.stdout, "")
        self.scan("--pqc", f"--baseline={self.dir / 'missing'}", host, code=1)


if __name__ == "__main__":
    unittest.main()
