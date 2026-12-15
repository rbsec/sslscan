#!/usr/bin/env python3
"""Scans several local servers with --targets and --nmap, and checks that --parallel gives the output of a run without it.

Run with `make check`.  Needs the openssl 3.5+ command line tool; set OPENSSL to choose which one.
"""

import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import xml.etree.ElementTree as ET

SSLSCAN = str(Path(os.environ.get("SSLSCAN", "./sslscan")).resolve())
OPENSSL = os.environ.get("OPENSSL", "openssl")
TESTS = Path(__file__).resolve().parent


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def without_times(text):
    text = re.sub(r'("(?:started|timestamp)": ")[^"]*', r"\1", text)
    text = re.sub(r"urn:uuid:[0-9a-f-]+", "urn:uuid:", text)
    return re.sub(r'("time_ms": )\d+', r"\1", text)


def children(pid):
    out = subprocess.run(["ps", "-A", "-o", "pid=,ppid="], capture_output=True, text=True).stdout
    return [int(line.split()[0]) for line in out.splitlines() if line.split()[1] == str(pid)]


def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


class Silent:
    """Accepts connections and never answers.  Hangs up after some seconds, if given."""

    def __init__(self, seconds=None):
        self.seconds = seconds
        self.socket = socket.create_server(("127.0.0.1", 0), backlog=64)
        self.port = self.socket.getsockname()[1]
        self.connections = []
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                c = self.socket.accept()[0]
            except OSError:
                return
            self.connections.append(c)
            if self.seconds is not None:
                threading.Timer(self.seconds, self.hang_up, (c,)).start()

    @staticmethod
    def hang_up(connection):
        try:
            connection.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def close(self):
        self.socket.close()
        for c in self.connections:
            c.close()


class ParallelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls.tmp.name)
        cls.servers = []
        subprocess.run([OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "9", "-subj", "/CN=localhost",
                        "-keyout", cls.dir / "key.pem", "-out", cls.dir / "cert.pem"], check=True, capture_output=True)
        cls.pq = cls.tls("-groups", "X25519MLKEM768:X25519")
        cls.classical = cls.tls("-groups", "X25519")
        # s_server takes one connection at a time, so no server is listed twice.
        cls.tls12, cls.same_tls12 = (cls.tls("-tls1_2", "-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256") for _ in range(2))
        cls.ssh = free_port()
        cls.serve(cls.ssh, sys.executable, str(TESTS / "ssh_server.py"), str(cls.ssh), "SSH-2.0-test", "curve25519-sha256", "ssh-ed25519")
        cls.silent = Silent()
        cls.slow = Silent(0.03)
        cls.refused = free_port()
        # The slowest comes first, so that the others have to wait for their turn.
        quick = (f"localhost:{cls.pq}\nlocalhost:{cls.tls12}\nssh://127.0.0.1:{cls.ssh}\nno-such-host.invalid\n127.0.0.1:{cls.refused}\n"
                 f"localhost:{cls.classical}\nlocalhost:{cls.same_tls12}\n")
        cls.quick = cls.write("quick", quick)
        cls.targets = cls.write("targets", f"127.0.0.1:{cls.slow.port}\n{quick}")

    @classmethod
    def tls(cls, *args):
        port = free_port()
        cls.serve(port, OPENSSL, "s_server", "-accept", str(port), "-quiet", "-cert", "cert.pem", "-key", "key.pem", *args)
        return port

    @classmethod
    def serve(cls, port, *command):
        cls.servers.append(subprocess.Popen(command, cwd=cls.dir, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError(f"no server on port {port}: {command}")

    @classmethod
    def write(cls, name, text):
        path = cls.dir / name
        path.write_text(text)
        return path

    @classmethod
    def tearDownClass(cls):
        for server in cls.servers:
            server.kill()
            server.wait()
        cls.silent.close()
        cls.slow.close()
        cls.tmp.cleanup()

    def run_scan(self, *args, code=0, **kwargs):
        p = subprocess.run([SSLSCAN, "--timeout=1", *map(str, args)], capture_output=True, text=True, timeout=300, **kwargs)
        self.assertEqual(p.returncode, code, p.stderr)
        self.assertNotIn("runtime error", p.stderr)
        self.assertNotIn("Sanitizer", p.stderr)
        return p

    def both(self, *args, code=0):
        """Runs a scan one host at a time, then in parallel, with every output, and compares them.  Returns the last."""
        runs, kinds = [], ["xml", "json", "cbom"] + (["sarif"] if "--pqc" in args else [])
        for parallel in (1, 8):
            files = {k: self.dir / f"out{parallel}.{k}" for k in kinds}
            p = self.run_scan(f"--parallel={parallel}", *args, *[f"--{k}={path}" for k, path in files.items()], code=code)
            runs.append([p.stdout, p.stderr] + [without_times(path.read_text()) for path in files.values()])
            ET.parse(files["xml"])
            for k in kinds[1:]:
                json.loads(files[k].read_text())
        for one, many in zip(*runs):
            self.assertEqual(one, many)
        return dict(zip(["stdout", "stderr"] + kinds, runs[1]))

    def test_same_output(self):
        out = self.both("--pqc", f"--targets={self.targets}")
        results = json.loads(out["json"])["results"]
        self.assertEqual([r["connected"] for r in results], [True, True, True, True, False, False, True, True])
        self.assertIn("ssh", results[3])
        self.assertEqual(out["stdout"].count("Testing SS"), 6)

    def test_server_that_never_answers(self):
        self.both("--pqc", f"--targets={self.write('silent', f'127.0.0.1:{self.silent.port}{chr(10)}localhost:{self.pq}{chr(10)}')}")

    def test_same_output_of_a_full_scan(self):
        # Two servers with the same cipher, as the second one used not to be tested for it.
        targets = self.write("full", f"localhost:{self.tls12}\nlocalhost:{self.classical}\nlocalhost:{self.same_tls12}\n")
        out = self.both("--show-ciphers", "--show-sigs", f"--targets={targets}")
        results = json.loads(out["json"])["results"]
        self.assertTrue(results[0]["ciphers"])
        self.assertEqual(results[0]["ciphers"], results[2]["ciphers"])
        hosts = ET.fromstring(out["xml"]).findall("ssltest")
        self.assertEqual(*[len(h.findall("client-cipher")) for h in (hosts[0], hosts[2])])

    def test_stdout_documents(self):
        for option in ("--json", "--xml=-", "--cbom=-", "--sarif=-"):
            runs = [without_times(self.run_scan("--pqc", option, f"--parallel={n}", f"--targets={self.quick}").stdout) for n in (1, 8)]
            self.assertEqual(*runs)
            ET.fromstring(runs[1]) if option == "--xml=-" else json.loads(runs[1])

    def test_stdout_and_stderr_together(self):
        # Errors stay where they belong in the text.
        runs = [subprocess.run([SSLSCAN, "--pqc", "--timeout=1", f"--parallel={n}", f"--targets={self.targets}"], stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True, timeout=300).stdout for n in (1, 8)]
        self.assertEqual(sorted(runs[0].splitlines()), sorted(runs[1].splitlines()))
        blocks = runs[1].split("\n\n\n")
        self.assertIn("Could not resolve", next(b for b in blocks if "no-such-host" in b))

    def test_fail_on(self):
        good = self.write("good", f"localhost:{self.pq}\nlocalhost:{self.classical}\n")
        for condition, targets, code in (("unreachable", self.targets, 3), ("unreachable", good, 0), ("not-ready", good, 3), ("not-post-quantum", self.quick, 3)):
            with self.subTest(condition=condition, code=code):
                out = self.both("--pqc", f"--fail-on={condition}", f"--targets={targets}", code=code)
                self.assertEqual("--fail-on" in out["stderr"], code == 3)
        self.both("--pqc", "--fail-on=unreachable", f"--targets={self.write('empty', '')}", code=3)

    def test_problems_in_the_targets_file(self):
        bad = self.write("bad", f"127.0.0.1:{self.refused}\nlocalhost:nonsense\nlocalhost:{self.pq}\n")
        runs = []
        for n in (1, 8):
            p = self.run_scan("--pqc", "--json", f"--parallel={n}", f"--targets={bad}", code=1)
            doc = json.loads(p.stdout)
            self.assertEqual((len(doc["results"]), doc["errors"]), (1, ["Invalid port specified."]))
            runs.append(without_times(p.stdout))
        self.assertEqual(*runs)
        out = self.both("--starttls-smtp", "--pqc", f"--targets={self.write('skips', f'ssh://localhost{chr(10)}127.0.0.1:{self.refused}{chr(10)}ike://localhost{chr(10)}')}")
        self.assertEqual(len(json.loads(out["json"])["errors"]), 2)
        self.both("--pqc", "--targets=/no/such/file")

    def start(self, *args):
        """Starts a scan of one server that never answers and one that does, and returns it with its worker for the first."""
        targets = self.write("slow", f"127.0.0.1:{self.silent.port}\nlocalhost:{self.pq}\n")
        p = subprocess.Popen([SSLSCAN, "--pqc", "--timeout=60", "--parallel=2", f"--targets={targets}", *map(str, args)],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
        self.addCleanup(lambda: (p.kill(), p.communicate()) if p.poll() is None else None)
        deadline = time.time() + 30
        while time.time() < deadline:
            workers = children(p.pid)
            # The second host takes well under a second, so the one that is left waits for an answer.
            if len(workers) == 1:
                time.sleep(1)
                if children(p.pid) == workers:
                    return p, workers[0]
            time.sleep(0.05)
        self.fail("the workers did not start")

    def test_killed_worker(self):
        for gate, code in ((["--fail-on=unreachable"], 3), ([], 1)):
            xml, cbom = self.dir / "killed.xml", self.dir / "killed.cbom"
            p, worker = self.start("--json", f"--xml={xml}", f"--cbom={cbom}", *gate)
            os.kill(worker, signal.SIGKILL)
            out, err = p.communicate(timeout=60)
            self.assertEqual(p.returncode, code, err)
            lost, good = json.loads(out)["results"]
            self.assertEqual((lost["host"], lost["port"], lost["connected"]), ("127.0.0.1", self.silent.port, False))
            self.assertIn("killed by signal 9", lost["errors"][0])
            self.assertIn("pqc", good)
            self.assertIn("killed by signal 9", err)
            self.assertEqual([e.tag for e in ET.parse(xml).getroot()], ["error", "ssltest"])
            json.loads(cbom.read_text())

    def test_interrupted(self):
        for number in (signal.SIGINT, signal.SIGTERM):
            xml, cbom = self.dir / "stopped.xml", self.dir / "stopped.cbom"
            p, worker = self.start("--json", f"--xml={xml}", f"--cbom={cbom}")
            if number == signal.SIGINT:
                os.killpg(p.pid, number)  # Like Ctrl-C, which reaches the workers too.
            else:
                p.send_signal(number)
            out, err = p.communicate(timeout=10)
            self.assertEqual(p.returncode, -number)
            self.assertFalse(alive(worker))
            doc = json.loads(out)
            self.assertEqual([r["port"] for r in doc["results"]], [self.pq])  # It had finished, behind the other.
            self.assertIn("1 of 2 targets were not scanned", doc["errors"][0])
            ET.parse(xml)
            json.loads(cbom.read_text())

    def test_closed_stdin(self):
        p = subprocess.run(["/bin/sh", "-c", 'exec "$0" "$@" <&-', SSLSCAN, "--pqc", "--json", "--parallel=2", f"--targets={self.write('one', f'localhost:{self.pq}{chr(10)}')}"],
                           capture_output=True, text=True, timeout=60)
        self.assertTrue(json.loads(p.stdout)["results"][0]["connected"], p.stderr)

    def test_few_open_files(self):
        targets = self.write("many", f"127.0.0.1:{self.refused}\n" * 300)
        p = subprocess.run(["/bin/sh", "-c", 'ulimit -n 64; exec "$0" "$@"', SSLSCAN, "--pqc", "--json", "--parallel=64", f"--targets={targets}"],
                           capture_output=True, text=True, timeout=120)
        results = json.loads(p.stdout)["results"]
        self.assertEqual(len(results), 300)
        self.assertEqual({r["errors"][0] for r in results}, {f"Could not open a connection to host 127.0.0.1 (127.0.0.1) on port {self.refused} (connect: Connection refused)."})

    def nmap_files(self):
        ports = ((self.pq, "https", "ssl"), (self.ssh, "ssh", ""), (self.refused, "smtp", ""), (self.classical, "unknown", "ssl"))
        xml = "".join(f'<port protocol="tcp" portid="{port}"><state state="open"/><service name="{name}" tunnel="{tunnel}"/></port>' for port, name, tunnel in ports)
        grepable = ", ".join(f"{port}/open/tcp//{tunnel and tunnel + '|'}{name}///" for port, name, tunnel in ports)
        yield "localhost", self.write("n.xml", f'<?xml version="1.0"?><nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/><hostnames><hostname name="localhost" type="user"/>'
                                      f'</hostnames><ports>{xml}</ports></host></nmaprun>')
        yield "127.0.0.1", self.write("n.gnmap", f"Host: 127.0.0.1 (localhost)\tPorts: {grepable}\n# Nmap done\n")

    def test_nmap(self):
        for host, path in self.nmap_files():
            out = self.both("--pqc", f"--nmap={path}")
            results = json.loads(out["json"])["results"]
            self.assertEqual([(r["host"], r["port"], "ssh" in r) for r in results], [(host, self.pq, False), (host, self.ssh, True), (host, self.classical, False)])
            self.assertIn("--nmap: used 3 open ports (2 TLS, 1 SSH, 0 IKEv2); skipped 1 ", out["stderr"])
            out = self.both("--pqc", "--ssh", f"--nmap={path}")
            self.assertEqual([r["port"] for r in json.loads(out["json"])["results"]], [self.ssh])

    def test_unusable_nmap_file(self):
        bad = self.write("bad.xml", "<nmaprun><host></nmaprun>")
        for path in ("/no/such/file", bad, self.targets):
            p = self.run_scan("--pqc", "--json", f"--nmap={path}", code=1)
            doc = json.loads(p.stdout)
            self.assertEqual((doc["results"], len(doc["errors"])), ([], 1))
            self.run_scan("--pqc", "--fail-on=unreachable", f"--nmap={path}", code=3)
        # What is there is scanned, but such a run doesn't pass.
        cut = self.write("cut.gnmap", f"Host: 127.0.0.1 ()\tPorts: {self.pq}/open/tcp//https///\n")
        p = self.run_scan("--pqc", "--json", "--fail-on=unreachable", f"--nmap={cut}", code=3)
        self.assertEqual(len(json.loads(p.stdout)["results"]), 1)
        self.assertIn("ends early", p.stderr)

    def test_options(self):
        for value in ("", "0", "65", "-1", "+2", " 2", "2x", "1.5", "100", "99999999999999999999"):
            self.assertIn("--parallel needs", self.run_scan(f"--parallel={value}", f"--targets={self.targets}", code=1).stderr)
        self.assertIn("needs --targets", self.run_scan("--parallel=2", "localhost", code=1).stderr)
        self.assertIn("can't be combined", self.run_scan("--nmap=x", f"--targets={self.targets}", code=1).stderr)
        self.assertIn("can't be combined", self.run_scan("--nmap=x", "localhost", code=1).stderr)
        self.run_scan("--parallel=1", "--pqc", f"localhost:{self.pq}")


if __name__ == "__main__":
    unittest.main()
