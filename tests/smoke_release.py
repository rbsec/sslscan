#!/usr/bin/env python3
"""Tests a released sslscan: that it starts, finds this system's CA certificates, and proves X25519MLKEM768 with a
server on this machine.  Nothing else is contacted.

  smoke_release.py --openssl openssl/apps/openssl --version 2.2.4-pqc3 ./sslscan
  smoke_release.py ... --image debian:stable-slim ./sslscan    runs the binary in a container
  smoke_release.py ... --image ghcr.io/owner/image:tag         runs the image itself
"""
import argparse
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
GROUP = "X25519MLKEM768"
NAME = "sslscan-smoke"  # Of the container with the server, which is also its name in DNS.
NO_CAS = "No CA certificates found"

OPENSSL_CNF = """[req]
distinguished_name = dn
[dn]
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign
[leaf]
subjectAltName = DNS:localhost,DNS:%s,IP:127.0.0.1,IP:::1
""" % NAME

# If sslscan read this, it would refuse post-quantum groups.
HOSTILE_CNF = """openssl_conf = init
[init]
ssl_conf = ssl
[ssl]
system_default = limits
[limits]
Groups = P-256
MaxProtocol = TLSv1.2
"""


def check(ok, what, detail=""):
    print(("ok      " if ok else "FAILED  ") + what, flush=True)
    if not ok:
        sys.exit(str(detail)[-6000:])


class Smoke:
    def __init__(self, args, tmp):
        self.args, self.tmp = args, tmp

    def openssl(self, *args):
        done = subprocess.run([self.args.openssl, *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        check(done.returncode == 0, "openssl " + args[0], done.stdout)

    def make_certificates(self):
        cnf, hostile = self.tmp / "openssl.cnf", self.tmp / "hostile.cnf"
        cnf.write_text(OPENSSL_CNF)
        hostile.write_text(HOSTILE_CNF)
        path = lambda name: str(self.tmp / name)
        key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-sha384", "-config", str(cnf), "-days", "2"]
        self.openssl("req", "-x509", *key, "-subj", "/CN=sslscan smoke test CA", "-extensions", "ca", "-keyout", path("ca.key"), "-out", path("ca.crt"))
        self.openssl("req", "-x509", *key, "-subj", "/CN=localhost", "-extensions", "leaf", "-CA", path("ca.crt"), "-CAkey", path("ca.key"),
                     "-keyout", path("leaf.key"), "-out", path("leaf.crt"))
        if self.args.image:  # The container runs as another user.
            self.tmp.chmod(0o755)
            for file in self.tmp.iterdir():
                file.chmod(0o644)

    def run(self, *scan_args, env=None, docker=()):
        """Runs sslscan without the CA settings of this process, other than 'env'."""
        clean = {k: v for k, v in os.environ.items() if k not in ("SSL_CERT_FILE", "SSL_CERT_DIR", "OPENSSL_CONF")}
        env = env or {}
        if self.args.image:
            command = ["docker", "run", "--rm", "-v", f"{self.tmp}:{self.tmp}:ro"]
            if "--network" not in docker:
                command += ["--network", "host"]
            for k, v in env.items():
                command += ["-e", f"{k}={v}"]
            if self.args.sslscan:
                command += ["-v", f"{self.args.sslscan}:/sslscan:ro", "--entrypoint", "/sslscan"]
            command += [*docker, self.args.image]
        else:
            command = [self.args.sslscan]
            clean.update(env)
        return subprocess.run(command + list(scan_args), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", env=clean, timeout=300)

    def scan(self, what, *scan_args, env=None, docker=()):
        """Scans with --pqc --json, checks that the group was proven, and returns the result."""
        done = self.run("--pqc", "--json", *scan_args, env=env, docker=docker)
        output = f"exit status {done.returncode}\n{done.stdout}\n{done.stderr}"
        check(done.returncode == 0, f"{what}: exit status 0", output)
        try:
            doc = json.loads(done.stdout)
        except ValueError as e:
            check(False, f"{what}: valid JSON", f"{e}\n{output}")
        check(doc["version"].split()[0] == self.args.version, f"{what}: version in the JSON", doc["version"])
        result = doc["results"][0]
        kinds = {g["name"]: g["kind"] for g in result["pqc"]["groups"]}
        check(kinds.get(GROUP) == "hybrid" and result["pqc"]["browser_group"] == GROUP, f"{what}: {GROUP} proven", output)
        return result

    def serve(self, address):
        """Starts a TLS server on this machine and returns it with its port."""
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        with socket.socket(family) as s:
            s.bind((address, 0))
            port = s.getsockname()[1]
        host = f"[{address}]" if ":" in address else address
        server = subprocess.Popen([self.args.openssl, "s_server", "-accept", f"{host}:{port}", *self.server_args()],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                socket.create_connection((address, port), timeout=1).close()
                return server, port
            except OSError:
                time.sleep(0.1)
        server.kill()
        check(False, f"server on {address} answers")

    def server_args(self):
        return ["-cert", str(self.tmp / "leaf.crt"), "-key", str(self.tmp / "leaf.key"), "-groups", f"{GROUP}:X25519", "-www", "-quiet"]

    def trusted(self, result):
        return all(c["trusted"] and c["verify_error"] is None for c in result["pqc"]["chains"]) and len(result["pqc"]["chains"]) > 0

    def no_cas(self, result):
        return any(NO_CAS in e for e in result["errors"])

    def check_program(self):
        done = self.run("--version")
        lines = done.stdout.splitlines()
        check(done.returncode == 0 and lines and lines[0].split()[0] == self.args.version, f"--version is {self.args.version}", done)
        pinned = re.search(r"^OPENSSL_VERSION *= *(\S+)", (ROOT / "deps.mk").read_text(), re.M).group(1)
        check(lines[1].startswith(f"OpenSSL {pinned} "), f"built with OpenSSL {pinned}", done)
        done = self.run("--help")
        check(done.returncode == 0 and "--pqc" in done.stdout, "--help", done)

    def check_scans(self):
        server, port = self.serve("127.0.0.1")
        try:
            target = ("-4", f"localhost:{port}")
            result = self.scan("system's CA certificates", *target)
            if self.args.no_cas:
                check(self.no_cas(result), "says that there are no CA certificates", result)
            else:
                check(result["errors"] == [], "finds the system's CA certificates", result["errors"])
            check(not self.trusted(result), "does not trust an unknown CA", result["pqc"])

            self.check_fleet(port)

            env = {"SSL_CERT_FILE": str(self.tmp / "ca.crt"), "OPENSSL_CONF": str(self.tmp / "hostile.cnf")}
            result = self.scan("SSL_CERT_FILE", *target, env=env)
            check(self.trusted(result), "SSL_CERT_FILE is used, and OPENSSL_CONF is not", result["pqc"])

            result = self.scan("missing SSL_CERT_FILE", *target, env={"SSL_CERT_FILE": str(self.tmp / "none"), "SSL_CERT_DIR": str(self.tmp / "none")})
            if os.name != "nt":  # There, a directory that doesn't exist goes unnoticed.
                check(self.no_cas(result), "says that SSL_CERT_FILE has no CA certificates", result)

            if self.args.install_ca:
                command = self.args.install_ca.replace("{ca}", str(self.tmp / "ca.crt"))
                done = subprocess.run(command, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                check(done.returncode == 0, "test CA added to the system", done.stdout)
                check(self.trusted(self.scan("test CA in the system", *target)), "uses the system's CA certificates")
            if self.args.ca_path:
                mount = ("-v", f"{self.tmp / 'ca.crt'}:{self.args.ca_path}:ro")
                check(self.trusted(self.scan("test CA in the container", *target, docker=mount)), f"uses {self.args.ca_path}")
        finally:
            server.kill()
            server.wait()

    def check_fleet(self, port):
        """Several hosts, at the same time where that works, also in an image without any directory to write to."""
        hosts, earlier = self.tmp / "hosts.txt", self.tmp / "earlier.json"
        hosts.write_text(f"localhost:{port}\n127.0.0.1:{port}\nlocalhost:{port}")
        hosts.chmod(0o644)
        parallel = [] if os.name == "nt" else ["--parallel=3"]
        self.scan("--targets", "-4", f"--targets={hosts}")
        done = self.run("--pqc", "--json", "--fix", "-4", f"--targets={hosts}", *parallel)
        check(done.returncode == 0 and json.loads(done.stdout)["summary"]["verdicts"]["key-exchange-ready"] == 3, "summary of 3 hosts " + " ".join(parallel), done)
        earlier.write_text(done.stdout, encoding="utf-8")
        earlier.chmod(0o644)
        done = self.run("--pqc", "--html=-", "-4", f"--targets={hosts}", f"--baseline={earlier}", "--fail-on=regressed", *parallel)
        check(done.returncode == 0 and done.stdout.startswith("<!DOCTYPE html>") and done.stdout.rstrip().endswith("</html>"), "--html and --baseline", done)

    def check_ipv6(self):
        try:
            server, port = self.serve("::1")
        except OSError:
            check(not self.args.ipv6, "this machine has no IPv6; skipped")
            return
        try:
            self.scan("IPv6", "-6", f"[::1]:{port}")
        finally:
            server.kill()
            server.wait()

    def check_dns(self):
        """Looks up a name with Docker's own DNS server, which containers on the same network use."""
        docker = lambda *args: subprocess.run(["docker", *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        done = docker("network", "create", NAME)
        check(done.returncode == 0, "Docker network", done.stdout)
        try:
            done = docker("run", "-d", "--name", NAME, "--network", NAME, "-v", f"{self.args.openssl}:/openssl:ro", "-v", f"{self.tmp}:{self.tmp}:ro",
                          self.args.dns_image, "/openssl", "s_server", "-accept", "4433", *self.server_args())
            check(done.returncode == 0, "server in a container", done.stdout)
            time.sleep(2)
            self.scan("name from DNS", f"{NAME}:4433", docker=("--network", NAME))
        finally:
            docker("rm", "-f", NAME)
            docker("network", "rm", NAME)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("sslscan", nargs="?", help="the binary; leave out to test the program of --image")
    parser.add_argument("--openssl", required=True, help="OpenSSL 3.5 or later, for the server")
    parser.add_argument("--version", required=True, help="the version that sslscan must print")
    parser.add_argument("--image", help="container image to run sslscan in")
    parser.add_argument("--no-cas", action="store_true", help="this system has no CA certificates, and sslscan must say so")
    parser.add_argument("--install-ca", help="command that adds the CA {ca} to this system")
    parser.add_argument("--ca-path", help="CA bundle in the image, to replace with the test CA")
    parser.add_argument("--dns-image", help="image to run the server in, to test DNS")
    parser.add_argument("--ipv6", action="store_true", help="fail if this machine has no IPv6")
    args = parser.parse_args()
    if not args.sslscan and not args.image:
        parser.error("give a binary, --image, or both")
    args.openssl = os.path.abspath(args.openssl)
    args.sslscan = args.sslscan and os.path.abspath(args.sslscan)

    tmp = pathlib.Path(tempfile.mkdtemp(prefix="sslscan-smoke-")).resolve()
    try:
        smoke = Smoke(args, tmp)
        smoke.make_certificates()
        smoke.check_program()
        smoke.check_scans()
        smoke.check_ipv6()
        if args.dns_image:
            smoke.check_dns()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("All smoke tests passed.")


if __name__ == "__main__":
    main()
