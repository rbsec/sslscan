#!/usr/bin/env python3
"""Tries the configuration snippets of fixes.c on real servers.

Each server starts with a poor configuration and is scanned.  The snippet for what the scan reports is checked with the
server's own configuration test, the server starts again with it, and a second scan has to show that those findings are gone.

Run it from the top directory, after `make` and after building tests/test_fixes.  Needs the openssl 3.5+ command line tool.
NGINX, HTTPD, HAPROXY, SSHD, OPENSSL and SSLSCAN choose which programs to use; what isn't installed is skipped.
Everything runs unprivileged on localhost with files in a temporary directory.
"""

import getpass
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
import unittest

SSLSCAN = str(Path(os.environ.get("SSLSCAN", "./sslscan")).resolve())
HELPER = str(Path("tests/test_fixes").resolve())
OPENSSL = os.environ.get("OPENSSL", "openssl")


def program(variable, *names):
    """The program to test, or None.  Servers are often installed outside a user's PATH."""
    path = os.environ.get("PATH", "") + ":/usr/sbin:/usr/local/sbin:/opt/local/sbin"
    for name in filter(None, [os.environ.get(variable), *names]):
        if found := shutil.which(name, path=path):
            return found
    return None


NGINX = program("NGINX", "nginx")
HTTPD = program("HTTPD", "httpd", "apache2")
HAPROXY = program("HAPROXY", "haproxy")
SSHD = program("SSHD", "sshd")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def findings(host):
    """The findings with something to do, by id."""
    part = host.get("pqc") or host.get("ssh")
    return {f["id"]: f for f in part["findings"] if f["severity"] != "pass"}


def fixes(host):
    p = subprocess.run([HELPER, "apply"], input=json.dumps(host), capture_output=True, text=True, timeout=30)
    assert p.returncode == 0, p.stderr
    return {f["software"]: f for f in json.loads(p.stdout).get("fixes", [])}


class FixesTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name).resolve()
        self.port = free_port()
        self.server = None
        self.addCleanup(self.stop)

    def certificate(self):
        self.run_ok(OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "9", "-subj", "/CN=localhost",
                    "-keyout", self.dir / "key.pem", "-out", self.dir / "cert.pem")
        (self.dir / "both.pem").write_text((self.dir / "cert.pem").read_text() + (self.dir / "key.pem").read_text())
        (self.dir / "both.pem").chmod(0o600)

    def run_ok(self, *args, env=None):
        p = subprocess.run([*map(str, args)], capture_output=True, text=True, timeout=60, env=env, cwd=self.dir)
        self.assertEqual(p.returncode, 0, f"{args}: {p.stdout}{p.stderr}")
        return p.stdout + p.stderr

    def start(self, *args, env=None):
        self.stop()
        with open(self.dir / "log", "ab") as log:  # In a session of its own, as httpd signals its whole process group when it stops.
            self.server = subprocess.Popen([*map(str, args)], cwd=self.dir, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                           start_new_session=True)
        for _ in range(200):
            self.assertIsNone(self.server.poll(), (self.dir / "log").read_text(errors="replace"))
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
                return
            except OSError:
                time.sleep(0.05)
        self.fail("the server doesn't answer: " + (self.dir / "log").read_text(errors="replace"))

    def stop(self):
        if self.server is None:
            return
        self.server.terminate()
        try:
            self.server.wait(10)
        except subprocess.TimeoutExpired:
            self.server.kill()
            self.server.wait()
        self.server = None
        for _ in range(200):  # Workers can keep the port for a moment.
            with socket.socket() as s:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    s.bind(("127.0.0.1", self.port))
                    return
                except OSError:
                    time.sleep(0.05)

    def scan(self, *options):
        out = self.dir / "scan.json"
        subprocess.run([SSLSCAN, *options, f"--json={out}", f"127.0.0.1:{self.port}"], capture_output=True, timeout=300)
        document = json.loads(out.read_text())
        host = document["results"][0]
        self.assertTrue(host["connected"], host)
        return host

    def check_gone(self, before, after, fix, but=()):
        """What the snippet is for must be gone, and nothing new may have come up."""
        was, now = findings(before), findings(after)
        self.assertTrue(fix["findings"])
        for name in fix["findings"]:
            if name not in but:
                self.assertNotIn(name, list(now), now.get(name))
        # With TLSv1.3 or ML-KEM on, there is more to say about the server.
        news = set(now) - set(was) - {"classical-fallback", "tls12", "ssh-classical-fallback", "nist-unapproved", "weak-groups"}
        self.assertFalse(news, [now[n] for n in news])

    # OpenSSL's own server, with the lists of the snippets given as commands in a configuration file.  They go through
    # SSL_CONF_cmd(), as Apache's SSLOpenSSLConfCmd does, to the functions that nginx and HAProxy call too.

    def serve_openssl(self, groups, ciphers, *args):
        (self.dir / "openssl.cnf").write_text("openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = tls\n"
                                              f"[tls]\nGroups = {groups}\nCipherString = {ciphers}\n")
        self.start(OPENSSL, "s_server", "-accept", f"127.0.0.1:{self.port}", "-cert", "cert.pem", "-key", "key.pem", "-www", "-quiet", *args,
                   env={**os.environ, "OPENSSL_CONF": str(self.dir / "openssl.cnf")})

    def fix_openssl(self, groups, expect, want):
        self.certificate()
        self.serve_openssl(groups, "DEFAULT")
        before = self.scan("--pqc")
        for name in [*expect, "obsolete-key-exchange"]:
            self.assertIn(name, list(findings(before)))
        all_fixes = fixes(before)
        self.assertEqual(set(all_fixes), {"nginx", "Apache httpd", "HAProxy"})

        # The three snippets have the same lists, each with its own directive.
        lists = [{line.split()[0]: line.split()[-1].rstrip(";") for line in f["config"].splitlines() if len(line.split()) in (2, 3)}
                 for f in all_fixes.values()]
        new = [(x["ssl_ecdh_curve"], x["ssl_ciphers"]) if "ssl_ecdh_curve" in x else (x["SSLOpenSSLConfCmd"], x["SSLCipherSuite"]) if "SSLCipherSuite" in x
               else (x["ssl-default-bind-curves"], x["ssl-default-bind-ciphers"]) for x in lists]
        self.assertEqual(set(new), {new[0]})
        self.assertEqual(new[0][0], want)
        for extra in ([], ["-serverpref"]):  # HAProxy prefers its own order by default, nginx and Apache the client's.
            with self.subTest(extra=extra):
                self.serve_openssl(*new[0], *extra)
                after = self.scan("--pqc")
                self.check_gone(before, after, all_fixes["nginx"])
                self.assertEqual(after["pqc"]["browser_group"], "X25519MLKEM768")

    def test_groups_enable_mlkem(self):
        self.fix_openssl("X25519:P-256:P-384", ["pq-key-exchange"], "X25519MLKEM768/P-384:X25519:P-256")

    def test_groups_put_mlkem_first(self):
        self.fix_openssl("X25519:P-256/X25519MLKEM768", ["pq-key-exchange", "tls12-p384"], "X25519MLKEM768/P-384:X25519:P-256")

    def test_groups_prefer_mlkem_over_client_order(self):
        self.fix_openssl("X25519:P-256:X25519MLKEM768", ["pq-preference", "hrr-upgrade"], "X25519MLKEM768/P-384:X25519:P-256")

    def test_groups_keep_stronger_ones(self):
        self.fix_openssl("X25519:P-384/MLKEM1024:SecP384r1MLKEM1024:SecP256r1MLKEM768", ["pq-key-exchange"],
                         "MLKEM1024:SecP384r1MLKEM1024:X25519MLKEM768:SecP256r1MLKEM768/P-384:X25519")

    def fix_web(self, software, configure, check, command, adapt=lambda config: (config, [])):
        """Scans a web server with obsolete versions, weak ciphers and no ML-KEM, then with the snippet for that."""
        self.certificate()
        configure(None)
        check()
        self.start(*command)
        before = self.scan("--pqc")
        for name in ("legacy-protocols", "obsolete-key-exchange"):
            self.assertIn(name, list(findings(before)))
        self.assertTrue({"tls13", "pq-key-exchange"} & set(findings(before)))
        fix = fixes(before)[software]
        config, but = adapt(fix["config"])
        configure(config)
        check()
        self.start(*command)
        self.check_gone(before, self.scan("--pqc"), fix, but)
        return before

    @unittest.skipUnless(NGINX, "nginx is not installed")
    def test_nginx(self):
        conf = self.dir / "nginx.conf"
        poor = "ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;\nssl_ciphers ALL:@SECLEVEL=0;\nssl_ecdh_curve X25519:P-256;\n"

        def configure(snippet):
            conf.write_text(f"daemon off;\nmaster_process off;\npid {self.dir}/nginx.pid;\nerror_log stderr;\nevents {{}}\nhttp {{\naccess_log off;\n"
                            + "".join(f"{name}_temp_path {self.dir}/{name};\n" for name in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
                            + (snippet or poor)
                            + f"server {{ listen 127.0.0.1:{self.port} ssl; ssl_certificate {self.dir}/cert.pem; ssl_certificate_key {self.dir}/key.pem; return 204; }}\n}}\n")
        command = [NGINX, "-p", self.dir, "-c", conf]
        self.fix_web("nginx", configure, lambda: self.run_ok(*command, "-t"), command)

    @unittest.skipUnless(HAPROXY, "HAProxy is not installed")
    def test_haproxy(self):
        conf = self.dir / "haproxy.cfg"
        poor = ("global\n    ssl-default-bind-options ssl-min-ver TLSv1.0\n    ssl-default-bind-ciphers ALL:@SECLEVEL=0\n"
                "    ssl-default-bind-curves X25519:P-256\n")

        def configure(snippet):
            conf.write_text((snippet or poor) + "defaults\n    mode http\n    timeout client 5s\n    timeout connect 5s\n    timeout server 5s\n"
                            f"frontend test\n    bind 127.0.0.1:{self.port} ssl crt {self.dir}/both.pem\n    http-request return status 204\n")
        self.fix_web("HAProxy", configure, lambda: self.run_ok(HAPROXY, "-c", "-f", conf), [HAPROXY, "-db", "-f", conf])

    @unittest.skipUnless(HTTPD, "Apache httpd is not installed")
    def test_apache(self):
        conf = self.dir / "httpd.conf"
        # It prints this and then fails on Debian and Ubuntu, whose main configuration needs variables set by apachectl.
        about = subprocess.run([HTTPD, "-V"], capture_output=True, text=True, timeout=60).stdout
        root = next(l.split('"')[1] for l in about.splitlines() if "HTTPD_ROOT" in l)
        modules = next((d for d in (Path(root, "libexec/apache2"), Path(root, "modules"), Path("/usr/lib/apache2/modules"), Path("/opt/local/lib/apache2/modules"))
                        if (d / "mod_ssl.so").exists()), None)
        if modules is None:
            self.skipTest("mod_ssl was not found")
        built_in = self.run_ok(HTTPD, "-l")
        load = "".join(f"LoadModule {name}_module {modules}/mod_{name}.so\n" for name in ("mpm_prefork", "unixd", "authz_core", "ssl")
                       if (modules / f"mod_{name}.so").exists() and f"mod_{name}.c" not in built_in and f"{name}.c" not in built_in)
        poor = "SSLProtocol all +TLSv1 +TLSv1.1\nSSLCipherSuite ALL:!ADH:!AECDH\n"

        def configure(snippet):  # Uses the 'poor' of the moment.
            conf.write_text(f"ServerRoot {self.dir}\nServerName localhost\nPidFile {self.dir}/httpd.pid\nErrorLog {self.dir}/error_log\n"
                            f"DefaultRuntimeDir {self.dir}\nListen 127.0.0.1:{self.port}\n{load}Mutex file:{self.dir}\nSSLSessionCache none\n{snippet or poor}"
                            f"<VirtualHost 127.0.0.1:{self.port}>\nSSLEngine on\nSSLCertificateFile {self.dir}/cert.pem\nSSLCertificateKeyFile {self.dir}/key.pem\n</VirtualHost>\n")

        def check():
            self.run_ok(HTTPD, "-t", "-f", conf)

        # OpenSSL needs this to accept TLSv1.0.  LibreSSL doesn't have it, and accepts it anyway.
        self.certificate()
        configure(poor + "SSLOpenSSLConfCmd MinProtocol TLSv1\n")  # LibreSSL's httpd doesn't know this command.
        if subprocess.run([HTTPD, "-t", "-f", conf], capture_output=True, timeout=60).returncode == 0:
            poor = poor.replace("!AECDH", "!AECDH:@SECLEVEL=0") + "SSLOpenSSLConfCmd Groups X25519:P-256\n"

        def adapt(config):
            """Leaves out what this httpd can't do, such as that of macOS, which has LibreSSL and neither TLSv1.3 nor groups."""
            but = []
            for setting, part, names in (("SSLProtocol -all +TLSv1.3", " +TLSv1.3", ["tls13"]),
                                         ("SSLOpenSSLConfCmd Groups X25519MLKEM768/P-384", None, ["tls13", "pq-key-exchange", "pq-preference", "hrr-upgrade", "tls12-p384"])):
                configure(setting + "\n")
                p = subprocess.run([HTTPD, "-t", "-f", conf], capture_output=True, text=True, timeout=60)
                if p.returncode != 0:
                    print(f"\nnote: not tested, as this httpd doesn't have it: {setting}: {p.stderr.strip().splitlines()[-1]}")
                    config = config.replace(part, "") if part else "".join(x for x in config.splitlines(True) if " Groups " not in x)
                    but += names
            return config, but

        before = self.fix_web("Apache httpd", configure, check, [HTTPD, "-D", "FOREGROUND", "-f", conf], adapt)
        self.assertTrue(before["pqc"]["server"].startswith("Apache"), before["pqc"]["server"])

    @unittest.skipUnless(SSHD, "sshd is not installed")
    def test_openssh(self):
        conf = self.dir / "sshd_config"
        keys = []
        for kind in ("ed25519", "rsa"):
            keys.append(self.dir / f"host_{kind}")
            self.run_ok("ssh-keygen", "-q", "-t", kind, "-N", "", "-f", keys[-1])
        poor = ("KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp384,diffie-hellman-group14-sha1\n"
                "HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,ssh-rsa\n")

        def serve(snippet):
            # The snippet goes above the old lines: the file says that this is enough.
            conf.write_text(snippet + poor + f"Port {self.port}\nListenAddress 127.0.0.1\nPidFile none\nUsePAM no\nStrictModes no\nAllowUsers {getpass.getuser()}\n"
                            + "".join(f"HostKey {k}\n" for k in keys))
            self.run_ok(SSHD, "-t", "-f", conf)
            self.start(SSHD, "-D", "-e", "-f", conf)

        serve("")
        before = self.scan("--ssh")
        for name in ("ssh-pq-key-exchange", "ssh-weak-key-exchange", "ssh-weak-host-key"):
            self.assertIn(name, findings(before))
        fix = fixes(before)["OpenSSH"]
        serve(fix["config"])
        after = self.scan("--ssh")
        self.check_gone(before, after, fix)
        self.assertEqual([k["name"] for k in after["ssh"]["key_exchange"]],
                         ["mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "ecdh-sha2-nistp384"])
        self.assertEqual([p["result"] for p in after["ssh"]["kex_proofs"]], ["proven"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
