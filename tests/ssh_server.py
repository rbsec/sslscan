#!/usr/bin/env python3
"""A fake SSH server for tests: sends an identification line and a KEXINIT, then waits for the client to close.
In the normal modes it can't do key exchange, so it hangs up once the client sends a binary packet.

Usage: ssh_server.py <port> <banner> <kex list> <host key list> [mode]
Modes: normal (default), preamble (text lines before the banner), no-kexinit, huge-packet, ssh1.
Key exchange modes, up to the server's signed SSH_MSG_KEX_ECDH_REPLY, with the host key the client chooses from the
list (ssh-ed25519, or ssh-mldsa44-ed25519 with or without @openssh.com): kex (the RFC 10042
hybrids, curve25519-sha256 and ecdh-sha2-nistp256/384), kex-compressed (NIST curve points sent compressed), and kex-bad
(a hybrid signs an exchange hash made with the wrong shared secret, like a server whose ML-KEM is broken).
Serves connections until it is killed.  Listens on 127.0.0.1 only.
"""
import os
import socket
import struct
import sys


def name_list(names):
    data = names.encode("ascii")
    return struct.pack(">I", len(data)) + data


def kexinit_payload(kex, host_keys):
    payload = bytes([20]) + os.urandom(16)
    for names in (kex, host_keys, "aes256-gcm@openssh.com", "aes256-gcm@openssh.com",
                  "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""):
        payload += name_list(names)
    return payload + b"\x00" + b"\x00\x00\x00\x00"


def frame(payload):
    padding = 8 - (len(payload) + 5) % 8
    if padding < 4:
        padding += 8
    packet = bytes([padding]) + payload + bytes(padding)
    return struct.pack(">I", len(packet)) + packet


def kexinit(kex, host_keys):
    return frame(kexinit_payload(kex, host_keys))


def string(data):
    return struct.pack(">I", len(data)) + data


def mpint(data):
    data = data.lstrip(b"\x00")
    if data and data[0] & 0x80:
        data = b"\x00" + data
    return string(data)


# name: (ML-KEM size or None, curve, hash).  RFC 10042, RFC 8731, RFC 5656.
KEX = {
    "mlkem768x25519-sha256": (768, "x25519", "sha256"),
    "mlkem768nistp256-sha256": (768, "p256", "sha256"),
    "mlkem1024nistp384-sha384": (1024, "p384", "sha384"),
    "curve25519-sha256": (None, "x25519", "sha256"),
    "curve25519-sha256@libssh.org": (None, "x25519", "sha256"),
    "ecdh-sha2-nistp256": (None, "p256", "sha256"),
    "ecdh-sha2-nistp384": (None, "p384", "sha384"),
}


class Reader:
    def __init__(self, conn):
        self.conn, self.buf = conn, b""

    def need(self, n):
        while len(self.buf) < n:
            data = self.conn.recv(65536)
            if not data:
                raise OSError("closed")
            self.buf += data

    def line(self):
        while b"\n" not in self.buf:
            self.need(len(self.buf) + 1)
        end = self.buf.index(b"\n")
        line, self.buf = self.buf[:end], self.buf[end + 1:]
        return line.rstrip(b"\r")

    def packet(self):
        self.need(4)
        n = struct.unpack(">I", self.buf[:4])[0]
        if n > 35000:
            raise OSError("too long")
        self.need(4 + n)
        packet, self.buf = self.buf[4:4 + n], self.buf[4 + n:]
        return packet[1:len(packet) - packet[0]]


def first_name(payload, index=0):
    """The first name of a list in a KEXINIT payload: 0 for key exchange, 1 for host keys."""
    pos = 17
    for _ in range(index):
        pos += 4 + struct.unpack(">I", payload[pos:pos + 4])[0]
    n = struct.unpack(">I", payload[pos:pos + 4])[0]
    return payload[pos + 4:pos + 4 + n].decode("ascii").split(",")[0]


COMPOSITE = ("ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519@openssh.com")  # Since OpenSSH 10.6, and before.


def host_key_and_signer(name):
    """K_S, and a function signing H, for ssh-ed25519 or the ML-DSA-44 and Ed25519 composite
    (draft-miller-sshm-mldsa44-ed25519-composite-sigs)."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

    raw = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ed = ed25519.Ed25519PrivateKey.generate()
    if name not in COMPOSITE:
        return string(b"ssh-ed25519") + string(ed.public_key().public_bytes(*raw)), lambda h: string(b"ssh-ed25519") + string(ed.sign(h))
    ml = mldsa.MLDSA44PrivateKey.generate()
    label = b"COMPSIG-MLDSA44-Ed25519-SHA512"

    def sign(h):
        digest = hashes.Hash(hashes.SHA512())
        digest.update(h)
        m = b"CompositeAlgorithmSignatures2025" + label + b"\x00" + digest.finalize()
        return string(name.encode()) + string(ml.sign(m, label) + ed.sign(m))

    return string(name.encode()) + string(ml.public_key().public_bytes_raw() + ed.public_key().public_bytes(*raw)), sign


def key_exchange(conn, reader, banner, kex, host_keys, mode):
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, mlkem, x25519

    v_c = reader.line()
    i_s = kexinit_payload(kex, host_keys)
    conn.sendall(frame(i_s))
    i_c = reader.packet()
    name = first_name(i_c)
    host_key_name = first_name(i_c, 1)
    if i_c[:1] != b"\x14" or name not in KEX or name not in kex.split(",") or host_key_name not in host_keys.split(","):
        return
    size, curve, hash_name = KEX[name]
    init = reader.packet()
    if init[:1] != b"\x1e":
        return
    q_c = init[5:5 + struct.unpack(">I", init[1:5])[0]]

    ek_len = {None: 0, 768: 1184, 1024: 1568}[size]
    ek, client_point = q_c[:ek_len], q_c[ek_len:]
    if curve == "x25519":
        mine = x25519.X25519PrivateKey.generate()
        k_cl = mine.exchange(x25519.X25519PublicKey.from_public_bytes(client_point))
        my_point = mine.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    else:
        group = ec.SECP256R1() if curve == "p256" else ec.SECP384R1()
        mine = ec.generate_private_key(group)
        k_cl = mine.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(group, client_point))
        point_format = serialization.PublicFormat.CompressedPoint if mode == "kex-compressed" else serialization.PublicFormat.UncompressedPoint
        my_point = mine.public_key().public_bytes(serialization.Encoding.X962, point_format)
    digest = hashes.SHA256 if hash_name == "sha256" else hashes.SHA384

    def hash_of(data):
        h = hashes.Hash(digest())
        h.update(data)
        return h.finalize()

    if size is None:
        q_s, k = my_point, mpint(k_cl)
    else:
        public = (mlkem.MLKEM768PublicKey if size == 768 else mlkem.MLKEM1024PublicKey).from_public_bytes(ek)
        k_pq, ct = public.encapsulate()
        if mode == "kex-bad":
            k_pq = bytes(b ^ 1 for b in k_pq)
        q_s, k = ct + my_point, string(hash_of(k_pq + k_cl))

    k_s, sign = host_key_and_signer(host_key_name)
    h = hash_of(string(v_c) + string(banner.encode("ascii")) + string(i_c) + string(i_s) + string(k_s) + string(q_c) + string(q_s) + k)
    sig = sign(h)
    conn.sendall(frame(b"\x1f" + string(k_s) + string(q_s) + string(sig)))
    reader.need(len(reader.buf) + 1)  # Waits for the client to close.


def serve(conn, banner, kex, host_keys, mode):
    if mode == "preamble":
        conn.sendall(b"Welcome to the test server\r\nAuthorised use only\r\n")
    if mode == "ssh1":
        conn.sendall(b"SSH-1.5-OldServer\r\n")
        return
    conn.sendall(banner.encode("ascii") + b"\r\n")
    if mode.startswith("kex"):
        conn.settimeout(5)
        key_exchange(conn, Reader(conn), banner, kex, host_keys, mode)
        return
    if mode == "no-kexinit":
        return
    if mode == "huge-packet":
        conn.sendall(struct.pack(">I", 1 << 30) + b"\x04")
        return
    conn.sendall(kexinit(kex, host_keys))
    conn.settimeout(5)
    received = b""
    try:
        while data := conn.recv(4096):
            received += data
            line_end = received.find(b"\n")
            if line_end >= 0 and len(received) > line_end + 1:  # A packet after the client's identification line.
                return
    except OSError:
        pass


def main():
    port, banner, kex, host_keys = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
    mode = sys.argv[5] if len(sys.argv) > 5 else "normal"
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(8)
    while True:
        conn, _ = listener.accept()
        with conn:
            try:
                serve(conn, banner, kex, host_keys, mode)
            except OSError:
                pass


if __name__ == "__main__":
    main()
