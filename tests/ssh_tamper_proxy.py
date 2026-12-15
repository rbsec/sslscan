#!/usr/bin/env python3
"""A TCP proxy in front of a real SSH server, for test_pqc_scan.sh.

usage: ssh_tamper_proxy.py LISTEN_PORT SERVER_PORT [mldsa|ed25519]

When the client's SSH_MSG_KEX_ECDH_INIT carries the value of an RFC 10042 key exchange (1216 bytes for
mlkem768x25519-sha256, 1249 for mlkem768nistp256-sha256, 1665 for mlkem1024nistp384-sha384), it changes one byte of
the ML-KEM ciphertext in the server's SSH_MSG_KEX_ECDH_REPLY.  The client then derives another shared secret, and the
server's signature doesn't match it: like a server that offers ML-KEM but can't complete the exchange.  Classical
exchanges pass unchanged.

With mldsa or ed25519, it instead changes one byte of that half of an ssh-mldsa44-ed25519 signature, in
any key exchange, and leaves other host keys alone.  Only works before encryption starts, which is all the scanner needs.
"""
import socket
import struct
import sys
import threading


class Stream:
    """Splits one direction of an SSH connection into the identification line and binary packets."""

    def __init__(self):
        self.buf = b""
        self.banner_done = False

    def feed(self, data):
        """Returns complete units: ('line', bytes) or ('packet', bytes), and keeps the rest."""
        self.buf += data
        out = []
        while True:
            if not self.banner_done:
                end = self.buf.find(b"\n")
                if end < 0:
                    return out
                line, self.buf = self.buf[:end + 1], self.buf[end + 1:]
                self.banner_done = line.startswith(b"SSH-")
                out.append(("line", line))
                continue
            if len(self.buf) < 4:
                return out
            n = struct.unpack(">I", self.buf[:4])[0]
            if n > 35000 or len(self.buf) < 4 + n:
                return out
            packet, self.buf = self.buf[:4 + n], self.buf[4 + n:]
            out.append(("packet", packet))


def payload_of(packet):
    return packet[5:len(packet) - packet[4]]


def client_to_server(client, server, state):
    stream = Stream()
    try:
        while data := client.recv(65536):
            for kind, unit in stream.feed(data):
                if kind == "packet":
                    p = payload_of(unit)
                    if p[:1] == b"\x1e" and len(p) >= 5 and struct.unpack(">I", p[1:5])[0] in (1216, 1249, 1665):
                        state["mlkem"] = True
                server.sendall(unit)
    except OSError:
        pass
    shut(server)


def tamper_signature(unit, half):
    """Changes a byte of the ML-DSA or Ed25519 half of a composite signature in an SSH_MSG_KEX_ECDH_REPLY packet."""
    unit = bytearray(unit)
    pos = 6  # Past the packet length, padding length and message number.
    host_key = bytes(unit[pos + 4:pos + 4 + struct.unpack(">I", unit[pos:pos + 4])[0]])
    if not host_key[4:].startswith(b"ssh-mldsa44-ed25519"):
        return bytes(unit)
    for _ in range(2):  # K_S, then Q_S.
        pos += 4 + struct.unpack(">I", unit[pos:pos + 4])[0]
    pos += 4  # Into the signature blob: string name, then string signature.
    pos += 4 + struct.unpack(">I", unit[pos:pos + 4])[0]
    sig_len = struct.unpack(">I", unit[pos:pos + 4])[0]
    pos += 4
    unit[pos + (100 if half == "mldsa" else sig_len - 1)] ^= 0x01
    return bytes(unit)


def server_to_client(server, client, state):
    stream = Stream()
    try:
        while data := server.recv(65536):
            for kind, unit in stream.feed(data):
                if kind == "packet" and state["mode"] and payload_of(unit)[:1] == b"\x1f":
                    unit = tamper_signature(unit, state["mode"])
                elif kind == "packet" and state["mlkem"] and payload_of(unit)[:1] == b"\x1f":
                    unit = bytearray(unit)
                    host_key_len = struct.unpack(">I", unit[6:10])[0]
                    unit[10 + host_key_len + 4] ^= 0x01  # The first byte of the ML-KEM ciphertext.
                    unit = bytes(unit)
                client.sendall(unit)
    except OSError:
        pass
    shut(client)


def shut(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def handle(client, server_port, mode):
    try:
        server = socket.create_connection(("127.0.0.1", server_port), timeout=5)
    except OSError:
        client.close()
        return
    server.settimeout(None)
    state = {"mlkem": False, "mode": mode}
    t = threading.Thread(target=server_to_client, args=(server, client, state), daemon=True)
    t.start()
    client_to_server(client, server, state)
    t.join(5)
    client.close()
    server.close()


def main():
    listen_port, server_port = int(sys.argv[1]), int(sys.argv[2])
    mode = sys.argv[3] if len(sys.argv) > 3 else None
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", listen_port))
    listener.listen(8)
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=handle, args=(conn, server_port, mode), daemon=True).start()


if __name__ == "__main__":
    main()
