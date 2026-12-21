#!/usr/bin/env python3
"""Zero-dependency Python 3 plugin proving cross-language 24B UDS interoperability."""
import socket, struct, sys

HDR = struct.Struct("<2sBBHHIIQ")

def send_frame(sock, kind, topic_id, seq, payload=b""):
    sock.sendall(HDR.pack(b"SK", 1, kind, 0, 0, topic_id, len(payload), seq) + payload)

def recv_frame(sock):
    raw = b""
    while len(raw) < 24:
        chunk = sock.recv(24 - len(raw))
        if not chunk: raise EOFError("eof")
        raw += chunk
    _, _, kind, _, _, tid, plen, seq = HDR.unpack(raw)
    pl = b""
    while len(pl) < plen:
        pl += sock.recv(plen - len(pl))
    return kind, tid, seq, pl

if __name__ == "__main__":
    sock_path, ticket_hex, topic = sys.argv[1], sys.argv[2], sys.argv[3]
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock_path)
    send_frame(s, 2, 0, 1, bytes.fromhex(ticket_hex))  # Auth
    assert recv_frame(s)[0] == 6  # Ack
    t_bytes = topic.encode("ascii")
    send_frame(s, 4, 0, 2, bytes([len(t_bytes)]) + t_bytes + struct.pack("<Q", 5000))  # Sub(Since 5s)
    assert recv_frame(s)[0] == 6
    send_frame(s, 3, 0, 3, bytes([len(t_bytes)]) + t_bytes)  # BindPub
    _, tid, _, _ = recv_frame(s)
    send_frame(s, 1, tid, 0, b"py-hello")  # Data
    kind, _, _, pl = recv_frame(s)
    assert kind == 1 and pl == b"py-hello", (kind, pl)
    print("PYTHON_E2E_OK")
