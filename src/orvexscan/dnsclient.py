"""Minimal DNS stub client (TXT and DS) with strict response validation."""

import secrets
import socket
import struct

TXT, DS = 16, 43


class DnsError(Exception):
    pass


def build_query(name: str, qtype: int, ident: int) -> bytes:
    try:
        labels = [label.encode("idna") for label in name.rstrip(".").split(".")]
    except UnicodeError as exc:
        raise DnsError(f"invalid name: {name}") from exc
    if not all(0 < len(label) < 64 for label in labels):
        raise DnsError(f"invalid name: {name}")
    question = b"".join(bytes([len(label)]) + label for label in labels) + b"\0"
    return struct.pack(">6H", ident, 0x0100, 1, 0, 0, 0) + question + struct.pack(">2H", qtype, 1)


def _read_name(data: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    end, jumps = None, 0
    while True:
        length = data[offset]
        if length & 0xC0 == 0xC0:
            end = offset + 2 if end is None else end
            offset = (length & 0x3F) << 8 | data[offset + 1]
            jumps += 1
            if jumps > 20:
                raise DnsError("compression loop")
        elif length == 0:
            return ".".join(labels).lower(), offset + 1 if end is None else end
        else:
            labels.append(data[offset + 1 : offset + 1 + length].decode("ascii", "replace"))
            offset += 1 + length


def parse_response(data: bytes, name: str, qtype: int, ident: int) -> list[str]:
    try:
        rid, flags, questions, answers, _, _ = struct.unpack_from(">6H", data)
        if rid != ident or not flags & 0x8000 or questions != 1:
            raise DnsError("unexpected response")
        qname, offset = _read_name(data, 12)
        if qname != name.rstrip(".").lower() or struct.unpack_from(">2H", data, offset) != (qtype, 1):
            raise DnsError("response does not match the question")
        rcode = flags & 0x000F
        if rcode == 3:
            return []
        if rcode:
            raise DnsError(f"server error {rcode}")
        offset += 4
        records = []
        for _ in range(answers):
            _, offset = _read_name(data, offset)
            rtype, _, _, length = struct.unpack_from(">2HIH", data, offset)
            offset += 10
            rdata = data[offset : offset + length]
            if len(rdata) != length:
                raise DnsError("truncated record")
            offset += length
            if rtype != qtype:
                continue
            if qtype == TXT:
                parts, i = [], 0
                while i < length:
                    parts.append(rdata[i + 1 : i + 1 + rdata[i]])
                    i += 1 + rdata[i]
                records.append(b"".join(parts).decode("utf-8", "replace"))
            else:
                records.append(rdata.hex())
        return records
    except (IndexError, struct.error) as exc:
        raise DnsError("malformed response") from exc


def system_nameserver(path: str = "/etc/resolv.conf") -> str:
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                fields = line.split()
                if len(fields) > 1 and fields[0] == "nameserver":
                    return fields[1]
    except OSError:
        pass
    raise DnsError("no system resolver found; pass --resolver")


def _receive_exactly(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise DnsError("connection closed")
        data += chunk
    return data


def query(name: str, qtype: int, server: str, timeout: float = 5.0, port: int = 53) -> list[str]:
    ident = secrets.randbits(16)
    packet = build_query(name, qtype, ident)
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as udp:
            udp.settimeout(timeout)
            udp.connect((server, port))
            udp.send(packet)
            data = udp.recv(4096)
        if len(data) > 2 and data[2] & 0x02:  # truncated: retry over TCP
            with socket.create_connection((server, port), timeout) as tcp:
                tcp.sendall(struct.pack(">H", len(packet)) + packet)
                data = _receive_exactly(tcp, struct.unpack(">H", _receive_exactly(tcp, 2))[0])
    except OSError as exc:
        raise DnsError(f"query failed: {exc}") from exc
    return parse_response(data, name, qtype, ident)
