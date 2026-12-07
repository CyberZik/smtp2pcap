from __future__ import annotations
from dataclasses import dataclass
from scapy.all import Ether, IP, TCP, Raw, wrpcap
from .config import NetworkConfig
from .parser import SMTPAction

@dataclass
class Direction:
    seq: int
    ack: int

class PacketBuilder:
    """Build a deterministic, offline, bidirectional Ethernet/IPv4/TCP trace."""
    def __init__(self, cfg: NetworkConfig):
        self.cfg = cfg
        self.packets = []
        self.client = Direction(seq=100000, ack=0)
        self.server = Direction(seq=500000, ack=0)
        self.t = cfg.start_time
        self.ip_id = cfg.ip_id_start

    def _packet(self, from_client: bool, flags: str, payload: bytes = b"", options=None):
        src_ip, dst_ip = (self.cfg.src_ip, self.cfg.dst_ip) if from_client else (self.cfg.dst_ip, self.cfg.src_ip)
        src_mac, dst_mac = (self.cfg.src_mac, self.cfg.dst_mac) if from_client else (self.cfg.dst_mac, self.cfg.src_mac)
        sport, dport = (self.cfg.src_port, self.cfg.dst_port) if from_client else (self.cfg.dst_port, self.cfg.src_port)
        own = self.client if from_client else self.server
        peer = self.server if from_client else self.client
        pkt = Ether(src=src_mac, dst=dst_mac) / IP(src=src_ip, dst=dst_ip, ttl=self.cfg.ttl, id=self.ip_id) / TCP(
            sport=sport, dport=dport, seq=own.seq, ack=peer.seq, flags=flags,
            window=self.cfg.window, options=options or []
        )
        if payload:
            pkt = pkt / Raw(load=payload)
        pkt.time = self.t
        self.packets.append(pkt)
        self.t += self.cfg.inter_packet_delay
        self.ip_id = (self.ip_id + 1) % 65536
        own.seq += len(payload) + (1 if "S" in flags else 0) + (1 if "F" in flags else 0)
        return pkt

    def _data(self, from_client: bool, data: bytes):
        size = max(1, self.cfg.segment_size)
        for offset in range(0, len(data), size):
            self._packet(from_client, "PA", data[offset:offset + size])
            self._packet(not from_client, "A")

    def handshake(self):
        self._packet(True, "S", options=[("MSS", self.cfg.mss), ("SAckOK", b""), ("Timestamp", (1, 0)), ("WScale", 7)])
        self._packet(False, "SA", options=[("MSS", self.cfg.mss), ("SAckOK", b""), ("Timestamp", (1, 1)), ("WScale", 7)])
        self._packet(True, "A")

    def close(self):
        self._packet(True, "FA")
        self._packet(False, "A")
        self._packet(False, "FA")
        self._packet(True, "A")

    def server_line(self, line: str):
        self._data(False, (line + "\r\n").encode("ascii", errors="replace"))

    def client_line(self, line: str):
        self._data(True, (line + "\r\n").encode("utf-8"))

    def run(self, actions: list[SMTPAction]):
        self.handshake()
        self.server_line("220 mail.example.test ESMTP smtp2pcap ready")
        for action in actions:
            cmd = action.command
            upper = cmd.upper()
            if cmd == "MESSAGE":
                lines = action.payload.splitlines(keepends=True)
                stuffed = b"".join((b"." + line if line.startswith(b".") else line) for line in lines)
                if stuffed and not stuffed.endswith(b"\r\n"):
                    stuffed += b"\r\n"
                self._data(True, stuffed + b".\r\n")
                self.server_line("250 2.0.0 Message accepted for delivery")
                continue
            self.client_line(cmd)
            if upper.startswith("EHLO"):
                for line in ("250-mail.example.test", "250-8BITMIME", "250-SIZE 35882577", "250-PIPELINING", "250 HELP"):
                    self.server_line(line)
            elif upper.startswith("HELO"):
                self.server_line("250 mail.example.test")
            elif upper.startswith("MAIL FROM:"):
                self.server_line("250 2.1.0 Sender accepted")
            elif upper.startswith("RCPT TO:"):
                self.server_line("250 2.1.5 Recipient accepted")
            elif upper == "DATA":
                self.server_line("354 End data with <CRLF>.<CRLF>")
            elif upper == "RSET":
                self.server_line("250 2.0.0 Reset")
            elif upper == "NOOP":
                self.server_line("250 2.0.0 OK")
            elif upper == "QUIT":
                self.server_line("221 2.0.0 Bye")
                break
            elif upper.startswith("AUTH"):
                self.server_line("535 5.7.8 Authentication credentials invalid")
            elif upper == "STARTTLS":
                self.server_line("454 4.7.0 TLS not available in offline simulator")
            else:
                self.server_line("502 5.5.2 Command not implemented")
        self.close()
        return self.packets

def generate_pcap(actions: list[SMTPAction], output: str, cfg: NetworkConfig | None = None):
    builder = PacketBuilder(cfg or NetworkConfig())
    packets = builder.run(actions)
    wrpcap(output, packets)
    return packets
