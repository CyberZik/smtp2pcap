from dataclasses import dataclass

@dataclass
class NetworkConfig:
    # Documentation-only IP ranges and locally administered MACs are safe defaults.
    src_ip: str = "192.0.2.10"
    dst_ip: str = "192.0.2.25"
    src_mac: str = "02:00:00:00:00:10"
    dst_mac: str = "02:00:00:00:00:25"
    src_port: int = 49152
    dst_port: int = 25
    ttl: int = 64
    window: int = 64240
    ip_id_start: int = 1
    mss: int = 1460
    segment_size: int = 1460
    start_time: float = 1_700_000_000.0
    inter_packet_delay: float = 0.001

DEFAULTS = NetworkConfig()
