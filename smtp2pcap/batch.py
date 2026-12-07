from pathlib import Path
from scapy.all import wrpcap
from .config import NetworkConfig
from .parser import load_input
from .engine import generate_pcap

def process_directory(input_dir: str, output_dir: str, cfg: NetworkConfig | None = None, combined: bool = False):
    src, out = Path(input_dir), Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    files = sorted(p for p in src.iterdir() if p.is_file() and p.suffix.lower() in {".txt", ".smtp"})
    if not files:
        raise ValueError(f"No .txt or .smtp input files found in {src}")
    all_packets, report = [], []
    for index, path in enumerate(files):
        target = out / f"{path.stem}.pcap"
        local_cfg = cfg or NetworkConfig()
        if cfg is not None:
            from dataclasses import replace
            local_cfg = replace(cfg, src_port=min(65535, cfg.src_port + index), start_time=cfg.start_time + index * 10.0)
        packets = generate_pcap(load_input(path), str(target), local_cfg)
        all_packets.extend(packets)
        report.append({"input": str(path), "output": str(target), "packets": len(packets), "status": "ok"})
    if combined:
        wrpcap(str(out / "combined.pcap"), all_packets)
    import json
    (out / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report
