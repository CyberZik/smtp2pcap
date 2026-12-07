import typer
from .config import NetworkConfig
from .parser import load_input
from .engine import generate_pcap
from .batch import process_directory

app = typer.Typer(help="Generate offline packet-level SMTP PCAPs from SMTP scripts.")

def make_config(src_ip, dst_ip, src_mac, dst_mac, src_port, dst_port, segment_size, ttl, start_time):
    return NetworkConfig(src_ip=src_ip, dst_ip=dst_ip, src_mac=src_mac, dst_mac=dst_mac,
                         src_port=src_port, dst_port=dst_port, segment_size=segment_size, ttl=ttl, start_time=start_time)

@app.command()
def generate(input_file: str = typer.Argument(..., help="Client-side SMTP script (.txt/.smtp)"),
             output: str = typer.Option("output.pcap", "--output", "-o"),
             src_ip: str = typer.Option("192.0.2.10"), dst_ip: str = typer.Option("192.0.2.25"),
             src_mac: str = typer.Option("02:00:00:00:00:10"), dst_mac: str = typer.Option("02:00:00:00:00:25"),
             src_port: int = typer.Option(49152), dst_port: int = typer.Option(25),
             segment_size: int = typer.Option(1460, min=1, max=65535), ttl: int = typer.Option(64, min=1, max=255),
             start_time: float = typer.Option(1700000000.0)):
    """Generate one offline PCAP."""
    cfg = make_config(src_ip, dst_ip, src_mac, dst_mac, src_port, dst_port, segment_size, ttl, start_time)
    packets = generate_pcap(load_input(input_file), output, cfg)
    typer.echo(f"Created {output}: {len(packets)} packets")

@app.command()
def batch(input_dir: str = typer.Argument(...), output_dir: str = typer.Option("output", "--output", "-o"),
          combined: bool = typer.Option(False, "--combined"),
          src_ip: str = typer.Option("192.0.2.10"), dst_ip: str = typer.Option("192.0.2.25"),
          src_mac: str = typer.Option("02:00:00:00:00:10"), dst_mac: str = typer.Option("02:00:00:00:00:25"),
          src_port: int = typer.Option(49152), dst_port: int = typer.Option(25),
          segment_size: int = typer.Option(1460)):
    """Generate one PCAP per input and optionally a combined capture."""
    cfg = NetworkConfig(src_ip=src_ip, dst_ip=dst_ip, src_mac=src_mac, dst_mac=dst_mac,
                        src_port=src_port, dst_port=dst_port, segment_size=segment_size)
    report = process_directory(input_dir, output_dir, cfg, combined)
    typer.echo(f"Processed {len(report)} files into {output_dir}")

if __name__ == "__main__":
    app()
