# smtp2pcap

**smtp2pcap** is an offline SMTP conversation and packet-level PCAP generator for protocol testing, IDS/IPS validation, and reproducible network-security labs.

It provides a browser-based UI for pasting SMTP scripts, attaching files to MIME emails, configuring packet metadata, and downloading generated PCAP files. It also includes a CLI for repeatable workflows.

> **Safety:** smtp2pcap constructs PCAP files offline. It does not open SMTP connections, send email, or transmit generated packets. Use generated captures only in authorized testing environments.

## Features
- Paste client-side SMTP conversations into the web UI.
- Attach PNG, JPG/JPEG, ZIP, PDF, DOCX, XLSX and other files as MIME parts.
- Construct Ethernet, IPv4 and TCP packets directly with Scapy.
- Generate bidirectional SMTP exchanges with synthetic server responses.
- Configure IPs, MACs, ports, TTL, TCP window, payload segmentation and timestamps.
- Download PCAPs from the UI.
- Batch-generate individual and combined PCAPs using the CLI.
- Synthetic network defaults when values are omitted.

## Default packet values
| Field | Default |
|---|---|
| Source IPv4 | `192.0.2.10` |
| Destination IPv4 | `192.0.2.25` |
| Source MAC | `02:00:00:00:00:10` |
| Destination MAC | `02:00:00:00:00:25` |
| Source TCP port | `49152` |
| Destination TCP port | `25` |
| TTL | `64` |
| TCP window | `64240` |
| TCP MSS / segment size | `1460` |

The IPv4 addresses are reserved for documentation (RFC 5737). MAC addresses are locally administered unicast addresses. These are synthetic PCAP values, not the host's actual network addresses.

## Requirements
- Python 3.10+
- Windows, Linux or macOS
- Wireshark/TShark recommended for inspection

## Installation

### Windows PowerShell
```powershell
git clone https://github.com/CyberZik/smtp2pcap.git
cd smtp2pcap
py -3 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e .
```

If PowerShell blocks activation, use CMD: `.venv\Scripts\activate.bat`.

### Linux / macOS
```bash
git clone https://github.com/CyberZik/smtp2pcap.git
cd smtp2pcap
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e .
```

## Launch the web UI
```bash
streamlit run app.py
```
Open the local URL printed by Streamlit, normally `http://localhost:8501`.

### Web UI workflow
1. Paste a client-side SMTP script into the editor.
2. Add one or more image, document, archive or other attachments.
3. Configure network fields in the sidebar or keep the synthetic defaults.
4. Choose an output filename and click **Generate PCAP**.
5. Download the PCAP and inspect it in Wireshark.

Attachments are added as MIME parts in the SMTP DATA payload and are normally base64 encoded by the email package.

## SMTP input example
```text
MAIL FROM:<sender@example.test>
RCPT TO:<support@example.test>
DATA
From: External Sender <sender@example.test>
To: Support <support@example.test>
Cc: "Jane Example" <jane@example.test>
Subject: Support request
Content-Type: text/plain; charset=UTF-8

Please help with this issue.
```

If EHLO/HELO is absent, an EHLO is inserted. The message ends at EOF or at a line containing only `.`; the packet engine adds the SMTP DATA terminator and dot-stuffs leading periods.

## CLI usage
Generate one PCAP:
```bash
smtp2pcap generate examples/basic_email.smtp -o basic_email.pcap
```

Override network values:
```bash
smtp2pcap generate examples/basic_email.smtp -o custom.pcap \
  --src-ip 198.51.100.10 --dst-ip 198.51.100.25 \
  --src-mac 02:11:22:33:44:55 --dst-mac 02:aa:bb:cc:dd:ee \
  --src-port 51000 --dst-port 25 --segment-size 512
```

Batch process inputs:
```bash
smtp2pcap batch ./inputs -o ./output --combined
```

## Inspecting PCAPs
Wireshark display filters:
- `smtp`
- `tcp.port == 25`
- `tcp.stream eq 0`

TShark:
```bash
tshark -r basic_email.pcap -q -z conv,tcp
tshark -r basic_email.pcap -Y 'tcp.port == 25'
```

## Development and tests
```bash
pip install -e ".[dev]"
pytest -v
```

## Architecture and limitations
- `app.py`: Streamlit web UI.
- `smtp2pcap/parser.py`: SMTP script parser.
- `smtp2pcap/mime_builder.py`: MIME attachment builder.
- `smtp2pcap/engine.py`: Ethernet/IPv4/TCP packet construction.
- `smtp2pcap/config.py`: network defaults and packet configuration.
- `smtp2pcap/batch.py`: batch and combined PCAP processing.

This is an offline packet-trace generator, not a complete TCP/IP stack or live SMTP implementation. Current support is Ethernet + IPv4 + TCP with synthetic SMTP responses and a simple handshake/data/close trace. Retransmissions, overlapping/out-of-order segments, custom flags, IPv6, TLS handshakes and live injection are not implemented. Generated traces are not guaranteed to be accepted by a live TCP endpoint.

## License
MIT. See [LICENSE](LICENSE).
