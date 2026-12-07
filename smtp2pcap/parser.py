from dataclasses import dataclass
from pathlib import Path

@dataclass
class SMTPAction:
    command: str
    payload: bytes = b""

COMMANDS = ("EHLO", "HELO", "MAIL FROM:", "RCPT TO:", "DATA", "RSET", "NOOP", "QUIT", "VRFY", "EXPN", "HELP", "AUTH", "STARTTLS")

def _is_command(line: str) -> bool:
    upper = line.upper()
    return any(upper == c or upper.startswith(c) for c in COMMANDS)

def parse_smtp_input(data: str) -> list[SMTPAction]:
    lines = data.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    actions: list[SMTPAction] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        upper = line.upper()
        if upper == "DATA":
            actions.append(SMTPAction("DATA"))
            i += 1
            body_lines = []
            while i < len(lines):
                if lines[i] == ".":
                    i += 1
                    break
                body_lines.append(lines[i])
                i += 1
            payload = "\r\n".join(body_lines).encode("utf-8")
            if body_lines:
                payload += b"\r\n"
            actions.append(SMTPAction("MESSAGE", payload))
            continue
        if _is_command(line):
            actions.append(SMTPAction(line.strip()))
        else:
            raise ValueError(f"Unexpected line outside DATA at line {i+1}: {line!r}. Expected an SMTP command such as MAIL FROM, RCPT TO, DATA or QUIT.")
        i += 1
    if not any(a.command.upper().startswith(("EHLO", "HELO")) for a in actions):
        actions.insert(0, SMTPAction("EHLO smtp2pcap.example.test"))
    return actions

def load_input(path: str | Path) -> list[SMTPAction]:
    return parse_smtp_input(Path(path).read_text(encoding="utf-8"))
