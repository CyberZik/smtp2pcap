from __future__ import annotations
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import Iterable

def add_attachments_to_smtp_script(script: str, attachments: Iterable[tuple[str, bytes, str]]) -> str:
    """Add uploaded files to the message after DATA and return an SMTP script."""
    normalized = script.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    try:
        data_index = next(i for i, line in enumerate(lines) if line.strip().upper() == "DATA")
    except StopIteration as exc:
        raise ValueError("The SMTP input must contain a DATA command before attachments can be added.") from exc
    command_lines = lines[:data_index]
    message_lines = lines[data_index + 1:]
    if message_lines and message_lines[-1] == "":
        message_lines.pop()
    if "." in message_lines:
        message_lines = message_lines[:message_lines.index(".")]
    raw_message = "\r\n".join(message_lines).encode("utf-8")
    if raw_message and not raw_message.endswith(b"\r\n"):
        raw_message += b"\r\n"
    message = BytesParser(policy=policy.SMTP).parsebytes(raw_message)
    for filename, content, mime_type in attachments:
        maintype, subtype = mime_type.split("/", 1) if "/" in mime_type else ("application", "octet-stream")
        message.add_attachment(content, maintype=maintype, subtype=subtype, filename=Path(filename).name)
    serialized = message.as_bytes(policy=policy.SMTP).decode("ascii", errors="replace")
    return "\n".join(command_lines + ["DATA", serialized.replace("\r\n", "\n").rstrip("\n")]) + "\n"
