from email import policy
from email.parser import BytesParser
from smtp2pcap.mime_builder import add_attachments_to_smtp_script
from smtp2pcap.parser import parse_smtp_input

def test_adds_multiple_mime_attachments():
    script = ("MAIL FROM:<sender@example.test>\nRCPT TO:<recipient@example.test>\nDATA\n"
              "From: sender@example.test\nTo: recipient@example.test\nSubject: attachment test\n"
              "Content-Type: text/plain; charset=UTF-8\n\nSee attached.\n")
    updated = add_attachments_to_smtp_script(script, [
        ("sample.png", b"PNGDATA", "image/png"), ("sample.zip", b"ZIPDATA", "application/zip")])
    actions = parse_smtp_input(updated)
    payload = next(action.payload for action in actions if action.command == "MESSAGE")
    message = BytesParser(policy=policy.default).parsebytes(payload)
    assert message.is_multipart()
    attachments = {part.get_filename(): part.get_payload(decode=True) for part in message.iter_attachments()}
    assert attachments == {"sample.png": b"PNGDATA", "sample.zip": b"ZIPDATA"}

def test_requires_data_command():
    try:
        add_attachments_to_smtp_script("MAIL FROM:<a@example.test>\n", [("x.txt", b"x", "text/plain")])
    except ValueError as exc:
        assert "DATA" in str(exc)
    else:
        raise AssertionError("Expected ValueError for missing DATA")
