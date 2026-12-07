from smtp2pcap.parser import parse_smtp_input

def test_basic_email_parser():
    actions = parse_smtp_input("MAIL FROM:<a@b.test>\nRCPT TO:<c@d.test>\nDATA\nSubject: hi\n\nbody\n")
    assert actions[0].command.startswith("EHLO ")
    assert any(a.command == "DATA" for a in actions)
    msg = next(a for a in actions if a.command == "MESSAGE")
    assert b"Subject: hi" in msg.payload
