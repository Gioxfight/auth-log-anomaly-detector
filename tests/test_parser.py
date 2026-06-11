from analyzer.parser import parse_line

SSH_OK = "Jun 11 09:15:35 webserver sshd[1235]: Accepted password for giovanni from 10.0.0.5 port 50122 ssh2"
SUDO = "Jun 11 09:16:01 webserver sudo:   giovanni : TTY=pts/0 ; PWD=/home/giovanni ; COMMAND=/usr/bin/apt update"
JUNK = "Jun 11 09:16:02 webserver CRON[123]: pam_unix(cron:session): session opened for user root"


def test_parse_ssh_success():
    row = parse_line(SSH_OK, year=2026)
    assert row["event"] == "ssh_success"
    assert row["user"] == "giovanni"
    assert row["ip"] == "10.0.0.5"
    assert row["ts"].year == 2026


def test_parse_sudo_command():
    row = parse_line(SUDO, year=2026)
    assert row["event"] == "sudo_command"
    assert row["command"] == "/usr/bin/apt update"
    assert row["ip"] is None


def test_junk_line_is_ignored():
    assert parse_line(JUNK, year=2026) is None
