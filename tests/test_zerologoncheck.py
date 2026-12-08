import argparse
import struct

from zerologoncheck import _smb as smb
from zerologoncheck import cli


def args(**kw):
    a = argparse.Namespace(user=None, password=None, domain="", hashes=None, smb_port=445, timeout=1, dc_name="DC01", max_attempts=50)
    a.__dict__.update(kw)
    return a


def wstr_at(b, p):
    mx, off, n = struct.unpack_from("<III", b, p)
    s = b[p + 12:p + 12 + 2 * n].decode("utf-16-le").rstrip("\x00")
    q = p + 12 + 2 * n
    return s, q + (4 - q % 4) % 4


def test_authenticate3_stub_layout():
    b = cli.authenticate3_stub("DC01")
    assert struct.unpack_from("<I", b, 0)[0] == 0x00020000
    primary, p = wstr_at(b, 4)
    account, p = wstr_at(b, p)
    assert (primary, account) == ("\\\\DC01", "DC01$")
    assert struct.unpack_from("<H", b, p)[0] == cli.SERVER_SECURE_CHANNEL
    computer, p = wstr_at(b, p + 4)
    assert computer == "DC01"
    assert b[p:p + 8] == b"\x00" * 8  # the zero credential
    assert struct.unpack_from("<I", b, p + 8)[0] == cli.FLAGS and len(b) == p + 12


def test_req_challenge_stub_zero_challenge():
    b = cli.req_challenge_stub("DC01")
    _, p = wstr_at(b, 4)
    name, p = wstr_at(b, p)
    assert name == "DC01" and b[p:] == b"\x00" * 8


class FakeNL:
    def __init__(self, statuses):
        self.statuses = list(statuses)
        self.calls = 0
        self.closed = False

    def attempt(self, dc):
        self.calls += 1
        return self.statuses.pop(0) if self.statuses else cli.STATUS_ACCESS_DENIED

    def close(self):
        self.closed = True


def run(monkeypatch, nl, **kw):
    monkeypatch.setattr(cli, "Netlogon", lambda host, a: nl)
    return cli.check("10.0.0.10", args(**kw))


def test_vulnerable_stops_at_first_success(monkeypatch):
    nl = FakeNL([cli.STATUS_ACCESS_DENIED] * 6 + [0])
    rows, findings = run(monkeypatch, nl)
    assert rows[0]["result"] == "VULNERABLE" and rows[0]["attempts"] == 7 and nl.calls == 7 and nl.closed
    assert findings[0].severity == "critical" and findings[0].evidence == {"attempts": 7, "dc": "DC01"}


def test_patched_all_rejected(monkeypatch):
    nl = FakeNL([])
    rows, findings = run(monkeypatch, nl, max_attempts=30)
    assert rows[0]["result"] == "not vulnerable" and nl.calls == 30 and not findings


def test_enforcement_status_stops_early(monkeypatch):
    rows, findings = run(monkeypatch, FakeNL([0xC000018B]))
    assert rows[0]["result"] == "not vulnerable" and rows[0]["attempts"] == 1 and not findings


def test_pipe_unreachable(monkeypatch):
    def boom(host, a):
        raise smb.SMBError(0xC0000022, "tree connect")
    monkeypatch.setattr(cli, "Netlogon", boom)
    rows, findings = cli.check("10.0.0.10", args())
    assert rows[0]["result"] == "not tested" and not findings


def test_name_unknown(monkeypatch):
    monkeypatch.setattr(cli.ntlminfo, "via_smb", lambda *a: None)
    rows, _ = cli.check("10.0.0.10", args(dc_name=None))
    assert rows[0]["result"] == "not tested" and "dc-name" in rows[0]["detail"]


def test_status_of():
    assert cli.status_of(b"\x00" * 16 + struct.pack("<I", 0xC0000022)) == 0xC0000022
