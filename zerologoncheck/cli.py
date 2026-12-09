"""ZeroLogonCheck — non-destructive test for CVE-2020-1472 (ZeroLogon) on domain controllers.

The test is the one published with the vulnerability: Netlogon NetrServerReqChallenge + NetrServerAuthenticate3 for
the DC's own machine account with an all-zero client challenge and credential, repeated up to 2000 times. An
unpatched DC accepts one of them with probability 1/256 per attempt. The tool stops at the first success and never
calls NetrServerPasswordSet2, so the DC's machine password — and the domain — are left untouched."""
from __future__ import annotations

import functools
import struct

from . import __version__
from . import _core as core
from . import _epm as epm
from . import _ntlminfo as ntlminfo
from . import _smb as smb

NETLOGON_UUID = "12345678-1234-abcd-ef00-01234567cffb"
OP_REQ_CHALLENGE, OP_AUTHENTICATE3 = 4, 26
SERVER_SECURE_CHANNEL = 6
FLAGS = 0x212FFFFF
STATUS_ACCESS_DENIED = 0xC0000022
ALL_DIALECTS = (0x0202, 0x0210, 0x0300, 0x0302, 0x0311)


def _wstr(s: str) -> bytes:
    data = (s + "\x00").encode("utf-16-le")
    n = len(s) + 1
    out = struct.pack("<III", n, 0, n) + data
    return out + b"\x00" * ((4 - len(out) % 4) % 4)


def req_challenge_stub(dc: str) -> bytes:
    return struct.pack("<I", 0x00020000) + _wstr("\\\\" + dc) + _wstr(dc) + b"\x00" * 8


def authenticate3_stub(dc: str) -> bytes:
    return (struct.pack("<I", 0x00020000) + _wstr("\\\\" + dc) + _wstr(dc + "$") + struct.pack("<H2x", SERVER_SECURE_CHANNEL)
            + _wstr(dc) + b"\x00" * 8 + struct.pack("<I", FLAGS))


def status_of(stub: bytes) -> int:
    if len(stub) < 4:
        raise smb.SMBError(0xC0000001, "short Netlogon response")
    return struct.unpack("<I", stub[-4:])[0]


class Netlogon:
    """Netlogon over \\pipe\\netlogon on an (anonymous or authenticated) SMB session."""

    def __init__(self, host: str, args) -> None:
        self.c = smb.SMB2(host, args.smb_port, args.timeout)
        self.c.negotiate(ALL_DIALECTS)
        if args.user:
            nthash = bytes.fromhex(args.hashes.split(":")[-1]) if args.hashes else b""
            self.c.login(args.user, args.password or "", args.domain or "", nthash)
        else:
            self.c.login("", "")
        self.c.enable_signing()
        self.tid = self.c.tree_connect("IPC$").tree_id
        self.fid = self.c.open_pipe(self.tid, "netlogon")
        ok, why = smb.bind_result(self.c.transceive(self.tid, self.fid, smb.dcerpc_bind(NETLOGON_UUID, 1)))
        if not ok:
            raise smb.SMBError(0xC0000001, "netlogon bind: " + why)
        self.call_id = 2

    def call(self, opnum: int, stub: bytes) -> bytes:
        self.call_id += 1
        return smb.dcerpc_stub(self.c.transceive(self.tid, self.fid, smb.dcerpc_request(opnum, stub, self.call_id)))

    def attempt(self, dc: str) -> int:
        st = status_of(self.call(OP_REQ_CHALLENGE, req_challenge_stub(dc)))
        if st != 0:
            raise smb.SMBError(st, "NetrServerReqChallenge")
        return status_of(self.call(OP_AUTHENTICATE3, authenticate3_stub(dc)))

    def close(self) -> None:
        try:
            self.c.close_file(self.tid, self.fid)
        except (smb.SMBError, OSError):
            pass
        self.c.close()


class NetlogonTCP(Netlogon):
    """Netlogon on its dynamic TCP port from the endpoint mapper (ncacn_ip_tcp, no SMB): the transport used when
    anonymous IPC$ / the netlogon pipe is refused or 445 is filtered. ReqChallenge / Authenticate3 need no RPC auth."""

    def __init__(self, host: str, args) -> None:
        ports = epm.tcp_ports(host, NETLOGON_UUID, args.timeout)
        if not ports:
            raise smb.SMBError(0xC0000034, "Netlogon not registered on TCP in the endpoint mapper")
        self.port = ports[0]
        self.rpc = epm.TCPRPC(host, self.port, NETLOGON_UUID, 1, 0, args.timeout)
        if not self.rpc.ok:
            self.rpc.close()
            raise smb.SMBError(0xC0000001, "netlogon TCP bind: " + self.rpc.why)

    def call(self, opnum: int, stub: bytes) -> bytes:
        try:
            return self.rpc.call(opnum, stub)
        except ConnectionError as e:
            raise smb.SMBError(0xC0000001, str(e))

    def close(self) -> None:
        self.rpc.close()


def open_netlogon(host: str, args):
    """The netlogon pipe over SMB first, then the TCP endpoint. Returns (transport, label)."""
    err = None
    if not args.tcp_only:
        try:
            return Netlogon(host, args), "smb"
        except (smb.SMBError, OSError, ConnectionError, struct.error, ValueError) as e:
            err = e
    if args.no_tcp:
        raise err or smb.SMBError(0xC0000001, "no transport")
    try:
        t = NetlogonTCP(host, args)
        return t, "tcp/%d" % t.port
    except (smb.SMBError, OSError, ConnectionError, struct.error, ValueError) as e2:
        raise smb.SMBError(0xC0000001, "SMB: %s; TCP: %s" % (err, e2) if err else str(e2))


def dc_name(host: str, args) -> str:
    if args.dc_name:
        return args.dc_name.upper()
    ch = ntlminfo.via_smb(host, args.smb_port, args.timeout)
    return ch.nb_computer.upper() if ch and ch.nb_computer else ""


def check(host: str, args):
    name = dc_name(host, args)
    row = {"host": host, "dc": name, "attempts": 0, "transport": "", "result": "", "detail": ""}
    if not name:
        row.update(result="not tested", detail="NetBIOS name unknown (use --dc-name)")
        return [row], []
    try:
        nl, transport = open_netlogon(host, args)
    except (smb.SMBError, OSError, ConnectionError, struct.error, ValueError) as e:
        row.update(result="not tested", detail="Netlogon unreachable: %s" % e)
        return [row], []
    row["transport"] = transport
    findings = []
    try:
        last = None
        for i in range(1, args.max_attempts + 1):
            st = nl.attempt(name)
            row["attempts"] = i
            last = st
            if st == 0:
                row.update(result="VULNERABLE", detail="NetrServerAuthenticate3 with a zero credential succeeded on attempt %d" % i)
                findings.append(core.Finding(host, 445, "zerologon", "ZeroLogon (CVE-2020-1472): %s accepts a zero Netlogon credential" % name,
                                             "critical",
                                             "Authenticating as the DC's own machine account (%s$) with an all-zero client credential "
                                             "succeeded after %d attempt(s). An attacker on the network can set the DC's machine "
                                             "password to empty and take over the domain (DCSync) without any credentials. The test "
                                             "did not change the password." % (name, i),
                                             remediation="Install the August 2020 (or later) cumulative update and keep "
                                             "FullSecureChannelProtection enforcement (default since February 2021); investigate "
                                             "event 5829 / 5827 for non-compliant devices.", evidence={"attempts": i, "dc": name}))
                break
            if st != STATUS_ACCESS_DENIED:
                row.update(result="not vulnerable", detail="unexpected status 0x%08x: secure channel enforcement" % st)
                break
        else:
            row.update(result="not vulnerable", detail="%d zero-credential attempts rejected (0x%08x)" % (args.max_attempts, last or 0))
    except (smb.SMBError, OSError, ConnectionError, struct.error) as e:
        row.update(result="error" if not row["attempts"] else "not vulnerable",
                   detail="%s after %d attempt(s)" % (e, row["attempts"]))
    finally:
        nl.close()
    return [row], findings


async def run(args) -> int:
    targets = core.build_targets(args, services=("smb", "microsoft-ds", "ldap", "kerberos"), ports=(445, 389, 88))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("zerologoncheck", __version__, targets=len(hosts))
    res = await core.run_all(hosts, functools.partial(check, args=args), min(args.concurrency, 8), args.rate, args.quiet, "dcs")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("dc", "DC"), ("attempts", "ATTEMPTS"), ("transport", "TRANSPORT"), ("result", "RESULT"), ("detail", "DETAIL")]


def parser():
    p = core.base_parser("zerologoncheck", "Non-destructive ZeroLogon (CVE-2020-1472) test for domain controllers: zero-credential "
                         "Netlogon authentication only, the machine password is never changed.", __version__,
                         epilog="examples:\n  zerologoncheck 10.0.0.10\n  zerologoncheck --from hosts.json -o zerologon.json")
    a = p.add_argument_group("credentials (optional, when anonymous IPC$ is refused)")
    a.add_argument("-u", "--user")
    a.add_argument("-p", "--password")
    a.add_argument("-d", "--domain", default="")
    a.add_argument("-H", "--hashes")
    g = p.add_argument_group("options")
    g.add_argument("--dc-name", help="NetBIOS name of the DC (default: read from the NTLM challenge)")
    g.add_argument("--max-attempts", type=int, default=2000, help="attempts before concluding 'not vulnerable' (default %(default)s)")
    g.add_argument("--smb-port", type=int, default=445)
    g.add_argument("--tcp-only", action="store_true", help="use Netlogon on its TCP endpoint (endpoint mapper) only, not the SMB pipe")
    g.add_argument("--no-tcp", action="store_true", help="do not fall back to the TCP endpoint when the SMB pipe is unreachable")
    p.set_defaults(timeout=5.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
