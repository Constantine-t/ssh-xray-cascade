"""Server-side installer for a dedicated pair of Debian/Ubuntu hosts."""

import base64
import hashlib
import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import sys
import tempfile
import time
import uuid
import zipfile
from pathlib import Path

BASE = Path("/opt/ssh-xray-cascade")
ETC = Path("/etc/ssh-xray-cascade")
UNIT = "ssh-xray-cascade.service"
CRED = "/run/credentials/" + UNIT + "/"
BIN = BASE / "xray"
STATE = ETC / "state.json"
CFG = ETC / "config.json"
VERSION = "26.12.22"
ASSETS = {
    "x86_64": (
        "64",
        "70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e",
    ),
    "aarch64": (
        "arm64-v8a",
        "8285bb6947cd549abdee391ec022860bdf1230a410b4fc57bd2ecbedbe9c4bd6",
    ),
}
PORT = 18443


def validate(site):
    if not all(isinstance(site.get(k), str) for k in ("entry", "exit")):
        raise ValueError("entry and exit must be IPv4 strings")
    ips = [ipaddress.IPv4Address(site[k]) for k in ("entry", "exit")]
    if ips[0] == ips[1] or any(
        ip.is_loopback or ip.is_unspecified or ip.is_multicast for ip in ips
    ):
        raise ValueError("two different VPS addresses required")
    for k in ("ssh_port", "exit_ssh_port", "link_port"):
        if type(site[k]) is not int or not 1 <= site[k] <= 65535:
            raise ValueError(k)
    if site["exit_ssh_port"] == site["link_port"] or site["ssh_port"] == PORT:
        raise ValueError("SSH port conflict")


def account(name):
    if not re.fullmatch("[a-z][a-z0-9_]{0,19}", name):
        raise ValueError(
            "use 1-20 lowercase letters, digits or _, starting with a letter"
        )
    return "scd_" + name


def restrictions(name):
    return f"""Match User {account(name)}
    AuthenticationMethods publickey
    AllowTcpForwarding local
    PermitOpen 127.0.0.1:{PORT}
    AllowStreamLocalForwarding no
    MaxSessions 0
    PermitTTY no
    AllowAgentForwarding no
    X11Forwarding no
Match all
"""


def config(role, state):
    validate(state)
    entry = role == "entry"
    users = list(state["devices"].values()) if entry else [state["bridge"]]
    stream = {"network": "tcp"}
    if not entry:
        stream.update(
            security="tls",
            tlsSettings={
                "minVersion": "1.3",
                "certificates": [
                    {"certificateFile": CRED + "exit.crt", "keyFile": CRED + "exit.key"}
                ],
            },
        )
    inbound = {
        "listen": "127.0.0.1" if entry else "0.0.0.0",
        "port": PORT if entry else state["link_port"],
        "protocol": "vless",
        "settings": {"users": [{"id": u} for u in users], "decryption": "none"},
        "streamSettings": stream,
    }
    if entry:
        inbound["sniffing"] = {"enabled": True, "destOverride": ["http", "tls", "quic"]}
    blocked = [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "224.0.0.0/3",
        "::/0",
        state["entry"] + "/32",
        state["exit"] + "/32",
    ]
    deny = {
        "tag": "deny",
        "protocol": "freedom",
        "settings": {"firewall": [{"action": "block", "delay": "0"}]},
    }
    direct = {
        "tag": "local",
        "protocol": "freedom",
        "streamSettings": {"sockopt": {"domainStrategy": "UseIPv4"}},
        "settings": {"firewall": [{"action": "block", "ip": blocked, "delay": "0"}]},
    }

    def rule(tag, **conditions):
        return dict(type="field", outboundTag=tag, **conditions)

    rules = [rule("deny", ip=blocked), rule("deny", port="25,465,587")]
    if entry:
        remote = {
            "tag": "exit",
            "protocol": "vless",
            "settings": {
                "address": state["exit"],
                "port": state["link_port"],
                "id": state["bridge"],
                "encryption": "none",
            },
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {
                    "minVersion": "1.3",
                    "serverName": "exit.cascade.invalid",
                    "pinnedPeerCertSha256": state["pin"],
                },
            },
        }
        out = [remote, direct, deny]
        rules.extend(
            [
                rule("exit", port="53,853"),
                rule("exit", domain=["domain:" + s for s in state.get("foreign", [])]),
                rule("local", domain=["domain:" + s for s in state.get("local", [])]),
            ]
        )
        rules = [r for r in rules if r.get("domain") != []]
        if state.get("cidrs"):
            rules.append(rule("local", ip=state["cidrs"]))
    else:
        out = [deny, direct]
        rules.append(rule("local", source=[state["entry"] + "/32"], network="tcp,udp"))
    return {
        "log": {"loglevel": "error", "access": "none"},
        "inbounds": [inbound],
        "outbounds": out,
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def save(path, data, mode=0o600):
    tmp = path.with_suffix(path.suffix + ".new")
    tmp.write_bytes(data if isinstance(data, bytes) else data.encode())
    tmp.chmod(mode)
    tmp.replace(path)


def install_binary():
    asset, checksum = ASSETS[platform.machine()]
    url = f"https://github.com/XTLS/Xray-core/releases/download/v{VERSION}/Xray-linux-{asset}.zip"
    with tempfile.TemporaryDirectory() as temp:
        archive = Path(temp) / "release.zip"
        run(
            "curl",
            "-fsSL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--retry",
            "2",
            "--max-time",
            "180",
            url,
            "-o",
            archive,
        )
        if hashlib.sha256(archive.read_bytes()).hexdigest() != checksum:
            raise RuntimeError("release SHA-256 mismatch")
        with zipfile.ZipFile(archive) as z:
            save(BIN, z.read("xray"), 0o755)
    run(BIN, "version")


def unit(role):
    extra = "CapabilityBoundingSet="
    if role == "exit":
        extra = f"""LoadCredential=exit.key:{ETC}/exit.key
LoadCredential=exit.crt:{ETC}/exit.crt
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE"""
    return f"""[Unit]
Description=SSH Xray Cascade ({role})
After=network-online.target
Wants=network-online.target
[Service]
DynamicUser=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
NoNewPrivileges=yes
LoadCredential=config.json:{CFG}
{extra}
Environment=GOMEMLIMIT=64MiB
MemoryMax=160M
TasksMax=96
ExecStartPre={BIN} run -test -config %d/config.json
ExecStart={BIN} run -config %d/config.json
Restart=on-failure
RestartSec=8
[Install]
WantedBy=multi-user.target
"""


def activate(state):
    data = json.dumps(config(state["role"], state), separators=(",", ":"))
    candidate = ETC / "candidate.json"
    save(candidate, data.replace(CRED, str(ETC) + "/"))
    try:
        run(BIN, "run", "-test", "-config", candidate)
    finally:
        candidate.unlink(missing_ok=True)
    old = CFG.read_bytes() if CFG.exists() else None
    if old == data.encode():
        run("systemctl", "start", UNIT)
        return
    save(CFG, data)
    try:
        run("systemctl", "restart", UNIT)
        time.sleep(1)
        run("systemctl", "is-active", "--quiet", UNIT)
    except Exception:
        if old is not None:
            save(CFG, old)
            run("systemctl", "restart", UNIT)
        raise


def initialize(site, role, link):
    if STATE.exists():
        state = json.loads(STATE.read_text())
        if state["role"] != role or any(
            state[k] != site[k] for k in ("entry", "exit", "link_port")
        ):
            raise ValueError("Different deployment already installed")
        if role == "entry" and any(state[k] != link[k] for k in ("bridge", "pin")):
            raise ValueError("Exit identity changed")
        for field in ("local", "foreign", "cidrs", "geo_ru"):
            state.pop(field, None)
        state.update(site)
    else:
        if CFG.exists() or (Path("/etc/systemd/system") / UNIT).exists():
            raise RuntimeError(
                "unmanaged installation or incomplete setup, check state.json"
            )
        with socket.socket() as sock:
            sock.bind(
                (
                    "127.0.0.1" if role == "entry" else "0.0.0.0",
                    PORT if role == "entry" else site["link_port"],
                )
            )
        state = dict(site, role=role, devices={})
        if role == "exit":
            run(
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "825",
                "-subj",
                "/CN=exit.cascade.invalid",
                "-addext",
                "subjectAltName=DNS:exit.cascade.invalid",
                "-out",
                ETC / "exit.crt",
                "-keyout",
                ETC / "exit.key",
            )
            der = subprocess.check_output(
                ["openssl", "x509", "-in", ETC / "exit.crt", "-outform", "DER"]
            )
            state.update(bridge=str(uuid.uuid4()), pin=hashlib.sha256(der).hexdigest())
        else:
            state.update(link)
    if not BIN.exists():
        install_binary()
    if not STATE.exists():
        save(STATE, json.dumps(state))
    save(Path("/etc/systemd/system") / UNIT, unit(role), 0o644)
    run("systemctl", "daemon-reload")
    activate(state)
    save(STATE, json.dumps(state))
    run("systemctl", "enable", UNIT)
    return (
        {k: state[k] for k in ("bridge", "pin")} if role == "exit" else {"ready": True}
    )


def grant(name, pub):
    import pwd

    user = account(name)
    home = Path("/var/lib") / user
    snippet = Path("/etc/ssh/sshd_config.d") / (user + ".conf")
    if not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/]{68}", pub):
        raise ValueError("invalid SSH public key")
    if not base64.b64decode(pub.split()[1]).startswith(
        b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
    ):
        raise ValueError("invalid Ed25519 encoding")
    try:
        pwd.getpwnam(user)
    except KeyError:
        if home.exists() or snippet.exists():
            raise ValueError("reserved path in use")
        run(
            "useradd",
            "--system",
            "--no-create-home",
            "--home-dir",
            home,
            "--shell",
            "/usr/sbin/nologin",
            user,
        )
        home.mkdir()
        (home / ".ssh").mkdir()
        for d in (home, home / ".ssh"):
            d.chmod(0o755)
        save(home / ".cascade-user", user)
    if not (home / ".cascade-user").exists() or pwd.getpwnam(user).pw_dir != str(home):
        raise ValueError("refusing to alter existing system user")
    before = run("sshd", "-T")
    save(snippet, restrictions(name))
    try:
        run("sshd", "-t")
        actual = run(
            "sshd", "-T", "-C", f"user={user},host=localhost,addr=127.0.0.1"
        ).splitlines()
        required = {
            "maxsessions 0",
            "allowtcpforwarding local",
            "allowstreamlocalforwarding no",
            "authenticationmethods publickey",
            f"permitopen 127.0.0.1:{PORT}",
        }
        if run("sshd", "-T") != before or not required.issubset(actual):
            raise RuntimeError("sshd configuration conflict")
        run("systemctl", "reload", "ssh")
    except Exception:
        snippet.unlink()
        raise
    save(
        home / ".ssh/authorized_keys",
        f'restrict,port-forwarding,permitopen="127.0.0.1:{PORT}",command="/usr/sbin/nologin" {pub}\n',
        0o644,
    )


def device(state, request):
    name = request["name"]
    user = account(name)
    keys = Path("/var/lib") / user / ".ssh/authorized_keys"
    if request["action"] == "add":
        if name in state["devices"] or keys.exists():
            raise ValueError("name already issued, revoke first")
        uid = str(uuid.UUID(request["id"]))
        if uid in state["devices"].values():
            raise ValueError("duplicate device ID")
        grant(name, request["pub"])
        state["devices"][name] = uid
        try:
            activate(state)
        except Exception:
            keys.unlink(missing_ok=True)
            raise
    else:
        if name not in state["devices"]:
            raise ValueError("unknown device")
        keys.unlink(missing_ok=True)
        killed = subprocess.run(["pkill", "-KILL", "-u", user], check=False)
        if killed.returncode not in (0, 1):
            raise RuntimeError("check remaining SSH processes")
        del state["devices"][name]
        activate(state)
    save(STATE, json.dumps(state))
    return {"devices": sorted(state["devices"])}


def dispatch(request):
    action = request["action"]
    if action == "install":
        site = request["site"]
        validate(site)
        return initialize(site, request["role"], request.get("link", {}))
    state = json.loads(STATE.read_text())
    if state["role"] != "entry":
        raise RuntimeError("expected entry server")
    if action == "status":
        return {
            "devices": sorted(state["devices"]),
            "service": run("systemctl", "is-active", UNIT),
            "host_key": " ".join(
                Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text().split()[:2]
            ),
        }
    if action in ("add", "revoke"):
        return device(state, request)
    raise ValueError(action)


if __name__ == "__main__":
    import fcntl

    os.umask(0o077)
    ETC.mkdir(exist_ok=True, mode=0o700)
    BASE.mkdir(exist_ok=True)
    BASE.chmod(0o755)
    with (ETC / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        print(json.dumps(dispatch(json.load(sys.stdin))))
