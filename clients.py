"""Offline sing-box MT QRS and Windows Happ packages."""

import base64
import gzip
import json
import shutil
import struct
import zlib
from pathlib import Path

import qrcode

from node import PORT, account


def profile(site, name, uid, key, pin):
    return {
        "log": {"level": "warn"},
        "dns": {
            "servers": [
                {
                    "type": "https",
                    "tag": "doh",
                    "server": "1.1.1.1",
                    "detour": "cascade",
                    "tls": {"enabled": True, "server_name": "cloudflare-dns.com"},
                }
            ],
            "strategy": "ipv4_only",
            "final": "doh",
        },
        "inbounds": [
            {
                "type": "tun",
                "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                "auto_route": True,
                "mtu": 1350,
                "stack": "mixed",
            }
        ],
        "outbounds": [
            {
                "type": "vless",
                "tag": "cascade",
                "server": "127.0.0.1",
                "server_port": PORT,
                "uuid": uid,
                "detour": "bridge",
                "packet_encoding": "xudp",
            },
            {
                "type": "ssh",
                "tag": "bridge",
                "server": site["entry"],
                "server_port": site["ssh_port"],
                "user": account(name),
                "private_key": key,
                "host_key": [pin],
                "host_key_algorithms": ["ssh-ed25519"],
            },
        ],
        "route": {
            "rules": [
                {"action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"},
                {"port": 53, "action": "hijack-dns"},
                {"ip_version": 6, "action": "reject"},
            ],
            "auto_detect_interface": True,
            "final": "cascade",
        },
    }


def pack_string(b):
    n = len(b)
    prefix = bytearray()
    while n >= 128:
        prefix.append(128 | (n & 127))
        n >>= 7
    return bytes(prefix) + bytes([n]) + b


def qrs(cfg, name):
    payload = json.dumps(cfg, separators=(",", ":")).encode()
    raw = pack_string(name.encode()) + bytes(4) + pack_string(payload)
    bpf = bytes([3, 1]) + gzip.compress(raw, mtime=0)
    header = json.dumps(
        {"filename": name + ".bpf", "contentType": "application/octet-stream"}
    ).encode()
    msg = struct.pack(">I", len(header)) + header + struct.pack(">I", len(bpf)) + bpf
    compressed = zlib.compress(msg)
    frame = (
        struct.pack("<5I", 1, 0, 1, len(compressed), zlib.crc32(msg) ^ 1) + compressed
    )
    return bpf, base64.b64encode(frame).decode()


def export(folder, site, name, uid, pin):
    key = (folder / "device").read_text()
    cfg = profile(site, name, uid, key, pin)
    data, text = qrs(cfg, name)
    (folder / "sing-box.json").write_text(json.dumps(cfg, indent=2))
    (folder / "profile.bpf").write_bytes(data)
    qrcode.make(text, box_size=10, border=5).save(folder / "iphone.png")
    windows = folder / "windows"
    windows.mkdir(exist_ok=True)
    shutil.copyfile(folder / "device", windows / "device")
    host, port = site["entry"], site["ssh_port"]
    authority = host if port == 22 else f"[{host}]:{port}"
    (windows / "known_hosts").write_text(f"{authority} {pin}\n")
    (windows / "endpoint.json").write_text(
        json.dumps({"host": host, "port": port, "user": account(name), "target": PORT})
    )
    shutil.copyfile(Path(__file__).with_name("bridge.py"), windows / "bridge.py")
    uri = f"vless://{uid}@127.0.0.1:32054?encryption=none&security=none&type=tcp#Cascade-{name}"
    (windows / "happ.txt").write_text(uri + "\n")
    qrcode.make(uri).save(windows / "happ.png")
