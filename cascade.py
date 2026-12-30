"""Local operator CLI. SSH authentication is handled exclusively by OpenSSH."""

import argparse
import base64
import ipaddress
import json
import os
import re
import subprocess
import urllib.request
import uuid
from pathlib import Path

from clients import export
from node import account, validate

BASE = Path(__file__).resolve().parent
DEVICES = BASE / "devices"


def settings(path):
    site = json.loads(path.read_text(encoding="utf-8-sig"))
    validate(site)
    allowed = {
        "entry",
        "exit",
        "ssh_port",
        "exit_ssh_port",
        "link_port",
        "geo_ru",
        "local",
        "foreign",
        "cidrs",
    }
    if set(site) - allowed:
        raise ValueError("unexpected settings, keep secrets out of site.json")
    if type(site.get("geo_ru", False)) is not bool:
        raise ValueError("geo_ru must be a boolean")
    for field in ("local", "foreign", "cidrs"):
        if not isinstance(site.get(field, []), list) or not all(
            isinstance(x, str) for x in site.get(field, [])
        ):
            raise ValueError(field + " must be a list of strings")
    for group in ("local", "foreign"):
        for host in site.get(group, []):
            if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*", host):
                raise ValueError("invalid domain")
    for cidr in site.get("cidrs", []):
        ipaddress.IPv4Network(cidr)
    return site


def load_geo(site):
    if not site.get("geo_ru"):
        return
    url = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geoip/ru.list"
    with urllib.request.urlopen(url, timeout=30) as resp:
        data = resp.read(1500001)
    if len(data) > 1500000:
        raise ValueError("oversized GeoIP")
    nets = [
        ipaddress.IPv4Network(s)
        for s in data.decode().splitlines()
        if s and ":" not in s
    ]
    if not 3000 <= len(nets) <= 40000 or any(n.prefixlen < 8 for n in nets):
        raise ValueError("unexpected GeoIP, aborting")
    site["cidrs"] = sorted(
        set(site.get("cidrs", []))
        | {str(n) for n in ipaddress.collapse_addresses(nets)}
    )


def remote(site, role, action, **args):
    port = site["ssh_port" if role == "entry" else "exit_ssh_port"]
    request = dict(action=action, role=role, **args)
    if action == "install":
        request["site"] = site
    # Send the program and request over stdin, never in the command line.
    body = base64.b64encode(json.dumps(request).encode()).decode()
    program = (
        "import sys,io,base64\nsys.stdin=io.StringIO(base64.b64decode('"
        + body
        + "').decode())\n"
        + (BASE / "node.py").read_text(encoding="utf-8")
    )
    ssh = [
        "ssh",
        "-T",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ConnectTimeout=12",
        "-p",
        str(port),
        "root@" + site[role],
        "python3 -",
    ]
    result = subprocess.run(
        ssh, input=program.encode(), stdout=subprocess.PIPE, check=True
    )
    return json.loads(result.stdout)


def protect(folder):
    folder.mkdir(mode=0o700, exist_ok=True)
    if os.name == "nt":
        sid = subprocess.check_output(["whoami", "/user", "/fo", "csv", "/nh"])
        sid = re.search(rb"S-1-[0-9-]+", sid).group().decode()
        subprocess.run(
            [
                "icacls",
                str(folder),
                "/inheritance:r",
                "/grant:r",
                "*" + sid + ":(OI)(CI)F",
                "*S-1-5-18:(OI)(CI)F",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )
    else:
        folder.chmod(0o700)


def issue(site, name):
    account(name)
    status = remote(site, "entry", "status")
    if name in status["devices"]:
        raise ValueError("already issued")
    protect(DEVICES)
    directory = DEVICES / name
    directory.mkdir(mode=0o700)
    key = directory / "device"
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-C", name, "-N", "", "-f", str(key)],
        check=True,
    )
    pub = " ".join(key.with_suffix(".pub").read_text().split()[:2])
    uid = str(uuid.uuid4())
    export(directory, site, name, uid, status["host_key"])
    remote(site, "entry", "add", name=name, pub=pub, id=uid)
    print("Active profile:", directory)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--site", type=Path, default=BASE / "site.json")
    parser.add_argument("command", choices=["check", "deploy", "add", "revoke", "list"])
    parser.add_argument("name", nargs="?")
    args = parser.parse_args()
    site = settings(args.site)
    if args.command in ("add", "revoke"):
        if not args.name:
            parser.error("device name required")
        account(args.name)
    elif args.name:
        parser.error("unexpected device name")
    if args.command == "check":
        load_geo(site)
        print("Settings OK. IPv4 prefixes:", len(site.get("cidrs", [])))
    elif args.command == "deploy":
        entry = site.copy()
        load_geo(entry)
        link = remote(site, "exit", "install")
        remote(entry, "entry", "install", link=link)
        print("Both services started. Use add to create a device.")
    elif args.command == "add":
        issue(site, args.name)
    elif args.command == "revoke":
        remote(site, "entry", "revoke", name=args.name)
        print("Revoked. Delete the old local copies:", DEVICES / args.name)
    else:
        result = remote(site, "entry", "status")
        print(result["service"], *result["devices"], sep="\n")


if __name__ == "__main__":
    main()
