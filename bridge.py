"""User-session SSH forward for the local Happ node. Never changes Windows routes."""

import datetime
import ipaddress
import json
import msvcrt
import os
import subprocess
import time
from pathlib import Path

HOME = Path(__file__).resolve().parent
SYS = Path(os.environ["SystemRoot"]) / "System32"
FLAGS = subprocess.CREATE_NO_WINDOW


def select_ip(routes):
    for metric, gateway, ip in sorted(routes):
        if gateway != "0.0.0.0" and not ipaddress.IPv4Address(ip).is_loopback:
            return ip
    return None


def source():
    result = subprocess.run(
        [str(SYS / "route.exe"), "PRINT", "-4", "0.0.0.0"],
        check=False,
        capture_output=True,
        creationflags=FLAGS,
        timeout=10,
    )
    routes = []
    for line in result.stdout.decode("ascii", "ignore").splitlines():
        parts = line.split()
        if len(parts) == 5 and parts[:2] == ["0.0.0.0"] * 2 and parts[-1].isdigit():
            try:
                gateway = str(ipaddress.IPv4Address(parts[2]))
                ip = str(ipaddress.IPv4Address(parts[3]))
            except ValueError:
                continue
            routes.append((int(parts[-1]), gateway, ip))
    return select_ip(routes)


def command(ip):
    config = json.loads((HOME / "endpoint.json").read_text())
    opts = [
        "BatchMode=yes",
        "IdentitiesOnly=yes",
        "StrictHostKeyChecking=yes",
        "UserKnownHostsFile=known_hosts",
        "ExitOnForwardFailure=yes",
        "ServerAliveInterval=8",
        "ServerAliveCountMax=2",
        "ConnectTimeout=7",
        "UpdateHostKeys=no",
        "ForwardAgent=no",
    ]
    return [
        str(SYS / "OpenSSH" / "ssh.exe"),
        "-F",
        "none",
        "-4",
        "-N",
        "-T",
        "-b",
        ip,
        "-p",
        str(config["port"]),
        "-i",
        "device",
        "-L",
        f"127.0.0.1:32054:127.0.0.1:{config['target']}",
        *[s for opt in opts for s in ("-o", opt)],
        config["user"] + "@" + config["host"],
    ]


def log(msg):
    (HOME / "bridge.status").write_text(
        f"{datetime.datetime.now().isoformat()} {msg}\n"
    )


def run():
    with (HOME / "bridge.lock").open("a+b") as lock:
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            return
        while not (HOME / "bridge.stop").exists():
            try:
                ip = source()
                if ip:
                    with subprocess.Popen(
                        command(ip),
                        cwd=HOME,
                        creationflags=FLAGS,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    ) as proc:
                        log(f"ssh pid={proc.pid}")
                        while proc.poll() is None:
                            if (HOME / "bridge.stop").exists():
                                proc.terminate()
                                break
                            time.sleep(2)
                        log(f"ssh exited {proc.wait()}")
                else:
                    log("waiting for physical gateway")
            except (OSError, subprocess.TimeoutExpired) as e:
                log(type(e).__name__)
            time.sleep(4)


if __name__ == "__main__":
    run()
