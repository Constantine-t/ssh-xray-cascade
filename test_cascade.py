import base64
import gzip
import json
import struct
import tempfile
import unittest
import uuid
import zlib
from pathlib import Path

from cascade import settings
from clients import profile, qrs
from node import account, config, restrictions, validate


class TestCascade(unittest.TestCase):
    def setUp(self):
        self.site = {
            "entry": "192.0.2.10",
            "exit": "198.51.100.20",
            "ssh_port": 22,
            "exit_ssh_port": 2222,
            "link_port": 24443,
        }
        self.device = str(uuid.uuid4())
        self.state = dict(
            **self.site,
            bridge=str(uuid.uuid4()),
            pin="a" * 64,
            devices={"alice": self.device},
        )

    def test_validate(self):
        for value in ["root;id", "../bad", "x\ny", "", "USER", "a" * 30]:
            with self.assertRaises(ValueError):
                account(value)
        for kwargs in [
            {"exit": self.site["entry"]},
            {"entry": "bad"},
            {"ssh_port": 0},
            {"link_port": 2222},
            {"exit": "127.0.0.1"},
        ]:
            with self.assertRaises(ValueError):
                validate(self.site | kwargs)

    def test_isolation(self):
        entry = config("entry", self.state)
        out = config("exit", self.state)
        self.assertNotIn(self.device, json.dumps(out))
        self.assertEqual(entry["inbounds"][0]["listen"], "127.0.0.1")
        self.assertEqual(entry["outbounds"][0]["tag"], "exit")
        self.assertEqual(out["outbounds"][0]["tag"], "deny")
        self.assertIn(self.site["entry"] + "/32", out["routing"]["rules"][-1]["source"])
        self.assertIn("MaxSessions 0", restrictions("alice"))
        self.assertIn("PermitOpen 127.0.0.1:18443", restrictions("alice"))

    def test_bad_settings(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "site.json"
            for value in (
                {"entry": 1234},
                {"local": "ru"},
                {"geo_ru": "false"},
                {"password": "example"},
                {"cidrs": ["bad"]},
            ):
                path.write_text(json.dumps(self.site | value))
                with self.assertRaises(ValueError):
                    settings(path)

    def test_qr(self):
        client = profile(self.site, "alice", self.device, "private", "pin")
        self.assertNotIn(self.state["bridge"], json.dumps(client))
        self.assertNotIn(self.site["exit"], json.dumps(client))
        self.assertEqual(client["outbounds"][0]["detour"], "bridge")
        self.assertEqual(client["outbounds"][1]["user"], account("alice"))
        data, qr = qrs(client, "alice")
        frame = base64.b64decode(qr, validate=True)
        a, b, k, n, crc = struct.unpack("<5I", frame[:20])
        msg = zlib.decompress(frame[20:])
        self.assertEqual(
            (a, b, k, n, crc), (1, 0, 1, len(frame) - 20, zlib.crc32(msg) ^ 1)
        )
        self.assertTrue(msg.endswith(data))
        self.assertEqual(data[:2], bytes([3, 1]))
        self.assertTrue(
            gzip.decompress(data[2:]).endswith(
                json.dumps(client, separators=(",", ":")).encode()
            )
        )
