import json
import os
import stat
from types import SimpleNamespace
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

ROOT = Path(__file__).resolve().parent


def run(script, *args, input=None):
    return subprocess.run([sys.executable, str(ROOT / script), *map(str, args)],
                          input=input, text=True, capture_output=True)


def png_header(width=3, height=2, depth=8, color=6):
    """Synthetic header only; deliberately contains no pixel or IEND chunks."""
    payload = b"IHDR" + struct.pack(">IIBBBBB", width, height, depth,
                                     color, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + payload
            + struct.pack(">I", zlib.crc32(payload)))


class UtilityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve()
        self.assets = self.base / "assets"
        self.assets.mkdir()

    def test_manifest_roundtrip_stable_self_exclusion_and_tamper(self):
        (self.assets / "b.txt").write_text("second", encoding="utf-8")
        (self.assets / "a.txt").write_text("first", encoding="utf-8")
        manifest = self.assets / "manifest.json"
        self.assertEqual(run("sha_manifest.py", "create", self.assets,
                             manifest).returncode, 0)
        original = manifest.read_bytes()
        self.assertEqual(list(json.loads(original)["files"]), ["a.txt", "b.txt"])
        self.assertEqual(run("sha_manifest.py", "create", self.assets,
                             manifest).returncode, 0)
        self.assertEqual(original, manifest.read_bytes())
        self.assertEqual(run("sha_manifest.py", "verify", self.assets,
                             manifest).returncode, 0)
        (self.assets / "a.txt").write_text("changed", encoding="utf-8")
        self.assertEqual(run("sha_manifest.py", "verify", self.assets,
                             manifest).returncode, 1)

    def test_manifest_rejects_traversal_absolute_windows_path_and_symlinks(self):
        outside = self.base / "outside.txt"
        outside.write_text("outside", encoding="utf-8")
        (self.assets / "real.txt").write_text("safe", encoding="utf-8")
        manifest = self.base / "manifest.json"
        try:
            (self.assets / "linked.txt").symlink_to(outside)
            (self.assets / "linked_dir").symlink_to(self.base, target_is_directory=True)
        except (OSError, NotImplementedError):
            links = []
        else:
            links = ["linked.txt", "linked_dir/outside.txt"]
        self.assertEqual(run("sha_manifest.py", "create", self.assets,
                             manifest).returncode, 0)
        data = json.loads(manifest.read_text(encoding="utf-8"))
        self.assertEqual(list(data["files"]), ["real.txt"])
        for path in ["../outside.txt", "/outside.txt", "C:/outside.txt",
                     "x\\..\\outside.txt", *links]:
            with self.subTest(path=path):
                data["files"] = {path: "0" * 64}
                manifest.write_text(json.dumps(data), encoding="utf-8")
                result = run("sha_manifest.py", "verify", self.assets, manifest)
                self.assertEqual(result.returncode, 1)
                self.assertIn("FAIL", result.stderr)

    def test_manifest_missing_file(self):
        path = self.assets / "file.txt"
        path.write_text("hello", encoding="utf-8")
        manifest = self.base / "manifest.json"
        self.assertEqual(run("sha_manifest.py", "create", self.assets,
                             manifest).returncode, 0)
        path.unlink()
        self.assertEqual(run("sha_manifest.py", "verify", self.assets,
                             manifest).returncode, 1)

    def test_png_headers_and_alpha_flag(self):
        (self.assets / "rgba.png").write_bytes(png_header(color=6))
        (self.assets / "rgb.PNG").write_bytes(png_header(color=2))
        result = run("png_inventory.py", self.assets)
        self.assertEqual(result.returncode, 0)
        rows = {row["path"]: row for row in json.loads(result.stdout)}
        self.assertEqual(rows["rgba.png"]["width"], 3)
        self.assertEqual(rows["rgba.png"]["height"], 2)
        self.assertTrue(rows["rgba.png"]["explicit_alpha_channel"])
        self.assertFalse(rows["rgb.PNG"]["explicit_alpha_channel"])

    def test_png_rejects_corrupt_header(self):
        (self.assets / "trunc.png").write_bytes(b"not a PNG")
        (self.assets / "crc.png").write_bytes(png_header()[:-1] + b"\x00")
        (self.assets / "bad-depth.png").write_bytes(png_header(depth=1))
        result = run("png_inventory.py", self.assets)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(len(json.loads(result.stdout)), 3)
        self.assertTrue(all("error" in row for row in json.loads(result.stdout)))

    def test_latency_nearest_rank(self):
        lines = "\n".join(json.dumps({"duration_ms": i}) for i in range(1, 21)) + "\n"
        result = run("latency_stats.py", "-", input=lines)
        self.assertEqual(result.returncode, 0)
        stats = json.loads(result.stdout)
        self.assertEqual((stats["valid"], stats["p50_ms"], stats["p95_ms"]),
                         (20, 10, 19))

    def test_latency_reports_invalid_and_blank_lines(self):
        lines = '{"duration_ms":0}\n{"duration_ms":-1}\nnot-json\n{"duration_ms":true}\n{"duration_ms":NaN}\n{}\n\n'
        result = run("latency_stats.py", "-", input=lines)
        self.assertEqual(result.returncode, 1)
        stats = json.loads(result.stdout)
        self.assertEqual((stats["valid"], stats["invalid"], stats["blank"]), (1, 5, 1))
        self.assertEqual(stats["p95_ms"], 0)

    def test_latency_empty_input(self):
        result = run("latency_stats.py", "-", input="\n")
        self.assertEqual(result.returncode, 1)
        self.assertIsNone(json.loads(result.stdout)["p50_ms"])


    def test_reparse_flag_and_symlink_root_rejected(self):
        from sha_manifest import linklike
        from png_inventory import linklike as png_linklike
        for check in (linklike, png_linklike):
            self.assertTrue(check(SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0x400)))
            self.assertFalse(check(SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0)))
        alias = self.base / "alias"
        try:
            alias.symlink_to(self.assets, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation unavailable")
        self.assertEqual(run("sha_manifest.py", "create", alias, self.base / "manifest.json").returncode, 1)
        self.assertNotEqual(run("png_inventory.py", alias).returncode, 0)

    @unittest.skipUnless(os.name == "nt", "Windows junction test")
    def test_windows_junction_never_traversed(self):
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_text("synthetic", encoding="utf-8")
        (outside / "escape.png").write_bytes(png_header())
        (self.assets / "good.png").write_bytes(png_header())
        junction = self.assets / "junction"
        made = subprocess.run(["cmd", "/d", "/c", "mklink", "/J", str(junction), str(outside)],
                              capture_output=True)
        if made.returncode:
            self.skipTest("junction creation unavailable in this test environment")
        try:
            manifest = self.base / "manifest.json"
            self.assertEqual(run("sha_manifest.py", "create", self.assets, manifest).returncode, 0)
            data = json.loads(manifest.read_text(encoding="utf-8"))
            self.assertEqual(list(data["files"]), ["good.png"])
            data["files"]["junction/secret.txt"] = "0" * 64
            manifest.write_text(json.dumps(data), encoding="utf-8")
            self.assertEqual(run("sha_manifest.py", "verify", self.assets, manifest).returncode, 1)
            result = run("png_inventory.py", self.assets)
            self.assertEqual(result.returncode, 0)
            self.assertEqual([row["path"] for row in json.loads(result.stdout)], ["good.png"])
            self.assertEqual(run("sha_manifest.py", "create", junction, manifest).returncode, 1)
        finally:
            junction.rmdir()

    def test_png_require_alpha_and_size(self):
        file = self.assets / "rgba.png"
        file.write_bytes(png_header())
        good = run("png_inventory.py", self.assets, "--require-alpha", "--size", "3x2")
        self.assertEqual(good.returncode, 0)
        (self.assets / "rgb.png").write_bytes(png_header(color=2))
        (self.assets / "wrong.png").write_bytes(png_header(width=4))
        fail = run("png_inventory.py", self.assets, "--require-alpha", "--size", "3x2")
        self.assertEqual(fail.returncode, 1)
        rows = {row["path"]: row for row in json.loads(fail.stdout)}
        self.assertIn("alpha", rows["rgb.png"]["error"])
        self.assertIn("size", rows["wrong.png"]["error"])
        self.assertNotIn("error", rows["rgba.png"])

    def test_png_empty_and_bad_size(self):
        self.assertNotEqual(run("png_inventory.py", self.assets, "--require-alpha").returncode, 0)
        self.assertNotEqual(run("png_inventory.py", self.assets, "--size", "0x4").returncode, 0)

    def test_manifest_duplicate_and_nonportable_names(self):
        manifest = self.base / "manifest.json"
        manifest.write_text('{"version":1,"algorithm":"sha256","files":{"a":"x","a":"y"}}', encoding="utf-8")
        self.assertNotEqual(run("sha_manifest.py", "verify", self.assets, manifest).returncode, 0)
        for name in ("NUL", "a.", "a ", "a:b", "a??b"):
            manifest.write_text(json.dumps({"version":1,"algorithm":"sha256","files":{name:"0"*64}}), encoding="utf-8")
            self.assertNotEqual(run("sha_manifest.py", "verify", self.assets, manifest).returncode, 0)


    def test_manifest_linked_output_refused(self):
        target = self.base / "target.json"
        target.write_text("unchanged", encoding="utf-8")
        alias = self.base / "alias.json"
        try:
            alias.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation unavailable")
        self.assertNotEqual(run("sha_manifest.py", "create", self.assets, alias).returncode, 0)
        self.assertNotEqual(run("sha_manifest.py", "verify", self.assets, alias).returncode, 0)
        self.assertEqual(target.read_text(encoding="utf-8"), "unchanged")

    def test_png_skips_linked_file_and_directory(self):
        outside = self.base / "external.png"
        outside.write_bytes(png_header())
        (self.assets / "real.png").write_bytes(png_header())
        try:
            (self.assets / "linked.png").symlink_to(outside)
            (self.assets / "linked_dir").symlink_to(self.base, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation unavailable")
        result = run("png_inventory.py", self.assets)
        self.assertEqual(result.returncode, 0)
        self.assertEqual([row["path"] for row in json.loads(result.stdout)], ["real.png"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
