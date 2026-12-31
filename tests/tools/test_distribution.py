"""Independently check the visible layout of both packages, status queries and reproducibility."""
import contextlib
import hashlib
import io
import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import zipfile

from tools.apple import apple
from tools.core import common, distribution, status
from tools.analysis import diagnostics


class Product(unittest.TestCase):
    def test_entries(self):
        entries = distribution.add_entries()["Kernel"]["Add"]
        self.assertEqual(len(entries), 2)
        self.assertIn("Lilu.kext", entries[1]["Comment"])
        for entry, name, exe in zip(entries, ("WhateverAir", "WhateverBT"),
                                    ("WhateverAir-MediaTek-macOS26", "WhateverBT")):
            self.assertEqual(entry["BundlePath"], name + "-MediaTek-macOS26.kext")
            self.assertEqual(entry["ExecutablePath"], "Contents/MacOS/" + exe)
            self.assertEqual(entry["PlistPath"], "Contents/Info.plist")
            self.assertEqual((entry["Arch"], entry["MinKernel"]), ("x86_64", "25.0.0"))
            self.assertTrue(entry["Enabled"])
            self.assertEqual(distribution.kext_name(entry["BundlePath"][:-5], True),
                             name + "-MediaTek-macOS26-DEBUG.kext")

    def test_archive(self):
        with tempfile.TemporaryDirectory(dir=common.BUILD) as tmp:
            base = Path(tmp)
            for i in (0, 1):
                dest = base / str(i)
                files = ["info.txt", "z.kext/Contents/MacOS/module"]
                for name in (files if i else reversed(files)):
                    path = dest / name
                    path.parent.mkdir(exist_ok=True, parents=True)
                    path.write_bytes(name.encode())
                    path.chmod(0o755 if i else 0o600)
                (dest / "report.json").write_text('{"internal": true}\n')
                distribution.archive(dest, base / f"pkg-{i}.zip")
                if i == 0:
                    (base / "pkg-0.zip").rename(base / "same-a.zip")
                else:
                    distribution.archive(dest, base / "pkg-0.zip")
                    (base / "pkg-0.zip").rename(base / "same-b.zip")
            self.assertEqual((base / "same-a.zip").read_bytes(), (base / "same-b.zip").read_bytes())
            with zipfile.ZipFile(base / "same-a.zip") as z:
                expected = [f"pkg-0/{name}" for name in sorted(files)]
                self.assertEqual(z.namelist(), expected)
                for name, perm in zip(expected, (0o644, 0o755)):
                    info = z.getinfo(name)
                    self.assertEqual(info.external_attr >> 16, 0o100000 | perm)
                    self.assertEqual(info.date_time, (1980, 1, 1, 0, 0, 0))
            notices = distribution.combine_notices([("Alpha", "one\n"), ("Beta", "two")])
            self.assertIn("Alpha", notices)
            self.assertIn("Beta", notices)
            with self.assertRaises(ValueError):
                distribution.combine_notices([("Empty", "   ")])

    def test_version_must_match(self):
        with patch.object(distribution.verify, "test", side_effect=AssertionError):
            with self.assertRaises(ValueError):
                distribution.release("0.1.0")

    def test_local_target(self):
        for arch, build, supported in (("x86_64", "25G332", True), ("x86_64", "25A1", False),
                                        ("arm64", "25G332", False)):
            with patch.object(apple.platform, "machine", return_value=arch), patch.object(apple, "output", return_value=build):
                self.assertEqual(apple.local_kc(), supported)

    def test_status(self):
        n = [0]*len(diagnostics.FRONT)
        n[0] = 4
        n[diagnostics.FRONT.index("channel")] = 161
        dev = dict(IOObjectClass="WhateverAirMT7922", WACountry="CN", WAStation=struct.pack(f"<{len(n)}I", *n),
                   WARegionProbe=struct.pack("<5I",1,7,2,0,1),
                   SSID="secret", IORegistryEntryChildren=[dict(serial="secret")])
        for watch in (True, False):
            sink = io.StringIO()
            with contextlib.redirect_stdout(sink), patch.object(status.platform,"system",return_value="Darwin"), \
                    patch.object(status.platform,"release",return_value="25.0.0"), \
                    patch.object(status,"output",return_value="org.whateverair.mediatek"), \
                    patch.object(status,"registry",side_effect=[[dev], [], []]), \
                    patch.object(status.time,"sleep",side_effect=KeyboardInterrupt):
                if watch:
                    with self.assertRaises(KeyboardInterrupt):
                        status.check(True)
                else:
                    status.check()
            self.assertNotIn("secret", sink.getvalue())
            report = json.loads(sink.getvalue())
            self.assertTrue(report["wifi"]["loaded"])
            self.assertEqual(report["wifi"]["devices"][0]["WAStation"]["channel"], 161)
            self.assertEqual(report["wifi"]["devices"][0]["WARegionProbe"],
                             dict(get51=7, set51=2, lastSetStatus=0, applied=1))
            self.assertFalse(report["bt"]["WhateverBT"])

    def test_vendor_selection_and_archive_names(self):
        from tools import vendors
        from tools.core import reproduce
        self.assertEqual(vendors.selected("all"), ("mediatek", "intel"))
        self.assertEqual(reproduce.outputs(), ("WhateverAir-MediaTek-v1.0.0-RELEASE.zip",
                                               "WhateverAir-MediaTek-v1.0.0-DEBUG.zip", "SHA256SUMS.txt"))
        self.assertEqual(reproduce.outputs("intel"), ("WhateverAir-Intel-v1.0.0-RELEASE.zip",
                                                      "WhateverAir-Intel-v1.0.0-DEBUG.zip", "SHA256SUMS.txt"))
        self.assertEqual(reproduce.outputs("all"), (
            "WhateverAir-MediaTek-v1.0.0-RELEASE.zip",
            "WhateverAir-MediaTek-v1.0.0-DEBUG.zip",
            "WhateverAir-Intel-v1.0.0-RELEASE.zip",
            "WhateverAir-Intel-v1.0.0-DEBUG.zip",
            "SHA256SUMS.txt",
        ))
        self.assertEqual(distribution.add_entries("mediatek"), distribution.add_entries())
        intel_entries = distribution.add_entries("intel")["Kernel"]["Add"]
        self.assertEqual(len(intel_entries), 2)
        self.assertEqual(intel_entries[0]["BundlePath"], "WhateverAir-Intel-macOS26.kext")
        self.assertEqual(intel_entries[0]["ExecutablePath"], "Contents/MacOS/WhateverAir-Intel-macOS26")
        self.assertEqual(intel_entries[1]["BundlePath"], "WhateverBT-Intel-macOS26.kext")
        self.assertEqual(intel_entries[1]["ExecutablePath"], "Contents/MacOS/WhateverBTIntel")
        self.assertNotIn("Lilu.kext", intel_entries[1]["Comment"])

    def test_release_notes(self):
        live = distribution.release_notes("1.0.0")
        self.assertIn("### Highlights", live)
        self.assertIn("### Compatibility & Verification Notes", live)
        self.assertNotIn("## [Unreleased]", live)
        self.assertNotIn("[1.0.0]:", live)
        self.assertFalse(live.rstrip().endswith("---"))
        with tempfile.TemporaryDirectory(dir=common.BUILD) as tmp:
            sample = Path(tmp) / "CHANGELOG.md"
            sample.write_text(
                "# Changelog\n\n## [Unreleased]\n- Next\n\n---\n\n"
                "## [1.1.0] - 2027-01-15\n### Added\n- Intel backend\n\n---\n\n"
                "## [1.0.0] - 2026-12-30\n### Added\n- Initial\n\n"
                "## [0.9.0]\n\n"
                "[1.1.0]: https://example.invalid/1.1.0\n[1.0.0]: https://example.invalid/1.0.0\n",
                encoding="utf-8",
            )
            self.assertEqual(distribution.release_notes("1.1.0", sample), "### Added\n- Intel backend\n")
            self.assertEqual(distribution.release_notes("1.0.0", sample), "### Added\n- Initial\n")
            with self.assertRaises(ValueError):
                distribution.release_notes("9.9.9", sample)
            with self.assertRaises(ValueError):
                distribution.release_notes("0.9.0", sample)
