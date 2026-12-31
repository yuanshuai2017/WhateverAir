"""Test cache, snapshot and individual file fallback using synthetic input. Never write upstream or execute downloads."""
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from tools.core import common, upstream


class PublicInputs(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(dir=common.BUILD)
        self.addCleanup(folder.cleanup)
        cache = patch.object(upstream, "CACHE", Path(folder.name))
        cache.start()
        self.addCleanup(cache.stop)
        self.addCleanup(upstream.snapshot.cache_clear)
        self.rev = "a" * 40
        self.index = {"revision": self.rev, "files": {"src/test.h": upstream.digest(b"checked")},
                      "raw": ["https://example.invalid/plain/{path}?id={rev}"]}
        manifest = patch.dict(upstream.SOURCES, {"fixture": self.index})
        manifest.start()
        self.addCleanup(manifest.stop)

    def test_corrupt_snapshot_falls_back_to_pinned_file(self):
        self.index["snapshots"] = ["https://example.invalid/snapshot/{rev}"]
        with patch.object(upstream, "download", side_effect=[b"unusable", b"checked"]) as load:
            for _ in range(2):
                self.assertEqual(upstream.read("fixture", "src/test.h"), b"checked")
            self.assertEqual(load.call_count, 2)
            self.assertEqual(load.call_args.args[0], "https://example.invalid/plain/src/test.h?id="+self.rev)

    def test_bad_digest_never_cached(self):
        with patch.object(upstream, "download", return_value=b"changed"), self.assertRaises(ValueError):
            upstream.read("fixture", "src/test.h")
        self.assertFalse(upstream.target("fixture", "src/test.h").exists())

    def test_extract_only_pinned_header_tree(self):
        data = io.BytesIO()
        with tarfile.open(mode="w:gz", fileobj=data) as tar:
            for path in ("repo/Headers/test.h", "repo/Source/test.c"):
                member = tarfile.TarInfo(path)
                member.size = 7
                tar.addfile(member, io.BytesIO(b"checked"))
        package = data.getvalue()
        self.index.update(snapshot="https://example.invalid/{rev}", headers="Headers",
                          sha256=upstream.digest(package))
        with patch.object(upstream, "download", return_value=package) as load:
            root = upstream.headers("fixture")
            self.assertFalse((root.parent / "Source").exists())
            header = root / "test.h"
            self.assertEqual(header.read_bytes(), b"checked")
            header.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                upstream.headers("fixture")
            load.assert_called_once()

    def test_vendor_inputs(self):
        mtk = set(upstream.sources("mediatek"))
        intel = set(upstream.sources("intel"))
        self.assertIn("mediatek/wifi", mtk)
        self.assertIn("mediatek/bt", mtk)
        self.assertIn("mediatek/linux", mtk)
        self.assertNotIn("intel/wifi", mtk)
        self.assertIn("intel/wifi", intel)
        self.assertIn("intel/bt", intel)
        self.assertIn("intel/linux", intel)
        self.assertNotIn("mediatek/wifi", intel)
        self.assertEqual(set(upstream.SOURCES["linux"]["files"]),
                         {"include/net/cfg80211.h", "include/net/mac80211.h"})
        self.assertFalse(upstream.SOURCES["linux"]["files"].keys() &
                         upstream.SOURCES["mediatek/linux"]["files"].keys())
        self.assertFalse(upstream.SOURCES["linux"]["files"].keys() &
                         upstream.SOURCES["intel/linux"]["files"].keys())
        self.assertEqual(upstream.revision("linux"), upstream.revision("mediatek/linux"))
        self.assertEqual(len(upstream.revision("intel/linux")), 40)
        self.assertEqual(mtk | intel, set(upstream.sources("all")))
        self.assertEqual(mtk | intel, set(upstream.SOURCES))
        with patch.dict(upstream.SOURCES, {"other/wifi": self.index}):
            self.assertNotIn("other/wifi", upstream.sources("mediatek"))
            self.assertNotIn("other/wifi", upstream.sources("intel"))
