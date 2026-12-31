import unittest
from tools.vendors.intel import bt as intel_bt, wifi as intel_wifi
from tools.vendors.mediatek import bt, wifi


class Release(unittest.TestCase):
    def test_version(self):
        for info, src in (
            (wifi.info(), 'wifi/targets/mediatek/module.c'),
            (bt.plist(), 'bt/vendors/mediatek/module.c'),
            (intel_wifi.info(), 'wifi/targets/intel/module.c'),
            (intel_bt.plist(), 'bt/vendors/intel/module.c'),
        ):
            self.assertEqual(info['CFBundleVersion'], "1.0.0")
            self.assertEqual(info['CFBundleShortVersionString'], "1.0.0")
            self.assertIn('KMOD_EXPLICIT_DECL(' + info['CFBundleIdentifier'] + ', "1.0.0",',
                          (bt.ROOT / src).read_text())

    def test_kpi(self):
        for vendor, w, b in (('mediatek', wifi.info(), bt.plist()),
                             ('intel', intel_wifi.info(), intel_bt.plist())):
            for name, bundle in [('whateverair', w), ('whateverbt', b)]:
                self.assertEqual(bundle['CFBundleIdentifier'], f'org.{name}.{vendor}')
                for lib, version in bundle['OSBundleLibraries'].items():
                    if lib.startswith('com.apple.kpi.'):
                        self.assertEqual(version, '25.0.0')

    def test_pci(self):
        pci = wifi.info()['IOKitPersonalities']['MT7922 PCIe']
        self.assertEqual(pci['IOPCIPrimaryMatch'].split(), ['0x792214c3', '0x061614c3', '0x79220b48'])
        intel_pci = intel_wifi.info()['IOKitPersonalities']['BE200 PCIe']
        self.assertEqual(intel_pci['IOPCIPrimaryMatch'].split(), ['0x272b8086'])

    def test_intel_usb(self):
        loaders = [v for v in intel_bt.plist()['IOKitPersonalities'].values()
                   if v['IOClass'] == 'WhateverBTIntel']
        self.assertEqual([(v['idVendor'], v['idProduct']) for v in loaders], [(0x8087, 0x0036)])

    def test_boot_switch(self):
        from tools.core import common
        from pathlib import Path
        import tempfile
        with tempfile.TemporaryDirectory(dir=common.BUILD) as tmp:
            for header in ("libkern/version.h", "pexpert/pexpert.h", "IOKit/IOKitKeys.h",
                           "IOKit/IOLib.h", "libkern/c++/OSString.h"):
                path = Path(tmp) / header
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            common.run("clang++", "-std=c++17", *common.WARN, "-Iwifi", "-I.", "-I", tmp,
                       "tests/wifi/vendors/mediatek/mt76/switch.cpp", "-o", Path(tmp) / "switch")
            common.run(Path(tmp) / "switch")

    def test_all_usb(self):
        expected = {
            '13d3': '3568 3584 3585 3605 3607 3610 3614 3615 3633',
            '0489': 'e0d8 e0f1 e0f2 e0f6 e0d9 e0e2 e0e4 e0f5 e102 e11d e152 e153 e170 e174',
            '04ca': '3804 3807 38e4',
            '0e8d': '7922 0616 a616 c616 e616 223c',
            '35f5': '7922',
        }
        loaders = [v for v in bt.plist()['IOKitPersonalities'].values() if v['IOClass'] == 'WhateverBT']
        self.assertCountEqual([(v['idVendor'], v['idProduct']) for v in loaders],
                              [(int(v, 16), int(p, 16)) for v, ids in expected.items() for p in ids.split()])
