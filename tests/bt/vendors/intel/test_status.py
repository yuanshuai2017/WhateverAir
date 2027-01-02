import unittest
from tools.core import status
from tools.vendors.intel import bt, bt_status


class Status(unittest.TestCase):
    def test_personality(self):
        plist = bt.plist()
        entries = plist["IOKitPersonalities"]
        loader = entries["Intel BE200 USB 8087:0036"]
        self.assertEqual((loader["idVendor"], loader["idProduct"]), (0x8087, 0x0036))
        self.assertEqual(loader["IOClass"], "WhateverBTIntel")
        patcher = entries["WhateverBT Patcher"]
        self.assertEqual(patcher["IOClass"], "WhateverBTPatcher")
        self.assertEqual(patcher["IOProviderClass"], "IOResources")
        self.assertEqual(plist["OSBundleLibraries"], bt.LIBS)
        self.assertEqual(plist["OSBundleLibraries"]["as.vit9696.Lilu"], "1.2.0")
        self.assertTrue(all(k.startswith("com.apple.") or k == "as.vit9696.Lilu"
                            for k in plist["OSBundleLibraries"]))

    def test_handoff_and_patcher_decode(self):
        host = dict(IOObjectClass="WhateverBTIntel", FirmwareLoaded=True)
        usb = dict(idVendor=0x8087, idProduct=0x0036, FirmwareLoaded=True,
                   IORegistryEntryChildren=[host], Serial="private")
        patcher_node = dict(
            IOObjectClass="WhateverBTPatcher", PatchEnabled=True,
            CsRouted=True, RouteConflicts=0,
            PatchExpectedMask=0xfff, PatchAppliedMask=0x7ff,
            PatchedPages=10, PageRevalidations=2, PageOverflows=0)
        before = bt_status.summary(bt.IDENTIFIER, [usb], [patcher_node])
        self.assertIn("unconfirmed", before["handoff"])
        self.assertEqual(before["patcher"]["missing_rules"], ["AlwaysSetExtAdvRandomAddr"])
        self.assertEqual(len(before["patcher"]["applied_rules"]), 11)

        full = dict(patcher_node, PatchAppliedMask=0xfff, PatchedPages=11)
        full_summary = bt_status.summary(bt.IDENTIFIER, [usb], [full])
        self.assertEqual(full_summary["patcher"]["missing_rules"], [])
        self.assertEqual(len(full_summary["patcher"]["applied_rules"]), 12)

        child = {"bInterfaceNumber": 0, "IORegistryEntryChildren": [
            {"IOUserClientCreator": "pid 123, bluetoothd", "serial": "private"}]}
        usb["IORegistryEntryChildren"].append(child)
        after = bt_status.summary(bt.IDENTIFIER, [usb], [full])
        self.assertNotIn("private", str(after))
        self.assertEqual(after["devices"][0]["bluetoothd_interfaces"], [0])
        self.assertIn("visible", after["handoff"])

        conflict = dict(full, RouteConflicts=1)
        self.assertIn("warning", bt_status.summary(bt.IDENTIFIER, [usb], [conflict]))

        host["FirmwareLoaded"] = False
        self.assertIn("unconfirmed", bt_status.summary(bt.IDENTIFIER, [usb])["handoff"])
        self.assertEqual(status.parse_ioreg(b""), ())
        self.assertEqual(status.parse_ioreg(b"   \n"), ())


if __name__ == "__main__":
    unittest.main()
