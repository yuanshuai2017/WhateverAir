"""Report Intel BE200 Bluetooth loader handoff without pairing data or addresses."""
from tools.vendors.intel.bt import IDENTIFIER, usb_ids


def walk(node):
    yield node
    for child in node.get("IORegistryEntryChildren", []):
        yield from walk(child)


def summary(loaded, tree, patcher_tree=()):
    del patcher_tree
    ours = IDENTIFIER in loaded
    devices = []
    supported = set(usb_ids())
    for root in tree:
        if (root.get("idVendor"), root.get("idProduct")) not in supported:
            continue
        dev = {
            "usb_product": "%04X" % root["idProduct"],
            "FirmwareLoaded": root.get("FirmwareLoaded"),
            "bluetoothd_interfaces": [],
        }
        persisted = {
            k: root[k]
            for k in (
                "WBTStage", "WBTLastCommand", "WBTChipID", "WBTChipRevision",
                "WBTBlocks", "WBTResets", "WBTVariant", "WBTImgType",
                "WBTSbeType", "WBTIntrMaxPkt", "WBTBulkInMaxPkt",
            )
            if k in root
        }
        if persisted:
            dev["device_diagnostics"] = persisted
        for node in walk(root):
            kind = node.get("IOObjectClass", node.get("IORegistryEntryName"))
            if kind == "WhateverBTIntel":
                dev["loader"] = {
                    k: node[k]
                    for k in (
                        "ChipID", "ChipRevision", "FirmwareVersion", "ResetCount", "RetryCount",
                        "SkippedSections", "DownloadedBlocks", "LastCommand", "Stage",
                        "Variant", "ImgType", "SbeType", "IntrMaxPkt", "BulkInMaxPkt",
                        "FirmwareLoaded",
                    )
                    if k in node
                }
            if "bInterfaceNumber" in node and any(
                    "bluetoothd" in str(x.get("IOUserClientCreator", "")) for x in walk(node)):
                dev["bluetoothd_interfaces"].append(node["bInterfaceNumber"])
        devices.append(dev)
    result = {"WhateverBTIntel": ours, "devices": devices}
    if not ours or not any(
        d.get("loader", {}).get("FirmwareLoaded") and d["FirmwareLoaded"] and d["bluetoothd_interfaces"]
        for d in devices
    ):
        result["handoff"] = "WhateverBTIntel handoff to bluetoothd is unconfirmed"
    else:
        result["handoff"] = "Loader readiness and bluetoothd takeover are visible. Functional testing is still required."
    return result
