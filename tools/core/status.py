"""Report only public counters and hardware state. Omit network identities and raw IORegistry contents."""
import json
import platform
import plistlib
import re
import subprocess
import time

from tools import vendors
from tools.analysis import diagnostics
from tools.core.common import output, require


def wireless(loaded, devices, wifi):
    active = any(wifi.IDENTIFIER in row.split() for row in loaded.splitlines())
    info = []
    for device in devices:
        if device.get("IOObjectClass") != wifi.CLASS:
            continue
        item = {"debug": "WAWclProbe" in device, "gate_fault": device.get("WAGateFault", 0)}
        code = device.get("WACountry")
        if isinstance(code, str) and re.fullmatch("00|[A-Z]{2}", code):
            item["country"] = code
        for key in ("WADeviceStep", "WADeviceResult"):
            val = device.get(key)
            if isinstance(val, str) and re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", val):
                item[key] = val
        for entry in (
            ("WARegionProbe", ("version","get51","set51","lastSetStatus","applied"),
             "get51 set51 lastSetStatus applied"),
            ("WAStation", diagnostics.FRONT, "enabled authorized channel scans completed scanFailures"),
            ("WABoard", diagnostics.SESSION, "boots online failures widthMHz streams send good receive dataFailed"),
            wifi.radio_fields(),
            ("WADiscoveryProbe", diagnostics.DISCOVERY, "enabled linked bound"),
        ):
            prop, layout, keys = entry[:3]
            ver = entry[3] if len(entry) > 3 else None
            if prop in device:
                row = diagnostics.snapshot(device[prop], layout, version=ver)
                item[prop] = {k: row[k] for k in keys.split() if k in row}
        info.append(item)
    return {"loaded": active, "devices": info}


def parse_ioreg(raw):
    return plistlib.loads(raw) if raw and raw.strip() else ()


def registry(name):
    raw = subprocess.check_output(["/usr/sbin/ioreg", "-a", "-l", "-r", "-c", name])
    return parse_ioreg(raw)


def check(watch=False, vendor=vendors.DEFAULT):
    require(platform.system() == "Darwin" and platform.release().split(".")[0] == "25",
            "Status queries require macOS Tahoe 26.x")
    while True:
        loaded = output("/usr/bin/kmutil", "showloaded", "--list-only")
        for key in vendors.selected(vendor):
            wifi = vendors.module(key, "wifi")
            bt_status = vendors.module(key, "bt_status")
            data = {"wifi": wireless(loaded, registry(wifi.CLASS), wifi),
                    "bt": bt_status.summary(loaded, registry("IOUSBHostDevice"), registry("WhateverBTPatcher"))}
            print(json.dumps(data, ensure_ascii=False, indent=2), flush=True)
        if not watch:
            return
        time.sleep(1)
