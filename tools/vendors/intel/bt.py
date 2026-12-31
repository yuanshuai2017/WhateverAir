"""Build WhateverBT-Intel-macOS26.kext with pinned BE200 (8087:0036) IML/SFI/DDC firmware."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import tempfile

from tools.core import upstream
from tools.core.common import provider_matches, BUILD, ROOT, WARN, SAN, output, run, require, VERSION
from tools.apple import probe

COMMENT = "WhateverBT Intel BE200 (8087:0036)"
NAME = "WhateverBT-Intel-macOS26"
BUNDLE = NAME + ".kext"
EXEC = Path(BUNDLE) / "Contents/MacOS/WhateverBTIntel"
IDENTIFIER = "org.whateverbt.intel"
NOTICE_TITLE = "Intel Bluetooth Firmware (linux-firmware)"
NOTICE_FILE = "Intel-BT-NOTICE.txt"
LIBS = {
    "com.apple.iokit.IOUSBHostFamily": "1.2",
    "com.apple.kpi.bsd": "25.0.0",
    "com.apple.kpi.iokit": "25.0.0",
    "com.apple.kpi.libkern": "25.0.0",
    "com.apple.kpi.mach": "25.0.0",
}
PLAN = json.loads((ROOT / "upstream/vendors/intel/be200_bt.json").read_text())
IML_FILE = "intel/ibt-0190-0291-iml.sfi"
OP_FILE = "intel/ibt-0190-0291-usb.sfi"
DDC_FILE = "intel/ibt-0190-0291-usb.ddc"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inputs():
    p = PLAN
    require(p["commit"] == upstream.revision("intel/bt"), "Intel Bluetooth firmware revision mismatch")
    by_path = {entry["path"]: entry for entry in p["files"]}
    images = {}
    for rel in (IML_FILE, OP_FILE, DDC_FILE):
        data = upstream.read("intel/bt", rel)
        spec = by_path[rel]
        require(len(data) == spec["size"] and sha(data) == spec["sha256"],
                f"Intel BT image digest/size mismatch: {rel}")
        images[rel] = data
    whence = upstream.read("intel/bt", "WHENCE").decode()
    license_text = upstream.read("intel/bt", p["license"])
    require(sha(whence.encode()) == p["whence_sha256"] and sha(license_text) == p["license_sha256"],
            "Intel BT WHENCE or license digest mismatch")
    for rel in (IML_FILE, OP_FILE, DDC_FILE):
        require(f"File: {rel}\n" in whence, f"Missing WHENCE entry for {rel}")
    return images[IML_FILE], images[OP_FILE], images[DDC_FILE], license_text


def host(work, headers=ROOT, sanitize=True):
    exe = work / "bt-intel-controller"
    run("xcrun", "clang++", "-std=c++17", *WARN, *(SAN if sanitize else []),
        "-I", headers, "tests/bt/vendors/intel/controller.cpp", "-o", exe)
    return (
        exe,
        upstream.target("intel/bt", IML_FILE),
        upstream.target("intel/bt", OP_FILE),
        upstream.target("intel/bt", DDC_FILE),
    )


def check():
    inputs()
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        work = Path(tmp)
        exe, iml, op, ddc = host(work)
        run(exe, iml, op, ddc)
        run(sys.executable, "-B", "tests/bt/vendors/intel/mutate.py", work, iml, op, ddc)
    return {"controller": "passed", "mutations": "8/8 killed"}


def usb_ids():
    ids = []
    for pair in PLAN["usb_ids"]:
        v, p = pair.split(":")
        ids.append((int(v, 16), int(p, 16)))
    require(len(ids) == len(set(ids)) and ids, "Invalid Intel BT USB ID table")
    return ids


def plist():
    loader = dict(
        CFBundleIdentifier=IDENTIFIER,
        IOClass="WhateverBTIntel",
        IOProviderClass="IOUSBHostDevice",
        IOMatchCategory="WhateverBTIntel",
        IOProbeScore=4000,
    )
    entries = {
        f"Intel BE200 USB {v:04x}:{p:04x}": dict(loader, idVendor=v, idProduct=p)
        for v, p in usb_ids()
    }
    return dict(
        CFBundleIdentifier=IDENTIFIER,
        CFBundleExecutable="WhateverBTIntel",
        CFBundleName="WhateverBTIntel",
        CFBundleVersion=VERSION,
        CFBundleShortVersionString=VERSION,
        CFBundlePackageType="KEXT",
        CFBundleInfoDictionaryVersion="6.0",
        OSBundleLibraries=LIBS,
        OSBundleRequired="Root",
        IOKitPersonalities=entries,
    )


def compile_module(work, iml, op, ddc, debug=False):
    from tools.apple.apple import kernel_flags
    sdk, version, flags, cxx = kernel_flags(include_wifi=False)
    (work / "image.hpp").write_text(
        'extern "C" const unsigned char bt_iml_image[];\n'
        'extern "C" const unsigned char bt_op_image[];\n'
        'extern "C" const unsigned char bt_ddc_image[];\n'
        f'constexpr auto btImlSize = {len(iml)}u;\n'
        f'constexpr auto btOpSize = {len(op)}u;\n'
        f'constexpr auto btDdcSize = {len(ddc)}u;\n'
        f'constexpr auto btOpName = "{Path(OP_FILE).name}";\n'
    )
    (work / "iml.bin").write_bytes(iml)
    (work / "op.bin").write_bytes(op)
    (work / "ddc.bin").write_bytes(ddc)
    (work / "images.s").write_text(
        '.section __TEXT,__const\n'
        '.globl _bt_iml_image\n_bt_iml_image:\n.incbin "iml.bin"\n'
        '.globl _bt_op_image\n_bt_op_image:\n.incbin "op.bin"\n'
        '.globl _bt_ddc_image\n_bt_ddc_image:\n.incbin "ddc.bin"\n'
    )
    run("xcrun", "clang", "-target", "x86_64-apple-macos" + version,
        "-c", "images.s", "-o", "images.o", cwd=work)
    run("xcrun", "clang", *flags, "-std=c11", "-c", "bt/vendors/intel/module.c", "-o", work / "module.o")
    run("xcrun", "clang++", *flags, *cxx, *(["-DWBT_DEBUG"] if debug else []),
        "-Wno-deprecated-declarations", "-I", work,
        "-c", "bt/vendors/intel/service.cpp", "-o", work / "service.o")
    exe = work / EXEC
    exe.parent.mkdir(parents=True)
    info = exe.parents[1] / "Info.plist"
    info.write_bytes(plistlib.dumps(plist()))
    run("plutil", "-lint", "-s", info)
    run("xcrun", "ld", "-arch", "x86_64", "-kext", "-platform_version", "macos", version, version,
        "-fatal_warnings", "-undefined", "dynamic_lookup", "-exported_symbol", "_kmod_info",
        "-exported_symbol", "__realmain", "-exported_symbol", "__antimain",
        "-o", exe, work / "module.o", work / "service.o", work / "images.o",
        sdk / "usr/lib/libkmod.a")
    return exe


def audit(exe, iml, op, ddc, local):
    require(output("lipo", "-archs", exe) == "x86_64", "Architecture mismatch")
    raw = exe.read_bytes()
    require(raw.count(iml) == 1 and raw.count(op) == 1 and raw.count(ddc) >= 1,
            "Embedded Intel BT firmware mismatch")
    require(set(output("nm", "-gjU", exe).splitlines()) == {"_kmod_info", "__realmain", "__antimain"},
            "Unexpected module exports")
    uuid = re.findall(r"^\s*uuid ([0-9A-F-]+)", output("otool", "-l", exe), re.M)
    require(len(uuid) == 1, "Unexpected LC_UUID count")
    imports = set(output("nm", "-uj", exe).splitlines())
    bundle = exe.parents[2]
    info = bundle / "Contents/Info.plist"
    require(plistlib.loads(info.read_bytes()) == plist(), "Intel Bluetooth manifest mismatch")
    result = dict(
        uuid=uuid[0],
        sha256=sha(raw),
        plist_sha256=sha(info.read_bytes()),
        firmware_sha256=[sha(iml), sha(op), sha(ddc)],
        import_count=len(imports),
    )
    if not local:
        return result
    text = run("kmutil", "libraries", "-p", bundle, "--undef-symbols", text=True,
               stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout
    providers = {}
    for symbol, lib, ver in re.findall(
            r"^\s*(\S+) in .+BootKernelExtensions\.kc: (\S+) \(([\d.]+)\)\s*$", text, re.M):
        require(provider_matches(LIBS, lib, ver) and symbol not in providers,
                f"Dependency mismatch: {symbol} {lib} {ver}")
        providers[symbol] = lib
    unresolved = imports - set(providers)
    require(not unresolved, f"Unresolved symbols in WhateverBTIntel: {sorted(unresolved)}")
    require(set(providers.values()) == set(LIBS),
            f"Unused system dependencies: {set(LIBS) - set(providers.values())}")
    return dict(result, imports=dict(sorted(Counter(providers.values()).items())),
                diagnostics=probe.diagnostics(bundle))


def build(work, debug, local):
    iml, op, ddc, license_text = inputs()
    exe = compile_module(work, iml, op, ddc, debug)
    data = exe.read_bytes()
    require(b"-wbtoff" in data and (b"WhateverBTIntel: %s" in data) == debug,
            "Intel Bluetooth configuration differs from build arguments")
    report = audit(exe, iml, op, ddc, local)
    return exe.parents[2], report, license_text


def notice(dest, license_text):
    by_path = {entry["path"]: entry for entry in PLAN["files"]}
    lines = [f'{PLAN["repository"]}/-/blob/{PLAN["commit"]}/{rel}\nSHA-256 {by_path[rel]["sha256"]}\n'
             for rel in (IML_FILE, OP_FILE, DDC_FILE)]
    (dest / "Intel-BT-NOTICE.txt").write_bytes(("".join(lines) + "\n").encode() + license_text)
