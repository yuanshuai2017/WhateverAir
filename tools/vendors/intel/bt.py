"""Build WhateverBT-Intel-macOS26.kext with BE200 SFI/DDC loader (A) and Tahoe system patches (B)."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import platform
import plistlib
import re
import subprocess
import sys
import tempfile

from tools.core import upstream
from tools.core.common import provider_matches, BUILD, ROOT, WARN, SAN, output, run, require, VERSION
from tools.apple import probe

COMMENT = "WhateverBT Intel BE200 (8087:0036) - load Lilu.kext first"
NAME = "WhateverBT-Intel-macOS26"
BUNDLE = NAME + ".kext"
EXEC = Path(BUNDLE) / "Contents/MacOS/WhateverBTIntel"
IDENTIFIER = "org.whateverbt.intel"
NOTICE_TITLE = "Intel Bluetooth Firmware (linux-firmware)"
NOTICE_FILE = "Intel-BT-NOTICE.txt"
LIBS = {
    "as.vit9696.Lilu": "1.2.0",
    "com.apple.iokit.IOUSBHostFamily": "1.2",
    "com.apple.kpi.bsd": "25.0.0",
    "com.apple.kpi.iokit": "25.0.0",
    "com.apple.kpi.libkern": "25.0.0",
    "com.apple.kpi.mach": "25.0.0",
}
# Minimal symbols supplied by Lilu.kext outside the Apple kernel collection (no kext hooks or findAndReplaceWithMask).
LILU_IMPORTS = frozenset("""
__ZN13KernelPatcher10clearErrorEv
__ZN13KernelPatcher11solveSymbolEmPKc
__ZN13KernelPatcher17routeMultipleLongEmPNS_12RouteRequestEmymbb
__ZN13KernelPatcher8getErrorEv
__ZN7LiluAPI10shouldLoadEPKcmjPS1_mS2_mS2_m13KernelVersionS3_Rb
__ZN7LiluAPI13onPatcherLoadEPFvPvR13KernelPatcherES0_
__ZN7LiluAPI13releaseAccessEv
__ZN7LiluAPI13requestAccessEmb
_lilu
""".split())
PLAN = json.loads((ROOT / "upstream/vendors/intel/be200_bt.json").read_text())
OP_FILE = "intel/ibt-0291-0291.sfi"
DDC_FILE = "intel/ibt-0291-0291.ddc"
BZRI_IML_FILE = "intel/ibt-0190-0291-iml.sfi"
BZRI_OP_FILE = "intel/ibt-0190-0291-usb.sfi"
BZRI_DDC_FILE = "intel/ibt-0190-0291-usb.ddc"
ALL_FILES = (OP_FILE, DDC_FILE, BZRI_IML_FILE, BZRI_OP_FILE, BZRI_DDC_FILE)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def inputs():
    p = PLAN
    require(p["commit"] == upstream.revision("intel/bt"), "Intel Bluetooth firmware revision mismatch")
    by_path = {entry["path"]: entry for entry in p["files"]}
    images = {}
    for rel in ALL_FILES:
        data = upstream.read("intel/bt", rel)
        spec = by_path[rel]
        require(len(data) == spec["size"] and sha(data) == spec["sha256"],
                f"Intel BT image digest/size mismatch: {rel}")
        images[rel] = data
    whence = upstream.read("intel/bt", "WHENCE").decode()
    license_text = upstream.read("intel/bt", p["license"])
    require(sha(whence.encode()) == p["whence_sha256"] and sha(license_text) == p["license_sha256"],
            "Intel BT WHENCE or license digest mismatch")
    for rel in ALL_FILES:
        require(f"File: {rel}\n" in whence, f"Missing WHENCE entry for {rel}")
    return images[OP_FILE], images[DDC_FILE], license_text


def lilu_inputs():
    """Use pinned Lilu SDK headers only for the module B entry point."""
    root = upstream.headers("Lilu").parent
    digest = hashlib.sha256()
    for path in sorted((root / "Headers").rglob("*")):
        if path.is_file():
            digest.update(str(path.relative_to(root)).encode() + b"\0" + path.read_bytes())
    return root, digest.hexdigest()


def kernheaders_inputs():
    """Compile module B against pinned MacKernelSDK and Lilu headers."""
    root = upstream.headers("MacKernelSDK")
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        if path.is_file():
            digest.update(str(path.relative_to(root)).encode() + b"\0" + path.read_bytes())
    return root, digest.hexdigest()


def host(work, headers=ROOT, sanitize=True):
    exe = work / "bt-intel-controller"
    run("xcrun", "clang++", "-std=c++17", *WARN, *(SAN if sanitize else []),
        "-I", headers, "tests/bt/vendors/intel/controller.cpp", "-o", exe)
    return (exe, *(upstream.target("intel/bt", rel) for rel in ALL_FILES))


def patch_core_test(work, headers=ROOT, sanitize="asan"):
    exe = work / f"bt-intel-patch-core-{sanitize}"
    san = SAN if sanitize == "asan" else (
        ["-fsanitize=thread", "-fno-omit-frame-pointer"] if sanitize == "tsan" else [])
    run("xcrun", "clang++", "-std=c++17", *WARN, *san, "-pthread",
        "-I", headers, "tests/bt/vendors/intel/patch_core.cpp", "-o", exe)
    return exe


def patch_bridge_test(work, headers=ROOT, sanitize=True):
    sdk_dir = work / "intel-patch-sdk"
    for name in ("IOKit/IOLib.h", "mach/vm_param.h", "sys/vnode.h"):
        path = sdk_dir / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.touch()
    exe = work / "bt-intel-patch-bridge"
    run("xcrun", "clang++", "-std=c++17", *WARN, *(SAN if sanitize else []),
        "-I", headers, "-I", sdk_dir, "tests/bt/vendors/intel/patch_bridge.cpp", "-o", exe)
    return exe


def check():
    inputs()
    lilu_inputs()
    kernheaders_inputs()
    tahoe_host = sys.platform == "darwin" and platform.release().split(".")[0] == "25"
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        work = Path(tmp)
        fw_args = [upstream.target("intel/bt", rel) for rel in ALL_FILES]

        def run_controller():
            run(*host(work))

        def run_patch_core_asan():
            run(patch_core_test(work, sanitize="asan"))

        def run_patch_core_tsan():
            run(patch_core_test(work, sanitize="tsan"))

        def run_patch_bridge():
            run(patch_bridge_test(work))

        def run_host_binaries():
            if tahoe_host:
                run(sys.executable, "-B", "tests/bt/vendors/intel/verify_host_binaries.py")

        def run_unittests():
            run(sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests/bt/vendors/intel")

        tasks = [
            run_controller,
            run_patch_core_asan,
            run_patch_core_tsan,
            run_patch_bridge,
            run_host_binaries,
            run_unittests,
        ]
        with ThreadPoolExecutor(max_workers=len(tasks)) as pool:
            for fut in [pool.submit(fn) for fn in tasks]:
                fut.result()
        run(sys.executable, "-B", "tests/bt/vendors/intel/mutate.py", work, *fw_args)
    return {
        "controller": "passed",
        "patcher": "passed",
        "host_binaries": "passed" if tahoe_host else "skipped: requires Darwin 25",
    }


def usb_ids():
    """Keep loader USB IDs synchronized with bt/vendors/intel/patch/be200_tahoe.hpp and manifest."""
    text = (ROOT / "bt/vendors/intel/patch/be200_tahoe.hpp").read_text()
    table = text.split("constexpr UsbId kBe200UsbIds[] = {")[1].split("};")[0]
    ids = []
    for pair in table.strip().rstrip(",").split("},"):
        pair = pair.strip().strip("{}")
        if not pair:
            continue
        v, p = pair.split(",")
        ids.append((int(v, 16), int(p, 16)))
    plan_ids = [tuple(int(part, 16) for part in pair.split(":")) for pair in PLAN["usb_ids"]]
    require(len(ids) == len(set(ids)) and ids == plan_ids, "Intel BT USB ID table mismatch")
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
    patcher = dict(
        CFBundleIdentifier=IDENTIFIER,
        IOClass="WhateverBTPatcher",
        IOProviderClass="IOResources",
        IOMatchCategory="WhateverBTPatcher",
        IOResourceMatch="IOKit",
    )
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
        IOKitPersonalities={**entries, "WhateverBT Patcher": patcher},
    )


def compile_patch(work, lilu, kernheaders, debug=False):
    """Module B uses only pinned Lilu, MacKernelSDK and compiler built-in headers."""
    from tools.apple.apple import kernel_flags
    _, _, flags, cxx = kernel_flags(system_headers=False, include_wifi=False)
    obj = work / "patch-lilu.o"
    run("xcrun", "clang++", "-isystem", lilu, "-isystem", kernheaders,
        *flags, *cxx, *(["-DWBT_DEBUG"] if debug else []), "-DPRODUCT_NAME=WhateverBTPatcher",
        "-DMODULE_VERSION=" + VERSION, "-c", "bt/vendors/intel/patch/lilu.cpp", "-o", obj)
    return obj


def compile_module(work, op, ddc, lilu, kernheaders, debug=False):
    from tools.apple.apple import kernel_flags
    sdk, version, flags, cxx = kernel_flags(include_wifi=False)
    (work / "image.hpp").write_text(
        'extern "C" const unsigned char bt_op_image[];\n'
        'extern "C" const unsigned char bt_ddc_image[];\n'
        f'constexpr auto btOpSize = {len(op)}u;\n'
        f'constexpr auto btDdcSize = {len(ddc)}u;\n'
        f'constexpr auto btOpName = "{Path(OP_FILE).name}";\n'
    )
    (work / "op.bin").write_bytes(op)
    (work / "ddc.bin").write_bytes(ddc)
    (work / "images.s").write_text(
        '.section __TEXT,__const\n'
        '.globl _bt_op_image\n_bt_op_image:\n.incbin "op.bin"\n'
        '.globl _bt_ddc_image\n_bt_ddc_image:\n.incbin "ddc.bin"\n'
    )
    run("xcrun", "clang", "-target", "x86_64-apple-macos" + version,
        "-c", "images.s", "-o", "images.o", cwd=work)
    run("xcrun", "clang", *flags, "-std=c11", "-c", "bt/vendors/intel/module.c", "-o", work / "module.o")
    run("xcrun", "clang++", *flags, *cxx, *(["-DWBT_DEBUG"] if debug else []),
        "-Wno-deprecated-declarations", "-I", work,
        "-c", "bt/vendors/intel/service.cpp", "-o", work / "service.o")
    patch_obj = compile_patch(work, lilu, kernheaders, debug)
    exe = work / EXEC
    exe.parent.mkdir(parents=True)
    info = exe.parents[1] / "Info.plist"
    info.write_bytes(plistlib.dumps(plist()))
    run("plutil", "-lint", "-s", info)
    run("xcrun", "ld", "-arch", "x86_64", "-kext", "-platform_version", "macos", version, version,
        "-fatal_warnings", "-undefined", "dynamic_lookup", "-exported_symbol", "_kmod_info",
        "-exported_symbol", "__realmain", "-exported_symbol", "__antimain",
        "-o", exe, work / "module.o", work / "service.o", work / "images.o", patch_obj,
        sdk / "usr/lib/libkmod.a")
    return exe


def diagnostics(bundle):
    """If Lilu is absent locally, exempt only its missing dependency and check all remaining diagnostics."""
    result = run("kmutil", "print-diagnostics", "-p", bundle, stdout=subprocess.PIPE,
                 stderr=subprocess.STDOUT, text=True).stdout
    missing = ("Unable to resolve dependencies: 'org.whateverbt.intel' "
               "names a dependency on 'as.vit9696.Lilu', which was not found.")
    if missing in result:
        return ["Lilu is unavailable locally. Load Lilu.kext first.",
                *probe.classify(result.replace("Error: " + missing, "Dependencies: OK"))]
    return probe.classify(result)


def audit(exe, op, ddc, local):
    require(output("lipo", "-archs", exe) == "x86_64", "Architecture mismatch")
    raw = exe.read_bytes()
    require(raw.count(op) == 1 and raw.count(ddc) >= 1,
            "Embedded Intel BT firmware mismatch")
    require(set(output("nm", "-gjU", exe).splitlines()) == {"_kmod_info", "__realmain", "__antimain"},
            "Unexpected module exports")
    uuid = re.findall(r"^\s*uuid ([0-9A-F-]+)", output("otool", "-l", exe), re.M)
    require(len(uuid) == 1, "Unexpected LC_UUID count")
    imports = set(output("nm", "-uj", exe).splitlines())
    bundle = exe.parents[2]
    info = bundle / "Contents/Info.plist"
    require(plistlib.loads(info.read_bytes()) == plist(), "Intel Bluetooth manifest mismatch")
    require(LILU_IMPORTS <= imports,
            f"Missing Lilu symbols required by Intel BT patcher: {sorted(LILU_IMPORTS - imports)}")
    result = dict(
        uuid=uuid[0],
        sha256=sha(raw),
        plist_sha256=sha(info.read_bytes()),
        firmware_sha256=[sha(op), sha(ddc)],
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
    require(unresolved == LILU_IMPORTS,
            f"Unexpected unresolved non-Lilu symbols: actual={sorted(unresolved)} expected={sorted(LILU_IMPORTS)}")
    require(set(providers.values()) == set(LIBS) - {"as.vit9696.Lilu"},
            f"Unused system dependencies: {set(LIBS) - set(providers.values()) - {'as.vit9696.Lilu'}}")
    counts = Counter(providers.values())
    counts["as.vit9696.Lilu"] = len(unresolved)
    return dict(result, imports=dict(sorted(counts.items())), diagnostics=diagnostics(bundle))


def build(work, debug, local):
    op, ddc, license_text = inputs()
    exe = compile_module(work, op, ddc, lilu_inputs()[0], kernheaders_inputs()[0], debug)
    data = exe.read_bytes()
    require(b"-wbtoff" in data and
            (b"WhateverBTIntel: %s" in data) == debug and
            (b"patcher armed" in data) == debug,
            "Intel Bluetooth configuration differs from build arguments")
    report = audit(exe, op, ddc, local)
    return exe.parents[2], report, license_text


def notice(dest, license_text):
    by_path = {entry["path"]: entry for entry in PLAN["files"]}
    lines = [f'{PLAN["repository"]}/-/blob/{PLAN["commit"]}/{rel}\nSHA-256 {by_path[rel]["sha256"]}\n'
             for rel in (OP_FILE, DDC_FILE)]
    (dest / "Intel-BT-NOTICE.txt").write_bytes(("".join(lines) + "\n").encode() + license_text)
