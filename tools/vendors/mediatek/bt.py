"""Build one WhateverBT kext with the MT7922 firmware loader (A) and Tahoe system patches (B)."""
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

COMMENT = "WhateverBT MT7922 - load Lilu.kext first"
NAME = "WhateverBT-MediaTek-macOS26"
BUNDLE = NAME + ".kext"
EXEC = Path(BUNDLE) / "Contents/MacOS/WhateverBT"
IDENTIFIER = "org.whateverbt.mediatek"
NOTICE_TITLE = "MediaTek Bluetooth Firmware (linux-firmware)"
NOTICE_FILE = "MediaTek-BT-NOTICE.txt"
LIBS = {"as.vit9696.Lilu": "1.2.0", "com.apple.iokit.IOUSBHostFamily": "1.2",
        "com.apple.kpi.bsd": "25.0.0", "com.apple.kpi.iokit": "25.0.0",
        "com.apple.kpi.libkern": "25.0.0", "com.apple.kpi.mach": "25.0.0"}
# Minimal symbols supplied by Lilu.kext outside the Apple kernel collection. Excludes findAndReplaceWithMask.
LILU_IMPORTS = frozenset("""
__ZN13KernelPatcher10clearErrorEv
__ZN13KernelPatcher11solveSymbolEmPKc
__ZN13KernelPatcher17routeMultipleLongEmPNS_12RouteRequestEmymbb
__ZN13KernelPatcher8getErrorEv
__ZN7LiluAPI10onKextLoadEPN13KernelPatcher8KextInfoEmPFvPvRS0_mymES3_
__ZN7LiluAPI10shouldLoadEPKcmjPS1_mS2_mS2_m13KernelVersionS3_Rb
__ZN7LiluAPI13onPatcherLoadEPFvPvR13KernelPatcherES0_
__ZN7LiluAPI13releaseAccessEv
__ZN7LiluAPI13requestAccessEmb
_lilu
_lilu_os_log
""".split())
PLAN = json.loads((ROOT / "upstream/vendors/mediatek/mt7922_bt.json").read_text())

def sha(data):
    return hashlib.sha256(data).hexdigest()


def inputs():
    p = PLAN
    require(p["commit"] == upstream.revision("mediatek/bt"), "Bluetooth firmware revision mismatch")
    image = upstream.read("mediatek/bt", p["file"])
    require(len(image) == p["size"] and image[:16].rstrip(b"\0").decode() == p["version"],
            "Bluetooth image length or version mismatch")
    whence = upstream.read("mediatek/bt", "WHENCE").decode()
    license_text = upstream.read("mediatek/bt", p["license"])
    require(sha(image) == p["sha256"] and sha(whence.encode()) == p["whence_sha256"] and
            sha(license_text) == p["license_sha256"], "Bluetooth firmware or license manifest changed")
    stanza = next((s for s in re.split(r"^-{4,}", whence, flags=re.M)
                   if f"File: {p['file']}\n" in s), "")
    require(f"File: {p['file']}\nVersion: {p['version']}" in stanza and
            f"Licence: Redistributable. See {Path(p['license']).name}" in stanza,
            "Verify image version and license in WHENCE")
    return image, license_text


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
    exe = work / "controller"
    run("xcrun", "clang++", "-std=c++17", *WARN, *(SAN if sanitize else []),
        "-I", headers, "tests/bt/vendors/mediatek/controller.cpp", "-o", exe)
    return exe, upstream.target("mediatek/bt", PLAN["file"])


def usb_test(work, headers=ROOT):
    # Tests supply mock types behind empty SDK headers and use the same usb.hpp as kernel builds.
    for name in ("IOKit/IOLib.h", "IOKit/IOBufferMemoryDescriptor.h", "IOKit/usb/USB.h",
                 "IOKit/usb/IOUSBHostDevice.h", "IOKit/usb/IOUSBHostInterface.h", "kern/clock.h"):
        path = work / "sdk" / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.touch()
    exe = work / "usb"
    run("xcrun", "clang++", "-std=c++17", *WARN, *SAN, "-I", headers, "-I", work / "sdk",
        "tests/bt/common/usb.cpp", "-o", exe)
    return exe


def patch_core_test(work, headers=ROOT, sanitize="asan"):
    exe = work / f"patch-core-{sanitize}"
    san = SAN if sanitize == "asan" else (
        ["-fsanitize=thread", "-fno-omit-frame-pointer"] if sanitize == "tsan" else [])
    run("xcrun", "clang++", "-std=c++17", *WARN, *san, "-pthread",
        "-I", headers, "tests/bt/vendors/mediatek/patch_core.cpp", "-o", exe)
    return exe


def patch_bridge_test(work, headers=ROOT, sanitize=True):
    for name in ("IOKit/IOLib.h", "IOKit/IOService.h", "IOKit/IOBufferMemoryDescriptor.h",
                 "IOKit/usb/IOUSBHostDevice.h", "IOKit/usb/IOUSBHostPipe.h",
                 "mach/vm_param.h", "sys/vnode.h"):
        path = work / "patch-sdk" / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.touch()
    exe = work / "patch-bridge"
    run("xcrun", "clang++", "-std=c++17", *WARN, *(SAN if sanitize else []),
        "-I", headers, "-I", work / "patch-sdk", "tests/bt/vendors/mediatek/patch_bridge.cpp", "-o", exe)
    return exe


def check():
    from tools.apple.apple import local_kc
    local = local_kc()
    inputs()
    lilu_inputs()
    kernheaders_inputs()
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        work = Path(tmp)
        run(*host(work))
        run(usb_test(work))
        run(patch_core_test(work, sanitize="asan"))
        run(patch_core_test(work, sanitize="tsan"))
        run(patch_bridge_test(work))
        if local:
            run(sys.executable, "-B", "tests/bt/vendors/mediatek/verify_host_binaries.py")
        else:
            print("Skipping Bluetooth system binary comparison outside 25G332 x86_64. Running all simulations and mutation tests.")
        run(sys.executable, "-B", "tests/bt/vendors/mediatek/mutate.py", work)
        run(sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests/bt/vendors/mediatek")
    return {"host_binaries": "passed" if local else "skipped: requires 25G332 x86_64"}


def usb_ids():
    """Generate module A matches from the same two static device tables as module B."""
    text = (ROOT / "bt/vendors/mediatek/patch/mt7922_tahoe.hpp").read_text()
    ids = []
    for group in ("kNativeBamIds", "kNonBamMt7922Ids"):
        table = text.split(f"constexpr UsbId {group}[] = {{")[1].split("};")[0]
        for pair in table.strip().rstrip(",").split("},"):
            v, p = pair.strip().strip("{}").split(",")
            ids.append((int(v, 16), int(p, 16)))
    require(len(ids) == len(set(ids)), "Duplicate USB match")
    return ids


def plist():
    loader = dict(CFBundleIdentifier=IDENTIFIER, IOClass="WhateverBT",
                  IOProviderClass="IOUSBHostDevice", IOMatchCategory="WhateverBT",
                  IOProbeScore=4000)
    entries = {f"MT7922 USB {v:04x}:{p:04x}": dict(loader, idVendor=v, idProduct=p)
               for v, p in usb_ids()}
    patcher = dict(CFBundleIdentifier=IDENTIFIER, IOClass="WhateverBTPatcher",
                   IOProviderClass="IOResources", IOMatchCategory="WhateverBTPatcher",
                   IOResourceMatch="IOKit")
    return dict(CFBundleIdentifier=IDENTIFIER, CFBundleExecutable="WhateverBT", CFBundleName="WhateverBT",
                CFBundleVersion=VERSION, CFBundleShortVersionString=VERSION, CFBundlePackageType="KEXT", CFBundleInfoDictionaryVersion="6.0",
                OSBundleLibraries=LIBS, OSBundleRequired="Root",
                IOKitPersonalities={**entries, "WhateverBT Patcher": patcher})


def compile_patch(work, lilu, kernheaders, debug=False):
    """Module B uses only pinned Lilu, MacKernelSDK and compiler built-in headers."""
    from tools.apple.apple import kernel_flags
    _, _, flags, cxx = kernel_flags(system_headers=False, include_wifi=False)
    obj = work / "patch-lilu.o"
    run("xcrun", "clang++", "-isystem", lilu, "-isystem", kernheaders,
        *flags, *cxx, *(["-DWBT_DEBUG"] if debug else []), "-DPRODUCT_NAME=WhateverBTPatcher",
        "-DMODULE_VERSION=" + VERSION, "-c", "bt/vendors/mediatek/patch/lilu.cpp", "-o", obj)
    return obj


def compile_module(work, image, lilu, kernheaders, debug=False):
    from tools.apple.apple import kernel_flags
    sdk, version, flags, cxx = kernel_flags(include_wifi=False)
    (work / "image.hpp").write_text(
        'extern "C" const unsigned char bt_image[];\n'
        f'constexpr auto imageSize={len(image)};\n'
        f'constexpr auto imageVersion="{PLAN["version"]}";\n'
        f'constexpr auto imageName="{Path(PLAN["file"]).name}";\n')
    (work / "image.bin").write_bytes(image)
    (work / "image.s").write_text('.section __TEXT,__const\n.globl _bt_image\n'
                                  '_bt_image:\n.incbin "image.bin"\n')
    run("xcrun", "clang", "-target", "x86_64-apple-macos" + version,
        "-c", "image.s", "-o", "image.o", cwd=work)
    run("xcrun", "clang", *flags, "-std=c11", "-c", "bt/vendors/mediatek/module.c", "-o", work / "module.o")
    # Tahoe deprecates IOUSBHost classes as a group, like the PCI classes used by the adapter.
    run("xcrun", "clang++", *flags, *cxx, *(["-DWBT_DEBUG"] if debug else []), "-Wno-deprecated-declarations", "-I", work,
        "-c", "bt/vendors/mediatek/service.cpp", "-o", work / "service.o")
    patch_obj = compile_patch(work, lilu, kernheaders, debug)
    exe = work / EXEC
    exe.parent.mkdir(parents=True)
    info = exe.parents[1] / "Info.plist"
    info.write_bytes(plistlib.dumps(plist()))
    run("plutil", "-lint", "-s", info)
    run("xcrun", "ld", "-arch", "x86_64", "-kext", "-platform_version", "macos", version, version,
        "-fatal_warnings", "-undefined", "dynamic_lookup", "-exported_symbol", "_kmod_info",
        "-exported_symbol", "__realmain", "-exported_symbol", "__antimain",
        "-o", exe, work / "module.o", work / "service.o", work / "image.o", patch_obj,
        sdk / "usr/lib/libkmod.a")
    return exe


def audit(exe, image, local):
    require(output("lipo", "-archs", exe) == "x86_64", "Architecture mismatch")
    require(exe.read_bytes().count(image) == 1, "Embedded image mismatch")
    require(set(output("nm", "-gjU", exe).splitlines()) == {"_kmod_info", "__realmain", "__antimain"},
            "Unexpected module exports")
    uuid = re.findall(r"^\s*uuid ([0-9A-F-]+)", output("otool", "-l", exe), re.M)
    require(len(uuid) == 1, "Unexpected LC_UUID count")
    imports = set(output("nm", "-uj", exe).splitlines())
    bundle = exe.parents[2]
    info = bundle / "Contents/Info.plist"
    require(plistlib.loads(info.read_bytes()) == plist(), "Bluetooth module manifest mismatch")
    require(LILU_IMPORTS <= imports, "Missing Lilu symbols required by the Bluetooth patcher")
    result = dict(uuid=uuid[0], sha256=sha(exe.read_bytes()), plist_sha256=sha(info.read_bytes()),
                  firmware_sha256=sha(image), import_count=len(imports))
    if not local:
        return result
    text = run("kmutil", "libraries", "-p", bundle, "--undef-symbols", text=True,
               stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout
    providers = {}
    for symbol, lib, ver in re.findall(
            r"^\s*(\S+) in .+BootKernelExtensions\.kc: (\S+) \(([\d.]+)\)\s*$", text, re.M):
        require(provider_matches(LIBS, lib, ver) and symbol not in providers, f"Dependency mismatch: {symbol} {lib} {ver}")
        providers[symbol] = lib
    unresolved = imports - set(providers)
    require(unresolved == LILU_IMPORTS,
            f"Unexpected unresolved non-Lilu symbols: actual={sorted(unresolved)} expected={sorted(LILU_IMPORTS)}")
    require(set(providers.values()) == set(LIBS) - {"as.vit9696.Lilu"},
            f"Unused system dependencies: {set(LIBS)-set(providers.values())-{'as.vit9696.Lilu'}}")
    counts = Counter(providers.values())
    counts["as.vit9696.Lilu"] = len(unresolved)
    return dict(result, imports=dict(counts), diagnostics=diagnostics(bundle))


def diagnostics(bundle):
    """If Lilu is absent locally, exempt only its missing dependency and check all remaining diagnostics."""
    result = run("kmutil", "print-diagnostics", "-p", bundle, stdout=subprocess.PIPE,
                 stderr=subprocess.STDOUT, text=True).stdout
    missing = ("Unable to resolve dependencies: 'org.whateverbt.mediatek' "
               "names a dependency on 'as.vit9696.Lilu', which was not found.")
    if missing in result:
        return ["Lilu is unavailable locally. Load Lilu.kext first.",
                *probe.classify(result.replace("Error: " + missing, "Dependencies: OK"))]
    return probe.classify(result)


def build(work, debug, local):
    image, notice = inputs()
    exe = compile_module(work, image, lilu_inputs()[0], kernheaders_inputs()[0], debug)
    data = exe.read_bytes()
    require(b"-wbtoff" in data and (b"patcher armed" in data) == debug, "Bluetooth configuration differs from build arguments")
    report = audit(exe, image, local)
    return exe.parents[2], report, notice


def notice(dest, license_text):
    header = (f'{PLAN["repository"]}/-/blob/{PLAN["commit"]}/{PLAN["file"]}\n'
              f'SHA-256 {PLAN["sha256"]}\n\n')
    (dest / "MediaTek-BT-NOTICE.txt").write_bytes(header.encode() + license_text)
