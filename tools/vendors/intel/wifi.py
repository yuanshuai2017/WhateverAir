"""Build WhateverAir-Intel-macOS26.kext (BE200 / 8086:272b) and verify ABI, firmware, and dependencies."""
from concurrent.futures import ThreadPoolExecutor
import json
import mmap
import os
import plistlib
import re
import subprocess
from collections import Counter
from pathlib import Path

from tools.apple import apple, kernel_collection, probe, probe_audit, tahoe
from tools.core import upstream
from tools.core.common import ROOT, VERSION, output, provider_matches, require, run
from tools.core.reproduce import digest

COMMENT = "WhateverAir Intel BE200"
NAME = "WhateverAir-Intel-macOS26"
IDENTIFIER = "org.whateverair.intel"
CLASS = "WhateverAirBE200"
BUNDLE = NAME + ".kext"
EXEC = "Contents/MacOS/" + NAME
NOTICE_TITLE = "Intel Wi-Fi Firmware & Linux iwlwifi Reference"
NOTICE_FILE = "Intel-WiFi-NOTICE.txt"
PCI = "com.apple.iokit.IOPCIFamily"
PCI_UUID = "227771C6-ADC2-30C7-8408-263F723CF81C"
LIBS = {
    PCI: "2.9",
    "com.apple.kpi.iokit": "25.0.0",
    "com.apple.kpi.libkern": "25.0.0",
    "com.apple.kpi.mach": "25.0.0",
    "com.apple.kpi.bsd": "25.0.0",
    "com.apple.iokit.IO80211Family": "1200.13.1",
    "com.apple.iokit.IONetworkingFamily": "3.4",
    "com.apple.iokit.IOSkywalkFamily": "1.0",
    "com.apple.driver.corecapture": "1.0.4",
}
PLAN = json.loads((ROOT / "upstream/vendors/intel/be200.json").read_text())
UCODE_FILE = "intel/iwlwifi/iwlwifi-gl-c0-fm-c0-c110.ucode"
PNVM_FILE = "intel/iwlwifi/iwlwifi-gl-c0-fm-c0.pnvm"
BE200_FIELDS = (
    "version error hwRev hwRfId aliveIrq alive pnvmReady pnvmStatus initComplete ready faulted "
    "irqActive irqEdges cmdPending txPending rxReadIdx associated scanning awdlActive csrInt gpCntrl "
    "useMsix bootPhase lastRxCmd lastCmdStatus fhInt funcScratch skuId0 "
    "umacErrValid umacErrId umacBlink1 umacBlink2 umacIlink2 umacData1 umacData2 umacData3 "
    "umacCmdHeader umacNicIsrPref "
    "lmacErrValid lmacErrId lmacHwStatus0 lmacBlink2 lmacData1 lmacData2 generation"
).split()


def radio_fields():
    return (
        "WABE200",
        BE200_FIELDS,
        "error hwRev hwRfId skuId0 useMsix bootPhase aliveIrq alive pnvmReady pnvmStatus initComplete "
        "ready faulted irqActive irqEdges cmdPending txPending rxReadIdx associated scanning "
        "lastRxCmd lastCmdStatus csrInt fhInt gpCntrl funcScratch "
        "umacErrValid umacErrId umacBlink1 umacBlink2 umacIlink2 umacData1 umacData2 umacData3 "
        "umacCmdHeader umacNicIsrPref "
        "lmacErrValid lmacErrId lmacHwStatus0 lmacBlink2 lmacData1 lmacData2",
        5,
    )


def info():
    matches = []
    for pair in PLAN["pci_ids"]:
        vendor_id, device_id = pair.split(":")
        matches.append(f"0x{int(device_id, 16):04x}{int(vendor_id, 16):04x}")
    personality = dict(
        CFBundleIdentifier=IDENTIFIER,
        IOClass=CLASS,
        IOProviderClass="IOPCIDevice",
        IOMatchCategory="IODefaultMatchCategory",
        IOResourceMatch="IOBSD",
        IOPCIPrimaryMatch=" ".join(matches),
        IOPCIClassMatch="0x02800000&0xffffff00",
    )
    return dict(
        CFBundleIdentifier=IDENTIFIER,
        CFBundleExecutable=NAME,
        CFBundleName=NAME,
        CFBundlePackageType="KEXT",
        CFBundleVersion=VERSION,
        CFBundleShortVersionString=VERSION,
        CFBundleInfoDictionaryVersion="6.0",
        OSBundleLibraries=LIBS,
        IOKitPersonalities={"BE200 PCIe": personality},
    )


def firmware_inputs():
    fw = PLAN["firmware"]
    require(fw["revision"] == upstream.revision("intel/wifi"), "Intel Wi-Fi firmware revision mismatch")
    by_path = {entry["path"]: entry for entry in fw["files"]}
    out = {}
    for rel in (UCODE_FILE, PNVM_FILE):
        data = upstream.read("intel/wifi", rel)
        spec = by_path[rel]
        require(len(data) == spec["size"] and upstream.digest(data) == spec["sha256"],
                f"Intel Wi-Fi firmware digest/size mismatch: {rel}")
        out[rel] = data
    whence = upstream.read("intel/wifi", "WHENCE").decode()
    license_text = upstream.read("intel/wifi", fw["license_path"])
    require(upstream.digest(whence.encode()) == fw["whence_sha256"] and
            upstream.digest(license_text) == fw["license_sha256"],
            "Intel Wi-Fi WHENCE or license digest mismatch")
    for rel in (UCODE_FILE, PNVM_FILE):
        require(f"File: {rel}\n" in whence, f"Missing WHENCE entry for {rel}")
    return out[UCODE_FILE], out[PNVM_FILE], license_text


def data_object(work, ucode, pnvm):
    (work / "be200_images.inc").write_text(
        f"constexpr size_t waBe200UcodeSize = {len(ucode)}u;\n"
        f"constexpr size_t waBe200PnvmSize = {len(pnvm)}u;\n"
    )
    (work / "ucode.bin").write_bytes(ucode)
    (work / "pnvm.bin").write_bytes(pnvm)
    (work / "images.s").write_text(
        ".section __TEXT,__const\n"
        ".p2align 4\n"
        ".private_extern _wa_be200_ucode\n"
        "_wa_be200_ucode:\n"
        '.incbin "ucode.bin"\n'
        ".p2align 4\n"
        ".private_extern _wa_be200_pnvm\n"
        "_wa_be200_pnvm:\n"
        '.incbin "pnvm.bin"\n'
    )
    run("xcrun", "clang", "-arch", "x86_64", "-c", "images.s", "-o", "images.o", cwd=work)
    return work / "images.o"


def rust(work, source, allowed=(), *, core=True, cfg=()):
    name = Path(source).stem
    probe.rust_object(work, source, core=core, cfg=cfg)
    obj = work / (name + ".o")
    ir = obj.with_suffix(".ll").read_text()
    attrs = dict(re.findall(r"^attributes #(\d+) = \{ (.*) \}$", ir, re.M))
    defs = re.findall(r"^define .*? #(\d+)\b", ir, re.M)
    require(len(defs) == len(re.findall(r"^define ", ir, re.M)) > 0 and all(
        {"noredzone", "nounwind"} <= set(attrs.get(n, "").split()) for n in defs),
        f"{name} kernel Rust function lacks stack or exception constraints")
    require(not re.search(r"\b(invoke|landingpad|resume)\b", ir), f"{name} introduces stack unwinding")
    unknown = set(output("nm", "-ju", obj).splitlines()) - set(allowed)
    require(not unknown, f"{name} has unverified dependencies: {unknown}")
    return obj


def security(work):
    symbols = {"___bzero", "_memcpy", "_memset", "_memcmp", "_wa_equal", "_wa_erase",
               "_wa_mic", "_wa_pmk", "_wa_ptk", "_wa_random", "_wa_unwrap", "_wa_ccm_open"}
    return rust(work, "wifi/bridge/security.rs", symbols)


def _parallel(tasks):
    workers = max(1, os.cpu_count() or 1)
    if len(tasks) <= 1 or workers == 1:
        return [fn() for fn in tasks]
    with ThreadPoolExecutor(max_workers=min(workers, len(tasks))) as pool:
        futures = [pool.submit(fn) for fn in tasks]
        return [f.result() for f in futures]


def module(work, fingerprint, objects, folder, extra_flags):
    from tools.analysis import hostap

    sdk, version, flags, cxx = apple.kernel_flags()
    flags.extend(extra_flags)
    sources = [
        "wifi/targets/intel/station_service.cpp",
        "wifi/targets/intel/images.cpp",
        "wifi/targets/intel/machine.cpp",
        "wifi/targets/intel/board.cpp",
        "wifi/vendors/intel/bz/boot.cpp",
        "wifi/vendors/intel/bz/transport.cpp",
        "wifi/vendors/intel/bz/mld.cpp",
        "wifi/vendors/intel/bz/scan.cpp",
        "wifi/vendors/intel/bz/datapath.cpp",
        "wifi/vendors/intel/bz/awdl.cpp",
        "wifi/bridge/client.cpp",
        "wifi/bridge/aggregation.cpp",
        "wifi/bridge/coordinator.cpp",
        "wifi/bridge/visit.cpp",
        "wifi/bridge/discovery_work.cpp",
        "wifi/bridge/direct_aggregation.cpp",
        "wifi/frontends/apple/tahoe/discovery.cpp",
        "wifi/frontends/apple/tahoe/console.cpp",
        "wifi/frontends/apple/tahoe/engine.cpp",
    ]
    private = tahoe.prepare(work, True, "-DWA_AWDL" in extra_flags)

    def compile_native():
        obj = work / "native.o"
        run("xcrun", "clang++", *private, *flags, *cxx, "-c",
            "wifi/frontends/apple/tahoe/native.cpp", "-o", obj)
        return obj

    def compile_source(src):
        obj = work / (Path(src).name + ".o")
        cpp = src.endswith(".cpp")
        extra = []
        if src.endswith("/images.cpp"):
            extra = ["-I", work]
        elif src.endswith("/station_service.cpp"):
            extra = ["-I", work / "tahoe", "-I", work, "-Wno-deprecated-declarations",
                     f'-DWA_INPUT="{fingerprint}"']
        elif cpp and not src.startswith("wifi/vendors/"):
            extra = ["-Wno-deprecated-declarations", f'-DWA_INPUT="{fingerprint}"']
        run("xcrun", "clang++" if cpp else "clang", *flags, *(cxx if cpp else ["-std=c11"]),
            *extra, "-c", src, "-o", obj)
        return obj

    all_srcs = ("wifi/targets/intel/module.c", "wifi/platform/darwin/pci.cpp",
                "wifi/platform/darwin/transfer.cpp", *sources)
    compiled = _parallel([
        lambda: hostap.compile_object(work, folder, flags),
        compile_native,
        *[lambda s=src: compile_source(s) for src in all_srcs],
    ])
    objects.extend(compiled)
    bundle = work / BUNDLE
    binary = bundle / EXEC
    binary.parent.mkdir(parents=True)
    plist = bundle / "Contents/Info.plist"
    plist.write_bytes(plistlib.dumps(info()))
    run("plutil", "-lint", "-s", plist)
    run("xcrun", "ld", "-arch", "x86_64", "-kext", "-platform_version", "macos", version, version,
        "-dead_strip", "-fatal_warnings", "-undefined", "dynamic_lookup",
        "-exported_symbol", "_kmod_info", "-exported_symbol", "__realmain",
        "-exported_symbol", "__antimain",
        "-o", binary, *objects, sdk / "usr/lib/libkmod.a")
    return bundle


def dependencies(imports, report):
    providers = {}
    for symbol, bundle, version in re.findall(
            r"^\s*(\S+) in .+BootKernelExtensions\.kc: (\S+) \(([\d.]+)\)\s*$", report, re.M):
        require(provider_matches(LIBS, bundle, version), f"System dependency changed: {symbol}")
        require(symbol not in providers, "Multiple entries for one symbol")
        providers[symbol] = bundle
    require(providers.keys() == imports and set(providers.values()) == LIBS.keys(),
            "System exports differ from module imports. Review kmutil libraries.")
    return dict(sorted(Counter(providers.values()).items()))


def runtime_imports(imports):
    forbidden = sorted(s for s in imports if re.search(
        "ieee80211|panic_fmt|rust_eh|__cxa_throw|___cxa_pure_virtual", s))
    require(not forbidden, f"Unexpected protocol stack or runtime dependencies: {', '.join(forbidden)}")


def packet_imports(imports):
    packet = {"_mbuf_" + method for method in (
        "allocpacket", "copydata", "data", "freem", "nextpkt", "setnextpkt",
        "pkthdr_len", "pkthdr_setlen", "setdata", "get_traffic_class")}
    actual = {s for s in imports if s.startswith("_mbuf")}
    require(actual == packet, f"Native mbuf API mismatch: added {sorted(actual-packet)}, missing {sorted(packet-actual)}")


def audit(bundle, profile, fingerprint, ucode, pnvm):
    binary = bundle / EXEC
    plist = bundle / "Contents/Info.plist"
    manifest = plistlib.loads(plist.read_bytes())
    raw = binary.read_bytes()
    require(manifest == info() and fingerprint.encode() in raw, "Module identity mismatch")
    require(raw.count(ucode) == 1 and raw.count(pnvm) == 1,
            "Embedded Intel BE200 firmware differs from pinned originals")
    symbols = {name: int(value, 16) for value, name in
               re.findall(r"^([0-9a-f]+) \w (\S+)$", output("nm", "-n", binary), re.M)}
    required = {
        "_kmod_info", "__realmain", "__antimain",
        "_wa_bz_parse_ucode", "_wa_bz_select_pnvm",
        "_wa_tahoe_result", "_wa_tahoe_status",
        "__ZN16WhateverAirBE2005startEP9IOService",
    }
    required.update("_wa_" + name for name in (
        "control", "scan_plan", "tahoe_join", "wifi_manage_wide", "wifi_negotiate", "wifi_next",
        "wifi_profile", "wifi_read", "wifi_send", "wifi_installed", "wifi_sent", "wifi_traffic",
        "wifi_lease", "rsn_start", "rsn_commit", "rsn_reply", "pmk", "ptk", "mic", "unwrap",
        "random", "erase", "rsn_group", "ccm_open"))
    require(required <= symbols.keys(),
            f"Missing load, firmware or protocol entry points: {sorted(required - symbols.keys())}")
    require(not any(s.startswith(("_ap_", "_wpa_auth", "_os_get_random", "_eloop_",
                                  "_ccmp_encrypt", "_wlantest_")) for s in symbols),
            "Hardware module includes host test authenticator")
    probe_audit.check_module(binary, manifest, symbols, iokit=True, native=True, station=True)
    require(set(output("nm", "-gjU", binary).splitlines()) == {"_kmod_info", "__realmain", "__antimain"},
            "Module exports exceed expected entry points")
    asm = output("objdump", "-d", "--no-show-raw-insn", binary)
    probe_audit.check_integer_code(asm, "kext")
    imports = set(output("nm", "-ju", binary).splitlines())
    relocations = output("otool", "-rv", binary)
    packet_imports(imports)
    runtime_imports(imports)
    uuid, _, _ = kernel_collection.image(raw, 0)
    base = dict(uuid=uuid, sha256=digest(binary), plist_sha256=digest(plist), import_count=len(imports))
    require(output("lipo", "-archs", binary) == "x86_64", "Wi-Fi module architecture mismatch")
    require(re.findall(r"^\s*uuid ([0-9A-F-]+)", output("otool", "-l", binary), re.M) == [uuid],
            "LC_UUID differs from parsed Mach-O header")
    if profile is None:
        apple.check_branches(relocations)
        return base
    pending = imports.copy()
    with apple.KC.open("rb") as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as data:
        apple.check_branches(relocations, data)
        entries, _ = kernel_collection.collection(data)
        vtables = tahoe.audit(binary, profile, data, station=True, awdl=True)
        native = {key: value for key, value in profile["uuids"].items() if key in LIBS}
        for key, expected in [(PCI, PCI_UUID), ("com.apple.kernel", profile["uuids"]["com.apple.kernel"]),
                              *native.items()]:
            require(key in entries, f"Missing component {key}")
            actual, table, _ = kernel_collection.image(data, entries[key])
            require(expected == actual, f"System component updated: {key}")
            pending.difference_update(name for _, name in kernel_collection.definitions(data, table))
    require(not pending, f"Boot collection does not provide {sorted(pending)}")
    report = run("kmutil", "libraries", "-p", bundle, "--undef-symbols", text=True,
                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout
    libs = dependencies(imports, report)
    warnings = probe.diagnostics(bundle)
    return dict(base, imports=libs, diagnostics=warnings, native_uuids=native, vtables=vtables,
                pci_uuid=PCI_UUID)


def flags(diagnostic):
    result = ['-DWA_SCHEDULE="discovery"', "-DWA_AWDL", "-DWA_RUNTIME_MSI", "-DWA_SCAN_SLICES",
              "-DWA_HT20", "-DWA_TX_BA", "-DWA_RX_BA", "-DWA_VHT80", "-DWA_HE80"]
    if diagnostic:
        result += ["-DWA_EVENT_PROBE", "-DWA_BA_PROBE"]
    return result


def build(work, key, debug, local):
    from tools.analysis import hostap, region

    extra = flags(debug)
    profile = json.loads(apple.PROFILE.read_text()) if local else None
    abi = apple.check(extra) if local else None
    if abi:
        require(len(abi["slots"]) == 6 and abi["compiled_slots"] == 2162 and len(abi["sizes"]) == 38,
                "Tahoe check count changed")
    ucode, pnvm, _ = firmware_inputs()
    # Wave 1: assemble firmware blob, compile standalone Rust firmware FFI, and build control.rs
    # (which produces libwhateverair_core.rlib once cleanly before parallel Rust crates).
    image_obj, fw_rust, control_obj, (folder, hashes) = _parallel([
        lambda: data_object(work, ucode, pnvm),
        lambda: rust(work, "wifi/vendors/intel/bz/abi/firmware.rs", core=False),
        lambda: rust(work, "wifi/bridge/control.rs"),
        lambda: hostap.prepare(work),
    ])
    probe_audit.check_ir((work / "firmware.ll").read_text(),
                         {"wa_bz_parse_ucode", "wa_bz_select_pnvm"})
    mem = {"___bzero", "_memcmp", "_memcpy", "_memset"}
    # Wave 2: compile remaining independent kernel Rust objects in parallel, preserving exact link order.
    rest_rust = _parallel([
        lambda: rust(work, "wifi/bridge/wifi.rs", mem, cfg=("--cfg", "wa_ba_probe") if debug else ()),
        lambda: rust(work, "wifi/bridge/discovery.rs", mem, cfg=("--cfg", "wa_event_probe") if debug else ()),
        *[lambda s=src: rust(work, "wifi/frontends/apple/tahoe/abi/" + s + ".rs", mem)
          for src in ("join", "scan_plan", "tahoe")],
        lambda: security(work),
    ])
    objects = [image_obj, fw_rust, control_obj, *rest_rust]
    probe_audit.check_ir((work / "tahoe.ll").read_text(),
                         {"wa_tahoe_result", "wa_tahoe_status", "wa_tahoe_request"})
    require(set(output("nm", "-ju", work / "tahoe.o").splitlines()) <= {"_memcmp", "_memcpy"},
            "Tahoe scan encoder introduced additional dependencies")
    bundle = module(work, key, objects, folder, extra)
    binary = (bundle / EXEC).read_bytes()
    for marker in (
        "WAWakeProbe", "WAQueueProbe", "WAScanProbe", "WAWclProbe", "WARegionProbe", "WARoam",
        "WAHomeEcho", "WADiscoveryProbe", "WAAwdlClock", "WAAwdlMonitor", "WAAwdlStep",
        "WAAwdlSequence", "WAAwdlEvidence", "_wa_awdl_observe_sequence", "_wa_awdl_rate_elements",
        "WABaProbe", "_wa_wifi_ht_evidence",
    ):
        require((marker.encode() + b"\0" in binary) == debug,
                f"Diagnostic marker differs from configuration: {marker}")
    for marker in (
        "WASchedule", "WhateverAirAWDL", "WABE200", "_wa_awdl_write", "_wa_awdl_read",
        "_wa_awdl_follow", "_wa_awdl_peer_sequence", "_wa_awdl_encap", "_wa_awdl_decap",
        "_wa_decide_radio", "_wa_admit_direct", "-waoff",
    ):
        require(marker.encode() + b"\0" in binary, f"Missing required marker: {marker}")
    report = audit(bundle, profile, key, ucode, pnvm)
    report.update(
        abi=abi,
        inputs_sha256=key,
        firmware_sha256=[upstream.digest(ucode), upstream.digest(pnvm)],
        mode="discovery",
        event_probe=debug,
        ba_probe=debug,
        region=region.database(work),
    )
    return bundle, report, None, folder, hashes


def notice(work, headers, report):
    del headers
    report["upstream"] = PLAN["revision"]
    fw = PLAN["firmware"]
    license_text = upstream.read("intel/wifi", fw["license_path"])
    require(license_text and b"Copyright" in license_text, "Missing Intel Wi-Fi firmware license")
    linux_bsd = upstream.read("intel/linux", "LICENSES/preferred/BSD-3-Clause").decode("utf-8")
    out = work / NOTICE_FILE
    out.write_text(
        f"torvalds/linux {PLAN['revision']}\n"
        f"drivers/net/wireless/intel/iwlwifi/\n"
        f"Reference hardware constants and ABI structures verified against pinned Linux iwlwifi/iwlmld.\n\n"
        f"{linux_bsd}\n",
        encoding="utf-8",
    )
    with out.open("ab") as handle:
        handle.write(f"\n\n{fw['source']} {fw['revision']}\n".encode("utf-8"))
        for entry in fw["files"]:
            handle.write(f"{entry['sha256']}  {entry['path']}\n".encode("utf-8"))
        handle.write(b"\n" + license_text)
    report.update(firmware_source=fw["revision"], firmware_sha256=[f["sha256"] for f in fw["files"]])
