"""Build the Wi-Fi kernel extension and verify framework dependencies and the kernel collection."""
import json
import mmap
import plistlib
import re
import subprocess
from collections import Counter
from pathlib import Path

from tools.apple import apple, kernel_collection, probe, probe_audit, tahoe
from tools.vendors.mediatek import mt7922, firmware, mt76
from tools.core import upstream
from tools.core.common import provider_matches, VERSION, SAN, WARN, output, require, run
from tools.core.reproduce import digest

COMMENT = "WhateverAir MT7922"
NAME = "WhateverAir-MediaTek-macOS26"
IDENTIFIER = "org.whateverair.mediatek"
CLASS = "WhateverAirMT7922"
BUNDLE = NAME + ".kext"
EXEC = "Contents/MacOS/" + NAME
NOTICE_TITLE = "MediaTek Wi-Fi Firmware & Linux mt76 Headers"
NOTICE_FILE = "MediaTek-WiFi-NOTICE.txt"
PCI = "com.apple.iokit.IOPCIFamily"
PCI_UUID = "227771C6-ADC2-30C7-8408-263F723CF81C"
LIBS = {PCI: "2.9", "com.apple.kpi.iokit": "25.0.0", "com.apple.kpi.libkern": "25.0.0",
        "com.apple.kpi.mach": "25.0.0", "com.apple.kpi.bsd": "25.0.0", "com.apple.iokit.IO80211Family": "1200.13.1",
        "com.apple.iokit.IONetworkingFamily": "3.4", "com.apple.iokit.IOSkywalkFamily": "1.0",
        "com.apple.driver.corecapture": "1.0.4"}


def radio_fields():
    from tools.analysis import diagnostics
    return "WAMT7922", diagnostics.MTK, "error rollback ready"


def info():
    personality = dict(CFBundleIdentifier=IDENTIFIER, IOClass=CLASS, IOProviderClass="IOPCIDevice",
                       IOMatchCategory="IODefaultMatchCategory", IOResourceMatch="IOBSD",
                       IOPCIPrimaryMatch="0x792214c3 0x061614c3 0x79220b48",
                       IOPCIClassMatch="0x02800000&0xffffff00")
    return dict(CFBundleIdentifier=IDENTIFIER, CFBundleExecutable=NAME, CFBundleName=NAME,
                CFBundlePackageType="KEXT", CFBundleVersion=VERSION, CFBundleShortVersionString=VERSION, CFBundleInfoDictionaryVersion="6.0",
                OSBundleLibraries=LIBS, IOKitPersonalities={"MT7922 PCIe": personality})


def sources(work, revision):
    directory = work / revision[:12]
    _, files = mt76.inventory(revision)
    # registers.hpp uses offsets within original windows. Match upstream base addresses, BAR offsets and ranges.
    pattern = rb"\{\s*(0x[0-9a-f]+),\s*(0x[0-9a-f]+),\s*(0x[0-9a-f]+)\s*\}"
    windows = {tuple(int(x, 16) for x in row)
               for row in re.findall(pattern, files["mt7921/pci.c"], re.I)}
    required = {(0x7c060000, 0xe0000, 0x10000), (0x820cd000, 0x0f000, 0x01000),
                (0x820d0000, 0x30000, 0x10000), (0x820e4000, 0x21000, 0x00400),
                (0x820e7000, 0x21e00, 0x00200), (0x820e9000, 0x23400, 0x00200),
                (0x820e5000, 0x21400, 0x00800)}
    require(required <= windows, "Upstream fixed windows changed. Recheck MT7922 addresses.")
    cfg = upstream.read("linux", "include/net/cfg80211.h")
    require(re.search(rb"IEEE80211_CHAN_DISABLED\s*=\s*BIT\(0\),", cfg) and
            re.search(rb"IEEE80211_CHAN_NO_IR\s*=\s*BIT\(1\),", cfg),
            "Upstream channel flags changed. Recheck restrictions on initiating transmissions.")
    mt76.prepare_scan(files, directory, revision)
    firmware.prepare(files, directory)
    mt7922.prepare(files, directory)
    return directory


def host(directory):
    program = directory / "attach-test"
    run("xcrun", "clang++", "-std=c++17", "-O1", *WARN, *SAN, "-Iwifi", "-I.", "-I", directory,
        "wifi/vendors/mediatek/mt792x/attach.cpp", "tests/wifi/vendors/mediatek/mt76/attach.cpp", "-o", program)
    run(program)


def module(work, headers, fingerprint, objects, folder, extra_flags):
    from tools.analysis import hostap
    sdk, version, flags, cxx = apple.kernel_flags()
    flags.extend(extra_flags)
    sources = [
        "wifi/targets/mediatek/station_service.cpp", *mt7922.SOURCES, "wifi/targets/mediatek/images.cpp",
        "wifi/vendors/mediatek/mt792x/interrupt.cpp", "wifi/vendors/mediatek/mt792x/pipe.cpp", "wifi/vendors/mediatek/mt792x/scan_run.cpp",
        "wifi/vendors/mediatek/mt792x/station.cpp", "wifi/vendors/mediatek/mt792x/transmit.cpp", "wifi/bridge/client.cpp",
        "wifi/bridge/aggregation.cpp", "wifi/bridge/coordinator.cpp", "wifi/bridge/visit.cpp", "wifi/targets/mediatek/machine.cpp",
        "wifi/bridge/discovery_work.cpp", "wifi/bridge/direct_aggregation.cpp", "wifi/frontends/apple/tahoe/discovery.cpp",
        "wifi/frontends/apple/tahoe/console.cpp", "wifi/frontends/apple/tahoe/engine.cpp", "wifi/targets/mediatek/board.cpp"]
    objects.append(hostap.compile_object(work, folder, flags))
    # Only this target sees private 25G332 headers. The backend uses pinned Linux headers and its own interfaces.
    private = tahoe.prepare(work, True, "-DWA_AWDL" in extra_flags)
    obj = work / "native.o"
    run("xcrun", "clang++", *private, *flags, *cxx, "-c", "wifi/frontends/apple/tahoe/native.cpp",
        "-o", obj)
    objects.append(obj)
    for src in ("wifi/targets/mediatek/module.c", "wifi/platform/darwin/pci.cpp", "wifi/platform/darwin/transfer.cpp", *sources):
        obj = work / (Path(src).name + ".o")
        cpp = src.endswith(".cpp")
        extra = ["-I", headers] if src.startswith("wifi/vendors/") else []
        if src.endswith("/images.cpp"):
            extra = ["-I", work]
        if src.endswith("/station_service.cpp"):
            extra = ["-I", work / "tahoe", "-I", work, "-Wno-deprecated-declarations", f'-DWA_INPUT="{fingerprint}"']
        if cpp and not extra:
            # The SDK deprecates all of IOPCIDevice. Limit the exception to source files using that type.
            extra.extend(["-Wno-deprecated-declarations", f'-DWA_INPUT="{fingerprint}"'])
        run("xcrun", "clang++" if cpp else "clang", *flags, *(cxx if cpp else ["-std=c11"]),
            *extra, "-c", src, "-o", obj)
        objects.append(obj)
    bundle = work / BUNDLE
    binary = bundle / EXEC
    binary.parent.mkdir(parents=True)
    plist = bundle / "Contents/Info.plist"
    plist.write_bytes(plistlib.dumps(info()))
    run("plutil", "-lint", "-s", plist)
    run("xcrun", "ld", "-arch", "x86_64", "-kext", "-platform_version", "macos", version, version,
        "-dead_strip",
        "-fatal_warnings", "-undefined", "dynamic_lookup", "-exported_symbol", "_kmod_info",
        "-exported_symbol", "__realmain", "-exported_symbol", "__antimain",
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
    # kmutil may reorder identical symbols. Pin component order to reproduce reports and packages byte for byte.
    return dict(sorted(Counter(providers.values()).items()))


def runtime_imports(imports):
    forbidden = sorted(s for s in imports if re.search(
        "ieee80211|panic_fmt|rust_eh|__cxa_throw|___cxa_pure_virtual", s))
    require(not forbidden, f"Unexpected protocol stack or runtime dependencies in native target: {', '.join(forbidden)}")


def packet_imports(imports, station):
    packet = {"_mbuf_" + method for method in ("allocpacket", "copydata", "data", "freem",
              "nextpkt", "setnextpkt", "pkthdr_len", "pkthdr_setlen", "setdata", "get_traffic_class")} if station else set()
    actual = {s for s in imports if s.startswith("_mbuf")}
    require(actual == packet, f"Native mbuf API mismatch: added {sorted(actual-packet)}, missing {sorted(packet-actual)}")


def audit(bundle, profile, fingerprint, *, station=False, awdl=False):
    binary = bundle / EXEC
    plist = bundle / "Contents/Info.plist"
    manifest = plistlib.loads(plist.read_bytes())
    require(manifest == info() and fingerprint.encode() in binary.read_bytes(), "Module identity mismatch")
    symbols = {name: int(value, 16) for value, name in
               re.findall(r"^([0-9a-f]+) \w (\S+)$", output("nm", "-n", binary), re.M)}
    required = {"_kmod_info", "__realmain", "__antimain", "_wa_mt7922_caps", "_wa_tahoe_result",
                "_wa_tahoe_status", "__ZN17WhateverAirMT79225startEP9IOService"}
    if station:
        required.update("_wa_" + name for name in (
            "control", "scan_plan", "tahoe_join", "wifi_manage_wide", "wifi_negotiate", "wifi_next", "wifi_profile", "wifi_read",
            "wifi_send", "wifi_installed", "wifi_sent", "wifi_traffic", "wifi_lease", "rx_frame", "rsn_start", "rsn_commit", "rsn_reply",
            "pmk", "ptk", "mic", "unwrap", "random", "erase", "rsn_group", "ccm_open"))
        require(not {"_wa_scan_step", "_wa_mt7922_domain", "_wa_mt7922_listen", "_wa_tahoe_request"}
                & symbols.keys(), "Resident target includes one-shot takeover code")
        require(not any(s.startswith(("_ap_", "_wpa_auth", "_os_get_random", "_eloop_",
                                      "_ccmp_encrypt", "_wlantest_")) for s in symbols),
                "Hardware module includes host test authenticator")
    else:
        required.update({"_wa_mt7922_observe", "_wa_mt7922_listen", "_wa_mt7922_domain",
                         "_wa_scan_step", "_wa_tahoe_request"})
    require(required <= symbols.keys(), f"Missing load, firmware or protocol entry points: {sorted(required-symbols.keys())}")
    require(not {"_wa_probe_selftest", "_wa_awdl_record", "_wa_awdl_record_read"} & symbols.keys(),
            "Menu target unexpectedly links the bootstrap probe")
    probe_audit.check_module(binary, manifest, symbols, iokit=True, native=True, station=station)
    require(set(output("nm", "-gjU", binary).splitlines()) == {"_kmod_info", "__realmain", "__antimain"},
            "Module exports exceed expected entry points")
    asm = output("objdump", "-d", "--no-show-raw-insn", binary)
    probe_audit.check_integer_code(asm, "kext")
    imports = set(output("nm", "-ju", binary).splitlines())
    relocations = output("otool", "-rv", binary)
    packet_imports(imports, station)
    runtime_imports(imports)
    uuid, _, _ = kernel_collection.image(binary.read_bytes(), 0)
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
        vtables = tahoe.audit(binary, profile, data, station=station, awdl=awdl)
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


def rust(work, source, allowed=(), *, cfg=()):
    name = Path(source).stem
    probe.rust_object(work, source, core=True, cfg=cfg)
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


def build(work, key, debug, local):
    from tools.analysis import hostap, region
    extra = flags(debug)
    profile = json.loads(apple.PROFILE.read_text()) if local else None
    abi = apple.check(extra) if local else None
    if abi:
        require(len(abi["slots"]) == 6 and abi["compiled_slots"] == 2162 and len(abi["sizes"]) == 38,
                "Tahoe check count changed")
    headers = sources(work, mt76.PLAN["revision"])
    plan = firmware.compile_plan(work)
    traces = firmware.compare(headers, plan)
    image = mt7922.data_object(work, plan[1], traces, kernel=True)
    mt7922.capabilities(work)
    mem = {"___bzero", "_memcmp", "_memcpy", "_memset"}
    objects = [image, work / "mt7922.o", rust(work, "wifi/bridge/control.rs"),
               rust(work, "wifi/vendors/mediatek/mt792x/abi/receive.rs"),
               rust(work, "wifi/bridge/wifi.rs", mem, cfg=("--cfg", "wa_ba_probe") if debug else ()),
               rust(work, "wifi/bridge/discovery.rs", mem, cfg=("--cfg", "wa_event_probe") if debug else ()),
               *(rust(work, "wifi/frontends/apple/tahoe/abi/" + src + ".rs", mem)
                 for src in ("join", "scan_plan", "tahoe")), security(work)]
    probe_audit.check_ir((work / "tahoe.ll").read_text(),
                         {"wa_tahoe_result", "wa_tahoe_status", "wa_tahoe_request"})
    require(set(output("nm", "-ju", work / "tahoe.o").splitlines()) <= {"_memcmp", "_memcpy"},
            "Tahoe scan encoder introduced additional dependencies")
    folder, hashes = hostap.prepare(work)
    bundle = module(work, headers, key, objects, folder, extra)
    binary = (bundle / EXEC).read_bytes()
    for marker in ("WAWakeProbe", "WAQueueProbe", "WAScanProbe", "WAWclProbe", "WARegionProbe", "WARoam", "WAMT7922Boot",
                   "WAHomeEcho", "WADiscoveryProbe", "WAAwdlClock", "WAAwdlMonitor", "WAMT7922Air",
                   "WAMT7922Visit", "WAAwdlStep", "WAAwdlSequence", "WAAwdlEvidence", "WAMT7922Step",
                   "_wa_awdl_observe_sequence", "WAMT7922Direct", "_wa_awdl_rate_elements", "WABaProbe",
                   "WAMT7922Ba", "_wa_wifi_ht_evidence"):
        require((marker.encode() + b"\0" in binary) == debug, f"Diagnostic marker differs from configuration: {marker}")
    for marker in ("WASchedule", "WhateverAirAWDL", "_wa_awdl_write", "_wa_awdl_read", "_wa_awdl_follow",
                   "_wa_awdl_peer_sequence", "_wa_awdl_encap", "_wa_awdl_decap", "_wa_decide_radio",
                   "_wa_admit_direct", "-waoff"):
        require(marker.encode() + b"\0" in binary, f"Missing required marker: {marker}")
    require(b"WAMT7922Radio\0" not in binary, "Legacy radio probe enabled unexpectedly")
    mt7922.audit_images(bundle / EXEC, plan[1])
    report = audit(bundle, profile, key, station=True, awdl=True)
    report.update(abi=abi, inputs_sha256=key, firmware_sha256=[digest(path) for path in plan[1]],
                  mode="discovery", event_probe=debug, ba_probe=debug, region=region.database(work))
    return bundle, report, headers, folder, hashes


def notice(work, headers, report):
    report["upstream"] = mt76.PLAN["revision"]
    copyright_lines = []
    for path in ("mt792x_regs.h", "mt7921/regs.h"):
        text = (headers / path).read_text()
        lines = [line for line in text.splitlines() if "Copyright" in line]
        require(lines and "SPDX-License-Identifier: BSD-3-Clause-Clear" in text,
                "Register header notice changed. Review it again.")
        copyright_lines.extend([path, *lines])
    (work / "MediaTek-WiFi-NOTICE.txt").write_text("torvalds/linux " + report["upstream"] +
                               "\ndrivers/net/wireless/mediatek/mt76/\n" +
                               "\n".join(copyright_lines) + "\n\n" +
                               (headers / "BSD-3-Clause-Clear").read_text())
    fw = mt76.PLAN["firmware"]
    license_text = upstream.read("mediatek/wifi", fw["license_path"])
    require(license_text and b"Copyright" in license_text, "Missing firmware notice for pinned revision")
    with (work / "MediaTek-WiFi-NOTICE.txt").open("ab") as notice:
        notice.write(("\n\n" + fw["source"] + " " + fw["revision"] + "\n").encode())
        for file in fw["files"]:
            notice.write((file["sha256"] + "  " + file["path"] + "\n").encode())
        notice.write(b"\n" + license_text)
    report.update(firmware_source=fw["revision"], firmware_sha256=[f["sha256"] for f in fw["files"]])
