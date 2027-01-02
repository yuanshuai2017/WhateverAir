"""Hardware-specific offline verification suites for Intel BE200 Wi-Fi and Bluetooth."""
from concurrent.futures import ThreadPoolExecutor
import os
import tempfile
from pathlib import Path

from tools.apple import probe, probe_audit
from tools.core import upstream
from tools.core.common import BUILD, SAN, WARN, run
from tools.vendors.intel import bt, wifi

WORKERS = max(1, os.cpu_count() or 1)
PARALLEL = True


def _parallel(tasks):
    if len(tasks) <= 1 or WORKERS == 1:
        return [fn() for fn in tasks]
    with ThreadPoolExecutor(max_workers=min(WORKERS, len(tasks))) as pool:
        futures = [pool.submit(fn) for fn in tasks]
        return [f.result() for f in futures]


def _compile_obj(work, src, extra_flags=()):
    obj = work / (src.replace("/", "_") + ".o")
    run("xcrun", "clang++", "-std=c++17", "-O1", *WARN, *SAN,
        "-Iwifi", "-I.", *extra_flags, "-c", src, "-o", obj)
    return obj


def _compile_and_run(work, name, inputs, extra_flags=(), args=()):
    exe = work / name
    run("xcrun", "clang++", "-std=c++17", "-O1", *WARN, *SAN,
        "-Iwifi", "-I.", *extra_flags, *inputs, "-o", exe)
    run(exe, *args)


def check_firmware():
    ucode = upstream.target("intel/wifi", wifi.UCODE_FILE)
    pnvm = upstream.target("intel/wifi", wifi.PNVM_FILE)
    wifi.firmware_inputs()
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        work = Path(tmp)

        def host_fw():
            rlib = work / "libfirmware.rlib"
            run("rustc", "--edition=2024", "-Dwarnings", "--crate-type=rlib",
                "--crate-name=firmware", "wifi/vendors/intel/bz/firmware.rs", "-o", rlib)
            test_bin = work / "firmware-test"
            run("rustc", "--edition=2024", "-Dwarnings", "-O",
                "--extern", f"firmware={rlib}", "tests/wifi/vendors/intel/bz/firmware.rs", "-o", test_bin)
            run(test_bin, ucode, pnvm)

        def kernel_ffi():
            wifi.rust(work, "wifi/vendors/intel/bz/abi/firmware.rs", core=False)
            probe_audit.check_ir((work / "firmware.ll").read_text(),
                                 {"wa_bz_parse_ucode", "wa_bz_select_pnvm"})

        _parallel([host_fw, kernel_ffi])
    return {"ucode_pnvm": "passed", "kernel_ffi": "integer-only"}


def check_boot_and_transport():
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        work = Path(tmp)
        boot_o, trans_o, boot_t, trans_t = _parallel([
            lambda s=src: _compile_obj(work, s)
            for src in (
                "wifi/vendors/intel/bz/boot.cpp",
                "wifi/vendors/intel/bz/transport.cpp",
                "tests/wifi/vendors/intel/bz/boot.cpp",
                "tests/wifi/vendors/intel/bz/transport.cpp",
            )
        ])
        _parallel([
            lambda: _compile_and_run(work, "boot-test", [boot_o, boot_t]),
            lambda: _compile_and_run(work, "transport-test", [boot_o, trans_o, trans_t]),
        ])
    return {"boot": "passed", "transport": "passed"}


def check_mld_and_datapath():
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        work = Path(tmp)
        srcs = (
            "wifi/vendors/intel/bz/boot.cpp",
            "wifi/vendors/intel/bz/transport.cpp",
            "wifi/vendors/intel/bz/mld.cpp",
            "wifi/vendors/intel/bz/scan.cpp",
            "wifi/vendors/intel/bz/datapath.cpp",
            "tests/wifi/vendors/intel/bz/mld.cpp",
            "tests/wifi/vendors/intel/bz/datapath_scan.cpp",
        )
        results = _parallel([
            lambda: probe.host_object(work, "wifi/bridge/control.rs"),
            *[lambda s=src: _compile_obj(work, s) for src in srcs],
        ])
        control_o, boot_o, trans_o, mld_o, scan_o, data_o, mld_t, data_t = results
        _parallel([
            lambda: _compile_and_run(work, "mld-test", [boot_o, trans_o, mld_o, mld_t, control_o]),
            lambda: _compile_and_run(work, "datapath-scan-test",
                                     [boot_o, trans_o, mld_o, scan_o, data_o, data_t, control_o]),
        ])
    return {"mld": "passed", "datapath_scan": "passed"}


def check_end_to_end(extra_flags, debug):
    from tools.analysis import hostap

    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        work = Path(tmp)
        bz_srcs = (
            "wifi/vendors/intel/bz/boot.cpp",
            "wifi/vendors/intel/bz/transport.cpp",
            "wifi/vendors/intel/bz/mld.cpp",
            "wifi/vendors/intel/bz/awdl.cpp",
        )
        rest_srcs = (
            "wifi/bridge/client.cpp",
            "wifi/bridge/aggregation.cpp",
            "wifi/bridge/coordinator.cpp",
            "wifi/bridge/visit.cpp",
            "wifi/bridge/discovery_work.cpp",
            "wifi/bridge/direct_aggregation.cpp",
            "wifi/vendors/intel/bz/scan.cpp",
            "wifi/vendors/intel/bz/datapath.cpp",
            "wifi/targets/intel/machine.cpp",
        )
        test_srcs = (
            "tests/wifi/vendors/intel/bz/awdl.cpp",
            "tests/wifi/vendors/intel/bz/end_to_end.cpp",
            "tests/wifi/vendors/intel/bz/awdl_e2e.cpp",
        )
        # Wave 1: build control.rs (which also creates libwhateverair_core.rlib once), hostap primitives
        # folder, and all C++ objects in parallel.
        wave1 = _parallel([
            lambda: probe.host_object(work, "wifi/bridge/control.rs"),
            lambda: hostap.prepare(work),
            *[lambda s=src: _compile_obj(work, s, extra_flags) for src in (*bz_srcs, *rest_srcs, *test_srcs)],
        ])
        control_o = wave1[0]
        crypto_folder, _ = wave1[1]
        bz_objs = wave1[2:2 + len(bz_srcs)]
        rest_objs = wave1[2 + len(bz_srcs):2 + len(bz_srcs) + len(rest_srcs)]
        awdl_t, station_t, awdl_e2e_t = wave1[2 + len(bz_srcs) + len(rest_srcs):]

        # Wave 2: build remaining Rust bridge objects + hostap crypto primitives + link/run awdl-unit.
        wifi_o, disc_o, sec_o, crypto_o, _ = _parallel([
            lambda: probe.host_object(work, "wifi/bridge/wifi.rs",
                                      cfg=("--cfg", "wa_ba_probe") if debug else ()),
            lambda: probe.host_object(work, "wifi/bridge/discovery.rs",
                                      cfg=("--cfg", "wa_event_probe") if debug else ()),
            lambda: probe.host_object(work, "wifi/bridge/security.rs"),
            lambda: hostap.compile_object(work, crypto_folder),
            lambda: _compile_and_run(work, "awdl-unit", [*bz_objs, awdl_t, control_o],
                                     extra_flags=extra_flags),
        ])

        # Wave 3: link and run station (with real Personal RSN/TKIP/CCMP) + AWDL E2E in parallel.
        all_objs = [*bz_objs, *rest_objs, control_o, wifi_o, disc_o, sec_o, crypto_o]
        _parallel([
            lambda: _compile_and_run(work, "e2e-station", [*all_objs, station_t], extra_flags=extra_flags),
            lambda: _compile_and_run(work, "e2e-awdl", [*all_objs, awdl_e2e_t], extra_flags=extra_flags),
        ])
    return {"station_e2e": "passed", "awdl_unit": "passed", "awdl_e2e": "passed"}


def direct_rx(directory, packets):
    exe = directory / "be200_direct_rx"
    run("xcrun", "clang++", "-std=c++17", "-O1", *WARN, *SAN, "-Iwifi", "-I.",
        "wifi/vendors/intel/bz/datapath.cpp", "tests/wifi/vendors/intel/direct_rx.cpp", "-o", exe)
    run(exe, input=packets)


def checks():
    return {
        "firmware": ("BE200 c110 ucode/PNVM parser and kernel FFI", check_firmware),
        "boot": ("BE200 Context Info v2 boot and Gen3 transport", check_boot_and_transport),
        "mld": ("BE200 MLD control plane, UMAC scan v18 and datapath", check_mld_and_datapath),
        "release": ("BE200 station + AWDL end-to-end (release)",
                    lambda: check_end_to_end(wifi.flags(False), False)),
        "debug": ("BE200 station + AWDL end-to-end (debug)",
                  lambda: check_end_to_end(wifi.flags(True), True)),
        "bt": ("BE200 Bluetooth 2-stage SFI/IML/DDC loader and mutations", bt.check),
    }
