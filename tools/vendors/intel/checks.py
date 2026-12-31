"""Hardware-specific offline verification suites for Intel BE200 Wi-Fi and Bluetooth."""
import tempfile
from pathlib import Path

from tools.apple import probe
from tools.core import upstream
from tools.core.common import BUILD, ROOT, SAN, WARN, run
from tools.vendors.intel import bt, wifi


def _compile_and_run(work, name, sources, extra_flags=(), args=()):
    exe = work / name
    run("xcrun", "clang++", "-std=c++17", "-O1", *WARN, *SAN,
        "-Iwifi", "-I.", *extra_flags, *sources, "-o", exe)
    run(exe, *args)


def _host_rust_objects(work, debug):
    # Compile shared host Rust objects once into work for end-to-end tests.
    return [
        probe.host_object(work, "wifi/bridge/control.rs"),
        probe.host_object(work, "wifi/bridge/wifi.rs",
                          cfg=("--cfg", "wa_ba_probe") if debug else ()),
        probe.host_object(work, "wifi/bridge/discovery.rs",
                          cfg=("--cfg", "wa_event_probe") if debug else ()),
    ]


def check_firmware():
    ucode = upstream.target("intel/wifi", wifi.UCODE_FILE)
    pnvm = upstream.target("intel/wifi", wifi.PNVM_FILE)
    wifi.firmware_inputs()
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        work = Path(tmp)
        rlib = work / "libfirmware.rlib"
        run("rustc", "--edition=2024", "-Dwarnings", "--crate-type=rlib",
            "--crate-name=firmware", "wifi/vendors/intel/bz/firmware.rs", "-o", rlib)
        test_bin = work / "firmware-test"
        run("rustc", "--edition=2024", "-Dwarnings", "-O",
            "--extern", f"firmware={rlib}", "tests/wifi/vendors/intel/bz/firmware.rs", "-o", test_bin)
        run(test_bin, ucode, pnvm)
        # Also verify kernel Rust FFI object compiles integer-only with exact exports.
        fw_obj = wifi.rust(work, "wifi/vendors/intel/bz/abi/firmware.rs", core=False)
        from tools.apple import probe_audit
        probe_audit.check_ir((work / "firmware.ll").read_text(),
                             {"wa_bz_parse_ucode", "wa_bz_select_pnvm"})
        _ = (ucode, pnvm, fw_obj)
    return {"ucode_pnvm": "passed", "kernel_ffi": "integer-only"}


def check_boot_and_transport():
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        work = Path(tmp)
        _compile_and_run(work, "boot-test",
                         ["wifi/vendors/intel/bz/boot.cpp", "tests/wifi/vendors/intel/bz/boot.cpp"])
        _compile_and_run(work, "transport-test",
                         ["wifi/vendors/intel/bz/boot.cpp", "wifi/vendors/intel/bz/transport.cpp",
                          "tests/wifi/vendors/intel/bz/transport.cpp"])
    return {"boot": "passed", "transport": "passed"}


def check_mld_and_datapath():
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        work = Path(tmp)
        control_obj = probe.host_object(work, "wifi/bridge/control.rs")
        _compile_and_run(work, "mld-test",
                         ["wifi/vendors/intel/bz/boot.cpp", "wifi/vendors/intel/bz/transport.cpp",
                          "wifi/vendors/intel/bz/mld.cpp", "tests/wifi/vendors/intel/bz/mld.cpp",
                          control_obj])
        _compile_and_run(work, "datapath-scan-test",
                         ["wifi/vendors/intel/bz/boot.cpp", "wifi/vendors/intel/bz/transport.cpp",
                          "wifi/vendors/intel/bz/mld.cpp", "wifi/vendors/intel/bz/scan.cpp",
                          "wifi/vendors/intel/bz/datapath.cpp",
                          "tests/wifi/vendors/intel/bz/datapath_scan.cpp", control_obj])
    return {"mld": "passed", "datapath_scan": "passed"}


def _compile_obj(work, src, extra_flags=()):
    obj = work / (Path(src).stem + ".o")
    run("xcrun", "clang++", "-std=c++17", "-O1", *WARN, *SAN,
        "-Iwifi", "-I.", *extra_flags, "-c", src, "-o", obj)
    return obj


def check_end_to_end(extra_flags, debug):
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        work = Path(tmp)
        rust_objs = _host_rust_objects(work, debug)
        bz_objs = [
            _compile_obj(work, src, extra_flags)
            for src in (
                "wifi/vendors/intel/bz/boot.cpp",
                "wifi/vendors/intel/bz/transport.cpp",
                "wifi/vendors/intel/bz/mld.cpp",
                "wifi/vendors/intel/bz/awdl.cpp",
            )
        ]
        _compile_and_run(work, "awdl-unit",
                         [*bz_objs, "tests/wifi/vendors/intel/bz/awdl.cpp", rust_objs[0]],
                         extra_flags=extra_flags)
        rest_objs = [
            _compile_obj(work, src, extra_flags)
            for src in (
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
        ]
        all_objs = [*bz_objs, *rest_objs, *rust_objs]
        _compile_and_run(work, "e2e-station",
                         [*all_objs, "tests/wifi/vendors/intel/bz/end_to_end.cpp"],
                         extra_flags=extra_flags)
        _compile_and_run(work, "e2e-awdl",
                         [*all_objs, "tests/wifi/vendors/intel/bz/awdl_e2e.cpp"],
                         extra_flags=extra_flags)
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
