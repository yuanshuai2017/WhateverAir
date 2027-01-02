"""Targeted parallel mutation verification for Intel BE200 Bluetooth loader (A) and patcher (B)."""
from concurrent.futures import ThreadPoolExecutor
import os
import resource
import shutil
import signal
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[4]))
from tools.core.common import ROOT, WARN, SAN, require

LOADER_MUTATIONS = [
    ("A-skip_rsa_css_check",
     "if (bytes[0] != 0x06 || le32(bytes + 4) * 4u != rsaHeaderLen ||\n            le32(bytes + 8) != cssVerRsa)",
     "if (false)"),
    ("A-skip_ecdsa_header_send",
     "if (!secureSend(0x00, img.bytes + rsaHeaderLen, 128, sawDone, doneOk) ||",
     "if (false ||"),
    ("A-skip_secure_send_result_check",
     "if (ev[3] != 0) r.stage = \"verify-err\";\n                return ev[3] == 0;",
     "return true;"),
    ("A-secure_send_result_wrong_pipe",
     "            return doneOk;\n        }\n        const uint64_t until = usb.ms() + 5000;\n        uint8_t ev[257];\n        for (;;) {\n            if (!usb.live() || usb.ms() >= until || !usb.submit()) return false;\n            unsigned n = 0;\n            if (!usb.wait(ev, n, until)) {\n                usb.cancel();\n                return false;\n            }",
     "            return doneOk;\n        }\n        const uint64_t until = usb.ms() + 5000;\n        uint8_t ev[257];\n        for (;;) {\n            if (!usb.live() || usb.ms() >= until) return false;\n            unsigned n = 0;\n            if (!usb.bulkRead(ev, n, until)) return false;"),
    ("A-skip_secure_send_inline_result",
     "doneOk = (ev[3] == 0);",
     "doneOk = true;"),
    ("A-wrong_reset_boot_addr",
     "uint8_t(bootAddr & 0xffu), uint8_t((bootAddr >> 8) & 0xffu),",
     "0x00, 0x00,"),
    ("A-skip_ddc_load",
     "loadDdc();",
     "(void)0;"),
    ("A-ddc_omit_length_byte",
     "hciControl(opWriteDdc, bundle.ddc.bytes + pos, uint8_t(len + 1u), nullptr, nullptr, 2000)",
     "hciControl(opWriteDdc, bundle.ddc.bytes + pos + 1, len, nullptr, nullptr, 2000)"),
    ("A-skip_dsbr",
     "if (!setDsbr(ver)) return false;",
     "(void)ver;"),
    ("A-skip_event_mask",
     "if (!hciControl(opSetEventMask, mask, sizeof(mask))) return false;",
     "(void)mask;"),
    ("A-skip_ddc_validation",
     "if (len < 3 || len > 254 || size - pos < 1u + len) return false;",
     "if (false && (len < 3 || len > 254 || size - pos < 1u + len)) return false;"),
]

# Module B cases: (name, repo_rel_path, old, new, suite, allow_ro_fault)
PATCH_MUTATIONS = [
    ("B-found_usb_dongle_wrong_jmp", "bt/vendors/intel/patch/be200_tahoe.hpp",
     "0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xeb, 0x00,",
     "0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x74, 0x00,", "core", False),
    ("B-third_party_chipset_leave_ja", "bt/vendors/intel/patch/be200_tahoe.hpp",
     "0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90",
     "0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x77, 0x30", "core", False),
    ("B-find_transport_force_srs", "bt/vendors/intel/patch/be200_tahoe.hpp",
     "0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,\n    0x00, 0x00, 0x00, 0x00, 0x00,\n"
     "    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,\n"
     "    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,\n"
     "    0xff, 0xff, 0x00, 0x00, 0xff, 0xff,",
     "0x00, 0x00, 0x00, 0xff, 0x00, 0x00, 0x00,\n    0x00, 0x00, 0x00, 0x00, 0x00,\n"
     "    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,\n"
     "    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,\n"
     "    0xff, 0xff, 0x00, 0x00, 0x00, 0x00,", "core", False),
    ("B-transport_fallback_leave_uart", "bt/vendors/intel/patch/be200_tahoe.hpp",
     "0x00, 0xff, 0x00, 0x00, 0x00\n};",
     "0x00, 0x00, 0x00, 0x00, 0x00\n};", "core", False),
    ("B-fast_connect_wrong_jmp", "bt/vendors/intel/patch/be200_tahoe.hpp",
     "0x45, 0x31, 0xf6, 0xeb, 0x25,",
     "0x45, 0x31, 0xf6, 0x74, 0x25,", "core", False),
    ("B-ext_le_event_mask_leave_cmove", "bt/vendors/intel/patch/be200_tahoe.hpp",
     "0x0f, 0x1f, 0x40, 0x00,",
     "0x48, 0x0f, 0x44, 0xd0,", "core", False),
    ("B-ext_scanning_leave_je", "bt/vendors/intel/patch/be200_tahoe.hpp",
     "constexpr uint8_t kEnableExtendedScanningRepl[34] = {\n"
     "    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,\n"
     "    0x00, 0x00,\n"
     "    0x90, 0x90, 0x90, 0x90, 0x90, 0x90,",
     "constexpr uint8_t kEnableExtendedScanningRepl[34] = {\n"
     "    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,\n"
     "    0x00, 0x00,\n"
     "    0x0f, 0x84, 0x38, 0x01, 0x00, 0x00,", "core", False),
    ("B-ext_advertising_return_zero", "bt/vendors/intel/patch/be200_tahoe.hpp",
     "constexpr uint8_t kEnableExtendedAdvertisingRepl[34] = {\n"
     "    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,\n"
     "    0x00, 0x00,\n"
     "    0x90, 0x90, 0x90, 0x90, 0x90, 0x90,\n"
     "    0x00, 0x00, 0x00, 0x00, 0x00,\n"
     "    0x00, 0x00, 0x00,\n"
     "    0x00, 0x00, 0x00,\n"
     "    0xb8, 0x01, 0x00, 0x00, 0x00, 0x90,",
     "constexpr uint8_t kEnableExtendedAdvertisingRepl[34] = {\n"
     "    0x00, 0x00, 0x00, 0x00, 0x00, 0x00,\n"
     "    0x00, 0x00,\n"
     "    0x90, 0x90, 0x90, 0x90, 0x90, 0x90,\n"
     "    0x00, 0x00, 0x00, 0x00, 0x00,\n"
     "    0x00, 0x00, 0x00,\n"
     "    0x00, 0x00, 0x00,\n"
     "    0xb8, 0x00, 0x00, 0x00, 0x00, 0x90,", "core", False),
    ("B-enhanced_conn_pass_zero", "bt/vendors/intel/patch/be200_tahoe.hpp",
     "0xbf, 0x01, 0x00, 0x00, 0x00, 0x66, 0x90,",
     "0xbf, 0x00, 0x00, 0x00, 0x00, 0x66, 0x90,", "core", False),
    ("B-ext_adv_rand_addr_leave_je", "bt/vendors/intel/patch/be200_tahoe.hpp",
     "0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00",
     "0x0f, 0x84, 0x80, 0x00, 0x00, 0x00", "core", False),
    ("B-ignore_rule_mask", "bt/common/patch/rules.hpp",
     "const uint8_t mask = rule.findMask ? rule.findMask[i] : 0xffu;",
     "const uint8_t mask = 0xffu;", "core", False),
    ("B-stop_at_first_page_match", "bt/common/patch/rules.hpp",
     "if (r.bit < 32) applied |= (1u << r.bit);",
     "if (r.bit < 32) { applied |= (1u << r.bit); return applied; }", "core", False),
    ("B-ignore_target_binary", "bt/common/patch/rules.hpp",
     "if (rule.target != target || !rule.find || !rule.replace || rule.length == 0)",
     "(void)target; if (!rule.find || !rule.replace || rule.length == 0)", "core", False),
    ("B-dirty_clean_apfs_page", "bt/common/patch/page_store.hpp",
     "if (!matchesAny(page, kPageSize, rules, ruleCount, target))\n            return 0;",
     "page[0] = page[0]; if (!matchesAny(page, kPageSize, rules, ruleCount, target)) return 0;",
     "core", True),
    ("B-skip_restore_before_revalidate", "bt/common/patch/page_store.hpp",
     "if (rec && memcmp(page, rec->original, kPageSize) != 0)\n            memcpy(page, rec->original, kPageSize);",
     "(void)page;", "core", False),
    ("B-skip_reapply_after_revalidate", "bt/common/patch/page_store.hpp",
     "if (memcmp(page, existing->patched, kPageSize) != 0)\n                memcpy(page, existing->patched, kPageSize);",
     "(void)page;", "core", False),
    ("B-patch_tainted_page", "bt/common/patch/page_store.hpp",
     "if (!valid) return 0;",
     "if (false && !valid) return 0;", "core", True),
    ("B-evict_on_overflow", "bt/common/patch/page_store.hpp",
     "if (slotIdx >= kCapacity) {\n            ++stats_.overflows;\n            return 0;\n        }",
     "if (slotIdx >= kCapacity) { slotIdx = 0; }", "core", True),
    ("B-skip_e9_conflict_check", "bt/vendors/intel/patch/bridge.hpp",
     "return code != nullptr && code[0] != 0xe9u;",
     "return code != nullptr;", "bridge", False),
    ("B-lock_unrelated_pages", "bt/vendors/intel/patch/bridge.hpp",
     "if (target == Binary::None || !csLock) {",
     "if (!csLock) {", "bridge", False),
    ("B-leak_cslock", "bt/vendors/intel/patch/bridge.hpp",
     "if (csLock) {\n            IOLockFree(csLock);\n            csLock = nullptr;\n        }",
     "csLock = nullptr;", "bridge", False),
]


def run_loader_case(mut_root, src, fw_args, case_spec):
    name, old, new = case_spec
    require(src.count(old) == 1, f"Loader mutation pattern count != 1: {name}")
    case = mut_root / name
    hdr = case / "bt/vendors/intel/be200.hpp"
    hdr.parent.mkdir(parents=True, exist_ok=True)
    hdr.write_text(src.replace(old, new, 1))
    exe = case / "controller"
    try:
        comp = subprocess.run(
            ["xcrun", "clang++", "-std=c++17", *WARN, *SAN, "-I", str(case), "-I", str(ROOT),
             str(ROOT / "tests/bt/vendors/intel/controller.cpp"), "-o", str(exe)],
            capture_output=True, text=True,
        )
        require(comp.returncode == 0, f"Mutation {name} failed to compile:\n{comp.stderr}")
        res = subprocess.run([str(exe), *fw_args], capture_output=True, text=True, timeout=10)
        require(res.returncode == -signal.SIGABRT and "Assertion failed" in res.stderr,
                f"Mutation SURVIVED or unexpected rc={res.returncode}: {name}\n{res.stderr}")
    finally:
        shutil.rmtree(case, ignore_errors=True)


def run_patch_case(mut_root, sources, spec):
    name, rel, old, new, suite, allow_ro = spec
    src = sources[rel]
    require(src.count(old) == 1, f"Patch mutation pattern count != 1: {name} ({src.count(old)})")
    case = mut_root / name
    # Copy patch headers into isolated override root so relative includes resolve to mutated files.
    for rpath, text in sources.items():
        dst = case / rpath
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(text.replace(old, new, 1) if rpath == rel else text)
    exe = case / f"patch-{suite}"
    try:
        cmd = ["xcrun", "clang++", "-std=c++17", *WARN, "-I", str(case), "-I", str(ROOT)]
        if suite == "core":
            cmd += ["-pthread", str(ROOT / "tests/bt/vendors/intel/patch_core.cpp"), "-o", str(exe)]
        else:
            sdk_dir = case / "sdk"
            for hdr_name in ("IOKit/IOLib.h", "mach/vm_param.h", "sys/vnode.h"):
                p = sdk_dir / hdr_name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.touch()
            cmd += ["-I", str(sdk_dir), str(ROOT / "tests/bt/vendors/intel/patch_bridge.cpp"), "-o", str(exe)]
        comp = subprocess.run(cmd, capture_output=True, text=True)
        require(comp.returncode == 0, f"Mutation {name} failed to compile:\n{comp.stderr}")
        res = subprocess.run([str(exe)], capture_output=True, text=True, timeout=10)
        caught_abort = (res.returncode == -signal.SIGABRT and "Assertion failed" in res.stderr)
        caught_ro = (allow_ro and res.returncode in (-signal.SIGSEGV, -signal.SIGBUS))
        require(caught_abort or caught_ro,
                f"Patch mutation SURVIVED or unexpected rc={res.returncode}: {name}\n{res.stderr}")
    finally:
        shutil.rmtree(case, ignore_errors=True)


def main():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    work = Path(sys.argv[1])
    fw_args = sys.argv[2:]
    loader_src = (ROOT / "bt/vendors/intel/be200.hpp").read_text()
    patch_files = (
        "bt/common/patch/rules.hpp",
        "bt/common/patch/page_store.hpp",
        "bt/vendors/intel/patch/be200_tahoe.hpp",
        "bt/vendors/intel/patch/bridge.hpp",
    )
    patch_sources = {rel: (ROOT / rel).read_text() for rel in patch_files}
    mut_root = work / "bt-intel-mut"
    total = len(LOADER_MUTATIONS) + len(PATCH_MUTATIONS)
    workers = min(total, max(1, os.cpu_count() or 1))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            *[pool.submit(run_loader_case, mut_root, loader_src, fw_args, spec) for spec in LOADER_MUTATIONS],
            *[pool.submit(run_patch_case, mut_root, patch_sources, spec) for spec in PATCH_MUTATIONS],
        ]
        for fut in futures:
            fut.result()
    print(f"All {total}/{total} Intel Bluetooth mutations KILLED "
          f"(module A {len(LOADER_MUTATIONS)} + module B {len(PATCH_MUTATIONS)})")


if __name__ == "__main__":
    main()
