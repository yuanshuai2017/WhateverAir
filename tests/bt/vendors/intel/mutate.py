"""Targeted mutation verification for Intel BE200 Bluetooth loader."""
from concurrent.futures import ThreadPoolExecutor
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[4]))
from tools.core.common import ROOT, WARN, SAN, require


MUTATIONS = [
    ("skip_rsa_css_check",
     "if (bytes[0] != 0x06 || le32(bytes + 4) * 4u != rsaHeaderLen ||\n            le32(bytes + 8) != cssVerRsa)",
     "if (false)"),
    ("skip_ecdsa_header_send",
     "if (!secureSend(0x00, img.bytes + rsaHeaderLen, 128, sawDone, doneOk) ||",
     "if (false ||"),
    ("skip_secure_send_result_check",
     "if (ev[3] != 0) r.stage = \"verify-err\";\n                return ev[3] == 0;",
     "return true;"),
    ("secure_send_result_wrong_pipe",
     "if (!usb.live() || usb.ms() >= until || !usb.submit()) return false;\n            unsigned n = 0;\n            if (!usb.wait(ev, n, until)) {\n                usb.cancel();\n                return false;\n            }",
     "if (!usb.live() || usb.ms() >= until) return false;\n            unsigned n = 0;\n            if (!usb.bulkRead(ev, n, until)) return false;"),
    ("skip_secure_send_inline_result",
     "doneOk = (ev[3] == 0);",
     "doneOk = true;"),
    ("wrong_reset_boot_addr",
     "uint8_t(bootAddr & 0xffu), uint8_t((bootAddr >> 8) & 0xffu),",
     "0x00, 0x00,"),
    ("skip_ddc_load",
     "loadDdc();",
     "(void)0;"),
    ("ddc_omit_length_byte",
     "hciControl(opWriteDdc, bundle.ddc.bytes + pos, uint8_t(len + 1u), nullptr, nullptr, 2000)",
     "hciControl(opWriteDdc, bundle.ddc.bytes + pos + 1, len, nullptr, nullptr, 2000)"),
    ("skip_dsbr",
     "if (!setDsbr(ver)) return false;",
     "(void)ver;"),
    ("skip_event_mask",
     "if (!hciControl(opSetEventMask, mask, sizeof(mask))) return false;",
     "(void)mask;"),
    ("skip_ddc_validation",
     "if (len < 3 || len > 254 || size - pos < 1u + len) return false;",
     "if (false && (len < 3 || len > 254 || size - pos < 1u + len)) return false;"),
]


def run_one(mut_root, src, fw_args, case_spec):
    name, old, new = case_spec
    require(old in src, f"Mutation pattern missing: {name}")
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
        res = subprocess.run([str(exe), *fw_args], capture_output=True, text=True)
        require(res.returncode != 0, f"Mutation SURVIVED: {name}")
    finally:
        shutil.rmtree(case, ignore_errors=True)


def main():
    work = Path(sys.argv[1])
    fw_args = sys.argv[2:]
    src = (ROOT / "bt/vendors/intel/be200.hpp").read_text()
    mut_root = work / "bt-intel-mut"
    workers = min(len(MUTATIONS), max(1, os.cpu_count() or 1))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(run_one, mut_root, src, fw_args, spec) for spec in MUTATIONS]
        for fut in futures:
            fut.result()
    print(f"All {len(MUTATIONS)}/{len(MUTATIONS)} Intel Bluetooth mutations KILLED")


if __name__ == "__main__":
    main()
