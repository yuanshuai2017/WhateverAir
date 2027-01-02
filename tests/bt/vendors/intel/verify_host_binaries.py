"""Check bt/vendors/intel/patch/be200_tahoe.hpp against local macOS Tahoe (Darwin 25) binaries.

Read all rule bytes and masks directly from be200_tahoe.hpp.
With WhateverBT or BlueToolFixup loaded, pages in the UBC may already be modified while untouched
pages retain their original bytes. Verify that each find/replacement pair identifies one unique
location wholly within a single 4 KB page, is idempotent, and has no overlapping rule spans.
"""
import platform
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
HEADER = ROOT / "bt/vendors/intel/patch/be200_tahoe.hpp"


def parse_header_arrays(text):
    arrays = {}
    for m in re.finditer(
            r"constexpr uint8_t (\w+)\[(\d+)\]\s*=\s*\{([^}]+)\};", text, re.S):
        name, size, body = m.group(1), int(m.group(2)), m.group(3)
        vals = []
        for tok in body.split(","):
            tok = tok.strip()
            if not tok:
                continue
            if tok.startswith("'") and tok.endswith("'"):
                inner = tok[1:-1]
                vals.append(0 if inner == r"\0" else ord(inner))
            else:
                vals.append(int(tok, 0))
        assert len(vals) == size, f"{name}: expected {size}, got {len(vals)}"
        arrays[name] = bytes(vals)
    return arrays


def parse_rules(text, arrays):
    table = re.search(r"constexpr Rule kTahoeRules\[\]\s*=\s*\{(.*?)\};", text, re.S)
    assert table, "kTahoeRules not found"
    rules = []
    for m in re.finditer(
            r'\{bit::\w+,\s*Binary::(\w+),\s*"([^"]+)",\s*'
            r'detail::(\w+),\s*(nullptr|detail::\w+),\s*'
            r'detail::(\w+),\s*(nullptr|detail::\w+),\s*sizeof\(detail::\w+\)\}',
            table.group(1)):
        target, name, f_n, fm_n, r_n, rm_n = m.groups()
        f = arrays[f_n]
        fm = bytes([0xff] * len(f)) if fm_n == "nullptr" else arrays[fm_n.split("::")[1]]
        r = arrays[r_n]
        rm = bytes([0xff] * len(r)) if rm_n == "nullptr" else arrays[rm_n.split("::")[1]]
        assert len(f) == len(fm) == len(r) == len(rm), f"{name}: array length mismatch"
        rules.append((target, name, f, fm, r, rm))
    assert len(rules) == 12, f"expected 12 Intel Tahoe rules, got {len(rules)}"
    return rules


def x86_64_slice(path):
    raw = Path(path).read_bytes()
    if struct.unpack(">I", raw[:4])[0] == 0xcafebabe:
        nfat = struct.unpack(">I", raw[4:8])[0]
        for i in range(nfat):
            cputype, _, off, size, _ = struct.unpack(">IIIII", raw[8 + i * 20:28 + i * 20])
            if cputype == 0x01000007:
                assert off % 4096 == 0, f"{path}: x86_64 fat slice offset 0x{off:x} not 4KB aligned"
                return raw[off:off + size]
    return raw


def make_regex(data, mask):
    return b"".join(re.escape(bytes([b])) if m == 0xff else b"." for b, m in zip(data, mask))


def verify_host():
    major = int(platform.release().split(".")[0]) if sys.platform == "darwin" else 0
    if major != 25:
        print(f"Skipping Intel BT host binary checks on Darwin {major} (requires Tahoe 25)")
        return
    bt_path = Path("/usr/sbin/bluetoothd")
    bl_path = Path("/usr/sbin/BlueTool")
    if not (bt_path.is_file() and bl_path.is_file()):
        raise RuntimeError("Tahoe host lacks /usr/sbin/bluetoothd or /usr/sbin/BlueTool")

    text = HEADER.read_text()
    arrays = parse_header_arrays(text)
    rules = parse_rules(text, arrays)

    bins = {
        "BlueTool": x86_64_slice(bl_path),
        "Bluetoothd": x86_64_slice(bt_path),
    }

    # Twin rules (e.g. EnableExtendedScanning and EnableExtendedAdvertising) have disjoint unpatched
    # patterns (vtable +0x9a8 vs +0x918) that normalize to identical bytes once live-patched in UBC.
    # Group by (target, post-patch regex) so each individual find pattern stays <=1 hit while the
    # group's combined unpatched + live-patched offsets match the exact number of rules in the group.
    groups = {}
    for target, name, f, fm, r, rm in rules:
        buf = bins[target]
        rd = bytes(rb if rmb == 0xff else fb for fb, rb, rmb in zip(f, r, rm))
        rmk = bytes(0xff if rmb == 0xff else fmb for fmb, rmb in zip(fm, rm))
        fpat = make_regex(f, fm)
        rpat = make_regex(rd, rmk)
        assert not re.fullmatch(fpat, rd, re.DOTALL), (
            f"{name} still matches after replacement"
        )
        fhits = [m.start() for m in re.finditer(fpat, buf, re.DOTALL)]
        rhits = [m.start() for m in re.finditer(rpat, buf, re.DOTALL)]
        assert len(fhits) <= 1, f"{name} unpatched pattern matched multiple locations: {fhits}"
        groups.setdefault((target, rpat), []).append((name, len(f), fhits, rhits))

    page_spans = {}
    for (target, _), items in groups.items():
        all_fhits = [o for _, _, fh, _ in items for o in fh]
        assert len(all_fhits) == len(set(all_fhits)), (
            f"{target} overlapping unpatched matches in group {[n for n, *_ in items]}"
        )
        all_rhits = sorted(set(o for _, _, _, rh in items for o in rh))
        group_uniq = sorted(set(all_fhits + all_rhits))
        assert len(group_uniq) == len(items), (
            f"{[n for n, *_ in items]} unexpected match count: "
            f"find={len(all_fhits)} repl={len(all_rhits)} offs={[hex(o) for o in group_uniq]}"
        )
        unmatched_rhits = iter(sorted(set(all_rhits) - set(all_fhits)))
        for name, flen, fh, _ in items:
            o = fh[0] if fh else next(unmatched_rhits)
            assert (o // 4096) == ((o + flen - 1) // 4096), (
                f"{name} crosses a 4 KB page boundary at 0x{o:x}"
            )
            page_spans.setdefault((target, o // 4096), []).append((o, o + flen, name))
            print(f"  OK {target:10s} {name:30s} off=0x{o:x} page={o // 4096} "
                  f"({'unpatched' if fh else 'live-patched'})")

    for (target, pg), spans in page_spans.items():
        spans.sort()
        for (s0, e0, n0), (s1, e1, n1) in zip(spans, spans[1:]):
            assert e0 <= s1, (
                f"{target} page {pg} has overlapping rules: "
                f"{n0}[0x{s0:x}..0x{e0:x}) and {n1}[0x{s1:x}..0x{e1:x})"
            )

    print("All 12 Intel Tahoe 25 bluetoothd and BlueTool rules matched unique locations within page boundaries")


if __name__ == "__main__":
    verify_host()
