"""Package only verified modules from an explicit file list, independent of working directory contents."""
import json
import plistlib
import re
import shutil
import tempfile
import zipfile
from pathlib import Path

from tools.apple import apple
from tools import vendors
from tools.analysis import diagnostics
from tools.core import upstream, verify
from tools.core.common import BUILD, ROOT, VERSION, require, run
from tools.core.reproduce import digest


def hostap_notice(work, report, folder, hashes):
    plan = json.loads((ROOT / "upstream/hostap.json").read_text())
    chunks = [plan["source"] + " " + plan["revision"], (folder / plan["license_path"]).read_text()]
    for name in sorted(hashes):
        if not name.startswith("src/"):
            continue
        source = (folder / name).read_text()
        chunks.append(name)
        for comment in re.findall(r"/\*.*?\*/", source, re.S):
            if re.search(r"copyright|permission|license|public domain", comment, re.I):
                chunks.append(comment)
    require("Redistribution and use" in chunks[1] and "Copyright" in chunks[1],
            "Missing original hostap license notice")
    (work / "hostap-NOTICE.txt").write_text("\n\n".join(chunks)+"\n")
    report.update(hostap=plan["revision"], hostap_inputs=dict(sorted(hashes.items())))


def kext_name(name, debug):
    return name + ("-DEBUG.kext" if debug else ".kext")


def add_entries(vendor=vendors.DEFAULT):
    wifi = vendors.module(vendor, "wifi")
    bt = vendors.module(vendor, "bt")
    # Rename Debug bundles as described in the included note to reuse the existing configuration.
    entries = []
    for name, exe, comment in (
        (wifi.NAME, wifi.EXEC, wifi.COMMENT),
        (bt.NAME, bt.EXEC.relative_to(bt.BUNDLE).as_posix(), bt.COMMENT),
    ):
        entries.append(dict(Arch="x86_64", BundlePath=kext_name(name, False), Comment=comment,
                            Enabled=True, ExecutablePath=exe, MinKernel="25.0.0", MaxKernel="25.99.99",
                            PlistPath="Contents/Info.plist"))
    return {"Kernel": {"Add": entries}}


def manifest(directory):
    return sorted(p for p in directory.rglob("*") if p.is_file())


def checksums(files, root):
    return "".join(f"{digest(p)}  {p.relative_to(root).as_posix()}\n" for p in sorted(files))


def combine_notices(sections):
    blocks = []
    for title, content in sections:
        text = content.strip()
        require(text, f"Empty third-party notice section: {title}")
        blocks.append(f"========================================================================\n"
                      f"{title}\n"
                      f"========================================================================\n\n"
                      f"{text}")
    return "\n\n".join(blocks) + "\n"


def archive(directory, path):
    prefix = Path(path).stem
    files = [p for p in manifest(directory) if p.relative_to(directory).as_posix() != "report.json"]
    names = [f"{prefix}/{p.relative_to(directory).as_posix()}" for p in files]
    with zipfile.ZipFile(path, "w") as z:
        for file, name in zip(files, names):
            entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = (0o100755 if file.parent.name == "MacOS" else 0o100644) << 16
            z.writestr(entry, file.read_bytes(), compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    with zipfile.ZipFile(path) as z:
        require(z.namelist() == names, "ZIP manifest mismatch")
        for file, name in zip(files, names):
            require(z.read(name) == file.read_bytes(), f"Extracted contents differ for {name}")


def build_one(work, target, config, source, vendor):
    debug = config == "debug"
    local = apple.local_kc()
    dest = work / "product"
    dest.mkdir()
    notices = work / "notices"
    notices.mkdir()
    sections = []
    report = dict(version=VERSION, vendor=vendor, config=config, diagnostic=debug, arch="x86_64", source_sha256=source,
                  kc_audit="passed" if local else "skipped: requires 25G332 x86_64",
                  hardware_execution="not_attempted")
    if target in ("wifi", "all"):
        wifi = vendors.module(vendor, "wifi")
        folder = work / "wifi"
        folder.mkdir()
        bundle, info, headers, crypto, hashes = wifi.build(folder, diagnostics.input_key(source, debug), debug, local)
        info.update(tx_pull=True, awdl_data=True,
                    awdl_timing=debug, wcl_probe=debug, home_echo=debug)
        wifi.notice(notices, headers, info)
        hostap_notice(notices, info, crypto, hashes)
        sections.append((wifi.NOTICE_TITLE,
                         (notices / wifi.NOTICE_FILE).read_text(encoding="utf-8")))
        sections.append(("hostap Cryptographic Primitives",
                         (notices / "hostap-NOTICE.txt").read_text(encoding="utf-8")))
        sections.append(("wireless-regdb Regulatory Database",
                         upstream.read("regdb", "LICENSE").decode("utf-8")))
        sections.append(("WhateverAir Clean-Room Tahoe Headers (sdk/tahoe/)",
                         (ROOT / "sdk/LICENSE").read_text(encoding="utf-8")))
        report["wifi"] = info
        bundle.rename(dest / kext_name(wifi.NAME, debug))
    if target in ("bt", "all"):
        bt = vendors.module(vendor, "bt")
        folder = work / "bt"
        folder.mkdir()
        bundle, info, license_text = bt.build(folder, debug, local)
        report["bt"] = info
        bt.notice(notices, license_text)
        sections.append((bt.NOTICE_TITLE,
                         (notices / bt.NOTICE_FILE).read_text(encoding="utf-8")))
        bundle.rename(dest / kext_name(bt.NAME, debug))
    shutil.copyfile(ROOT / "LICENSE", dest / "LICENSE")
    if sections:
        (dest / "THIRD-PARTY-NOTICES.txt").write_text(combine_notices(sections), encoding="utf-8")
    if target == "all" and debug:
        lilu_en = (",\nand always keep Lilu.kext before WhateverBT in OpenCore Kernel -> Add.\n\n"
                   if "as.vit9696.Lilu" in bt.LIBS else ".\n\n")
        lilu_zh = ("，并保持 Lilu.kext 排在 WhateverBT 之前。\n"
                   if "as.vit9696.Lilu" in bt.LIBS else "。\n")
        (dest / "DEBUG-SWAP-NOTE.txt").write_text(
            "Use RELEASE for daily use. For troubleshooting, rename both -DEBUG.kext bundles back to\n"
            "the standard .kext names to replace your RELEASE copies. Never load both versions together"
            + lilu_en +
            "日常请用 RELEASE。排障时请把两个 -DEBUG.kext 改回正式版 .kext 名称替换日常版。\n"
            "切勿同时启用两版" + lilu_zh,
            encoding="utf-8",
        )
    (dest / "report.json").write_text(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + "\n")
    require(verify.fingerprint() == source, "Source changed during build")
    for name in ("wifi", "bt"):
        if name in report:
            print(config, name, report[name]["uuid"], report[name]["sha256"])
    print("KC", report["kc_audit"])
    return dest


def build(target, config, vendor=vendors.DEFAULT, source=None):
    source = source or verify.fingerprint()
    results = []
    for key in vendors.selected(vendor):
        for variant in (("release", "debug") if config == "both" else (config,)):
            out = BUILD / "products" / key / variant / target
            out.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
                dest = build_one(Path(tmp), target, variant, source, key)
                if out.exists():
                    shutil.rmtree(out)
                dest.rename(out)
            print(out.relative_to(ROOT))
            results.append(out)
    return results


def release_notes(version, path=ROOT / "CHANGELOG.md"):
    """Extract the Keep a Changelog section for `version` (`## [X.Y.Z]`) from CHANGELOG.md."""
    text = Path(path).read_text(encoding="utf-8")
    match = re.search(rf"^## \[{re.escape(version)}\](?:[ \t].*)?$", text, re.M)
    require(match is not None, f"CHANGELOG.md has no section for version {version}")
    rest = text[match.end():]
    end = re.search(r"^(?:## \[|\[[^\]]+\]:[ \t]+https?://)", rest, re.M)
    body = rest[:end.start()] if end else rest
    body = re.sub(r"(?:\n---[ \t]*)+$", "", body.strip()).strip()
    require(body, f"CHANGELOG.md section for version {version} is empty")
    return body + "\n"


def release(version, vendor=vendors.DEFAULT):
    require(version == VERSION, f"Release version differs from source version {VERSION}")
    source = verify.fingerprint()
    verify.test(vendor)
    require(source == verify.fingerprint(), "Source changed during tests")
    products = build("all", "both", vendor, source)
    out = BUILD / "release"
    with tempfile.TemporaryDirectory(dir=BUILD) as tmp:
        stage = Path(tmp)
        for folder in products:
            key, config = folder.relative_to(BUILD / "products").parts[:2]
            archive(folder, stage / vendors.archive_name(key, version, config))
        sums = checksums(manifest(stage), stage)
        (stage / "SHA256SUMS.txt").write_text(sums)
        require(source == verify.fingerprint(), "Source changed during packaging")
        out.mkdir(exist_ok=True)
        for file in manifest(stage):
            file.replace(out / file.name)
        print(sums, end="")
