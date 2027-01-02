"""Record each offline check separately. Never reuse a previous pass after failure or interruption."""
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
import os
import sys
import threading
import time

from tools import vendors
from tools.core.common import BUILD, ROOT, output, require, run


def fingerprint(root=ROOT):
    # Hash only build inputs by relative path so clean exports work without .git.
    files = [root / name for name in ("build.py", "LICENSE") if (root / name).is_file()]
    for name in ("wifi", "bt", "sdk", "tests", "tools", "upstream", ".github/workflows"):
        for path in (root / name).rglob("*"):
            if path.is_file() and "__pycache__" not in path.relative_to(root).parts and path.name != ".DS_Store":
                files.append(path)
    digest = hashlib.sha256()
    for path in sorted(files):
        digest.update(str(path.relative_to(root)).encode() + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def save(path, report):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    temp.replace(path)


def verify(commands, path=BUILD / "test.json", parallel_stages=()):
    report = {"result": "running", "stages": {}, "kernel_execution": "not_attempted",
              "hardware_execution": "not_attempted"}
    lock = threading.Lock()
    save(path, report)
    parallel_set = set(parallel_stages)
    workers = max(1, os.cpu_count() or 1)
    total = len(commands)
    done_count = 0

    def run_stage(stage, title, check):
        nonlocal done_count
        t0 = time.monotonic()
        with lock:
            entry = report["stages"][stage] = {"status": "running"}
            print(f"[RUN]  {title}", flush=True)
            save(path, report)
        try:
            summary = check()
        except BaseException:
            dt = time.monotonic() - t0
            with lock:
                entry["status"] = "failed"
                done_count += 1
                print(f"[{done_count}/{total}] FAIL ({dt:.1f}s) {title}", flush=True)
                save(path, report)
            raise
        dt = time.monotonic() - t0
        with lock:
            entry["status"] = "passed"
            if summary is not None:
                entry["details"] = summary
            done_count += 1
            print(f"[{done_count}/{total}] PASS ({dt:.1f}s) {title}", flush=True)
            save(path, report)

    def run_wave(items, allow_parallel):
        if not items:
            return
        if not allow_parallel or len(items) <= 1 or workers <= 1:
            for stage, (title, check) in items:
                run_stage(stage, title, check)
            return
        first_err = None
        with ThreadPoolExecutor(max_workers=min(workers, len(items))) as pool:
            futures = {pool.submit(run_stage, stage, title, check): stage
                       for stage, (title, check) in items}
            for fut in as_completed(futures):
                exc = fut.exception()
                if exc is not None and first_err is None:
                    first_err = exc
                    for pending in futures:
                        pending.cancel()
        if first_err is not None:
            raise first_err

    try:
        report["inputs_sha256"] = fingerprint()
        report["tools"] = {"python": sys.version.split()[0], "rustc": output("rustc", "-V"),
                           "clang": output("xcrun", "clang", "--version").splitlines()[0],
                           "sdk": output("xcrun", "--show-sdk-version")}
        shared = [(stage, step) for stage, step in commands.items() if "/" not in stage]
        vendor_par = [(stage, step) for stage, step in commands.items()
                      if "/" in stage and stage in parallel_set]
        vendor_seq = [(stage, step) for stage, step in commands.items()
                      if "/" in stage and stage not in parallel_set]
        run_wave(shared, allow_parallel=True)
        run_wave(vendor_par, allow_parallel=True)
        run_wave(vendor_seq, allow_parallel=False)
        require(fingerprint() == report["inputs_sha256"], "Build inputs changed during verification. Run it again.")
        report["result"] = "offline_checks_passed"
    except BaseException:
        report["result"] = "failed"
        raise
    finally:
        save(path, report)
    print("\nAll offline checks passed. No modules loaded or hardware tested. See build/test.json")


def checks(vendor=vendors.DEFAULT):
    from tools.analysis import corpus, replay, rsn
    from tools.core import layers

    suites = {key: vendors.module(key, "checks") for key in vendors.selected(vendor)}

    def tools():
        run(sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests/tools")

    def boundaries():
        layers.check()
        layers.check(software=True)

    commands = {
        "tools": ("Build tools, boot switches and regulatory database", tools),
        "layers": ("Dependency boundaries", boundaries),
        "core": ("Rust core and reordering", replay.check),
        "corpus": ("AWDL announcement and data samples",
                   lambda: corpus.check([suite.direct_rx for suite in suites.values()])),
        "rsn": ("hostap authentication interoperability", rsn.check),
    }
    for key, suite in suites.items():
        for stage, step in suite.checks().items():
            commands[f"{key}/{stage}"] = step
    return commands


def test(vendor=vendors.DEFAULT):
    suites = {key: vendors.module(key, "checks") for key in vendors.selected(vendor)}
    parallel_stages = [
        f"{key}/{stage}"
        for key, suite in suites.items()
        if getattr(suite, "PARALLEL", False)
        for stage in suite.checks()
    ]
    verify(checks(vendor), parallel_stages=parallel_stages)
