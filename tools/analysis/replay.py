"""Compile the core as a standalone no_std library. Replay host events only through public interfaces."""
from concurrent.futures import ThreadPoolExecutor
import subprocess

from tools.core.common import BUILD, require, run

RUST = ["rustc", "--edition=2024", "-Dwarnings"]


def compile_runner(directory, name, flags=()):
    library = directory / "libwhateverair_core.rlib"
    run(*RUST, "--crate-name=whateverair_core", "--crate-type=rlib", "-O",
        "-Coverflow-checks=yes", "wifi/core/lib.rs", "-o", library)
    runner = directory / name
    run(*RUST, *flags, f"tests/wifi/core/{name}.rs", "--extern", f"whateverair_core={library}",
        "-o", runner)
    return runner


def check():
    directory = BUILD / "core"
    directory.mkdir(parents=True, exist_ok=True)

    def run_unit():
        run(*RUST, "--test", "wifi/core/lib.rs", "-o", directory / "unit")
        run(directory / "unit")

    def run_reorder():
        run(*RUST, "--test", "tests/wifi/contract/reorder.rs", "-o", directory / "reorder")
        run(directory / "reorder")

    def run_replay():
        run(compile_runner(directory, "replay", ["--test"]), "--test-threads=1")

    with ThreadPoolExecutor(max_workers=3) as pool:
        for fut in [pool.submit(fn) for fn in (run_unit, run_reorder, run_replay)]:
            fut.result()


def observe(fixture, runner):
    # Pass fixed names to Rust. Never pass raw frames, debug logs or user arguments.
    allowed = {"scan", "cancelled", "cancel-sent", "cancel-failed", "associated",
               "pairwise", "group", "rejected", "protocol-done", "pair-checked", "end"}
    events = []
    for line in run(fixture, stdout=subprocess.PIPE, text=True, timeout=30).stdout.splitlines():
        if line.startswith("WA "):
            require(line[3:] in allowed, "Unknown test event")
            events.append(line[3:])
        else:
            print(line)
    require(events, "Missing upstream test event")
    run(runner, *events)
