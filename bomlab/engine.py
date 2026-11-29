"""Linux-only experiment engine. No shell commands or global sysctl changes."""
from __future__ import annotations
import csv
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import re
import resource
import shutil
import signal
import statistics
import subprocess
import tempfile
import threading
import time

from .profiles import BAD_INPUTS, CASES, COMMON, PROFILES, VALID_INPUTS, VARIANTS

ROOT = Path(__file__).resolve().parents[1]


def dump(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def digest_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def child_environment():
    # Do not pass repository credentials or preload hooks to deliberately unsafe C.
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LANG": "C", "LC_ALL": "C",
        "ASAN_OPTIONS": "detect_leaks=0:abort_on_error=1:symbolize=1",
        "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1",
    }


def read_text(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return None


def command_text(args):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=20)
        return result.stdout.strip() if result.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def metadata(cc):
    hashes = {
        str(p.relative_to(ROOT)): digest_file(p)
        for directory in ("cases", "bomlab")
        for p in sorted((ROOT / directory).rglob("*"))
        if p.suffix in (".c", ".h", ".py")
    }
    return {
        "schema_version": 1, "compiler": cc,
        "recorded_utc": datetime.now(timezone.utc).isoformat(),
        "logical_cpus": os.cpu_count(),
        "cpu_model": next((line.split(":", 1)[1].strip() for line in
                           (read_text("/proc/cpuinfo") or "").splitlines()
                           if line.startswith("model name")), None),
        "memory_total": next((line for line in (read_text("/proc/meminfo") or "").splitlines()
                              if line.startswith("MemTotal:")), None),
        "compiler_version": command_text([cc, "--version"]),
        "python": platform.python_version(), "platform": platform.platform(),
        "machine": platform.machine(), "libc": platform.libc_ver(),
        "aslr_randomize_va_space": read_text("/proc/sys/kernel/randomize_va_space"),
        "git_commit": command_text(["git", "-C", str(ROOT), "rev-parse", "HEAD"]),
        "source_sha256": hashes,
        "process_euid": os.geteuid(),
        "measurement_scope": "Local synthetic examples; no general exploit-prevention claim.",
    }


def doctor(cc):
    tools = {name: shutil.which(name) for name in (cc, "readelf", "git")}
    tools["gnu_time"] = "/usr/bin/time" if Path("/usr/bin/time").is_file() else None
    problems = []
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "AMD64"):
        problems.append("This release requires Linux x86-64.")
    if os.geteuid() == 0:
        problems.append("Run this lab as an unprivileged user, not root.")
    for name, value in tools.items():
        if value is None:
            problems.append("Missing tool: " + name)
    return {"tools": tools, "problems": problems, "environment": metadata(cc)}


def limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_FSIZE, (2 * 1024 * 1024, 2 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    # No RLIMIT_AS: ASan reserves a very large virtual mapping.


def run_child(args, timeout=10, env=None):
    """Bound execution and logs; terminate the entire child group on timeout."""
    started = time.perf_counter_ns()
    timed_out = False
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        process = subprocess.Popen(
            [str(a) for a in args], stdout=out, stderr=err, stdin=subprocess.DEVNULL,
            env=env or child_environment(), start_new_session=True, preexec_fn=limits,
        )
        def expire():
            nonlocal timed_out
            if process.poll() is None:
                timed_out = True
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        watchdog = threading.Timer(timeout, expire)
        watchdog.daemon = True
        watchdog.start()
        try:
            code = process.wait()
        finally:
            watchdog.cancel()
            watchdog.join()
        elapsed = (time.perf_counter_ns() - started) / 1e9
        out.seek(0)
        err.seek(0)
        stdout = out.read(65536).decode("utf-8", "replace")
        stderr = err.read(65536).decode("utf-8", "replace")
    return {
        "returncode": code, "timed_out": timed_out,
        "elapsed_seconds": elapsed, "stdout": stdout, "stderr": stderr,
    }


def inspect_binary(path):
    headers = command_text(["readelf", "-W", "-h", str(path)])
    segments = command_text(["readelf", "-W", "-l", str(path)])
    dynamic = command_text(["readelf", "-W", "-d", str(path)])
    symbols = command_text(["readelf", "-W", "-s", str(path)])
    if any(x is None for x in (headers, segments, dynamic, symbols)):
        raise RuntimeError("readelf could not inspect " + str(path))
    stack = next((line for line in segments.splitlines() if "GNU_STACK" in line), "")
    stack_flags = "".join(stack.split()[6:-1])
    return {
        "pie": bool(re.search(r"Type:\s+DYN\b", headers)),
        "nx": "E" not in stack_flags if stack else None,
        "relro": "GNU_RELRO" in segments,
        "bind_now": bool(re.search(r"BIND_NOW|\bNOW\b", dynamic)),
        "stack_check_symbol": "__stack_chk_fail" in symbols,
        "fortify_copy_symbol": bool(re.search(r"__(?:strcpy|memcpy)_chk", symbols)),
        "asan_symbol": "__asan_init" in symbols,
        "gnu_stack_flags": stack_flags or None,
    }


def setting_errors(profile, case, variant, observed):
    errors = []
    expected = {
        "pie": profile in ("pie", "hardened"),
        "nx": profile in ("nx", "hardened", "asan"),
        "relro": profile in ("relro", "hardened"),
        "bind_now": profile in ("relro", "hardened"),
        "asan_symbol": profile == "asan",
    }
    for key, value in expected.items():
        if observed.get(key) != value:
            errors.append(f"{key}: requested {value}, observed {observed.get(key)}")
    # No claim that a requested canary protects an allocation on the heap.
    if case == "stack_copy" and profile in ("stack", "hardened"):
        if not observed["stack_check_symbol"]:
            errors.append("No stack-check symbol in the stack sample.")
    if case == "stack_copy" and variant == "vulnerable" and profile in ("fortify", "hardened"):
        if not observed["fortify_copy_symbol"]:
            errors.append("No fortified copy symbol in the vulnerable stack sample.")
    return errors


def build(cc):
    environment = doctor(cc)
    if environment["problems"]:
        raise RuntimeError("; ".join(environment["problems"]))
    directory = ROOT / "build" / cc
    directory.mkdir(parents=True, exist_ok=True)
    entries = []
    for profile, extra in PROFILES.items():
        targets = [(case, variant) for case in CASES for variant in VARIANTS]
        targets.append(("layout_probe", "probe"))
        for case, variant in targets:
            output = directory / f"{case}-{variant}-{profile}"
            flags = COMMON + extra
            if variant == "fixed":
                flags = flags + ["-DLAB_FIXED=1"]
            args = [cc, *flags, str(ROOT / "cases" / (case + ".c")), "-o", str(output)]
            entry = {
                "case": case, "variant": variant, "profile": profile,
                "path": str(output), "command": args,
            }
            try:
                result = subprocess.run(
                    args, env=child_environment(), capture_output=True,
                    text=True, timeout=60,
                )
                entry["compiler_stdout"] = result.stdout
                entry["compiler_stderr"] = result.stderr
                if result.returncode:
                    entry.update(status="unsupported", reason="Compilation failed.")
                else:
                    observed = inspect_binary(output)
                    errors = setting_errors(profile, case, variant, observed)
                    entry.update(
                        status="verification_failed" if errors else "built",
                        observed=observed, verification_errors=errors,
                        binary_sha256=digest_file(output),
                    )
            except (OSError, subprocess.TimeoutExpired, RuntimeError) as exc:
                entry.update(status="unsupported", reason=str(exc))
            entries.append(entry)
    manifest = {"environment": environment["environment"], "tool_check": environment["tools"], "entries": entries}
    dump(directory / "manifest.json", manifest)
    return manifest


def expected_output(text, iterations=1):
    data = text.encode("ascii")
    data = (data + bytes(32))[:32]
    value = 2166136261
    for byte in data:
        value = ((value ^ byte) * 16777619) & 0xffffffff
    return f"OK checksum={value * iterations} operations={iterations}\n"


def classify(result, valid, expected=None):
    out, err = result["stdout"], result["stderr"]
    if result["timed_out"]:
        return "timeout"
    if "GOAL_REACHED:adjacent_marker" in out:
        return "goal_reached"
    if "ERROR: AddressSanitizer:" in err:
        return "detected_asan"
    if "runtime error:" in err:
        return "detected_ubsan"
    if "stack smashing detected" in err:
        return "detected_stack_protector"
    if "buffer overflow detected" in err:
        return "detected_fortify"
    if result["returncode"] == 2 and "INPUT_REJECTED:" in err:
        return "input_rejected"
    if valid:
        return "normal" if result["returncode"] == 0 and out == expected else "regression_failure"
    if result["returncode"] != 0:
        return "crash_unclassified"
    return "no_observed_violation"


def security_tests(manifest, trials=3):
    rows = []
    for entry in manifest["entries"]:
        if entry["case"] == "layout_probe":
            continue
        if entry["status"] != "built":
            rows.append({**{k: entry[k] for k in ("case", "variant", "profile")},
                         "input": None, "classification": entry["status"]})
            continue
        tests = [(name, text, True) for name, text in VALID_INPUTS.items()]
        tests += [(name, text, False) for name, text in BAD_INPUTS.items()
                  if entry["case"] != "intra_object" or name == "overflow_40"]
        for name, value, valid in tests:
            for trial in range(1 if valid else trials):
                result = run_child([entry["path"], value], timeout=2)
                rows.append({
                    **{k: entry[k] for k in ("case", "variant", "profile")},
                    "input": name, "input_length": len(value), "valid_input": valid,
                    "trial": trial, "classification": classify(result, valid, expected_output(value)),
                    **result,
                })
    return rows


def address_observations(manifest, trials=8):
    rows = []
    for entry in manifest["entries"]:
        if entry["case"] != "layout_probe" or entry["status"] != "built":
            continue
        samples = []
        for _ in range(trials):
            result = run_child([entry["path"]])
            match = re.fullmatch(r"code=([0-9a-f]+) stack=([0-9a-f]+)\n", result["stdout"])
            samples.append({
                "code": match[1] if match else None,
                "stack": match[2] if match else None, **result,
            })
        rows.append({
            "profile": entry["profile"], "trials": trials,
            "distinct_code_addresses": len({s["code"] for s in samples if s["code"]}),
            "distinct_stack_addresses": len({s["stack"] for s in samples if s["stack"]}),
            "samples": samples,
        })
    return rows


def benchmarks(manifest, repeats=7, iterations=200000, seed=42):
    candidates = [e for e in manifest["entries"] if e["status"] == "built"
                  and e["case"] != "layout_probe" and e["profile"] != "asan"]
    samples = {e["path"]: [] for e in candidates}
    expected = expected_output("hello", iterations)
    # Warm each binary; do not include warm-up measurements.
    for entry in candidates:
        result = run_child([entry["path"], "hello", str(iterations)])
        if classify(result, True, expected) != "normal":
            raise RuntimeError("Benchmark warm-up failed: " + entry["path"])
    plan = [entry for _ in range(repeats) for entry in candidates]
    random.Random(seed).shuffle(plan)
    for entry in plan:
        with tempfile.NamedTemporaryFile(mode="r+", encoding="utf-8") as memory:
            result = run_child([
                "/usr/bin/time", "-f", "%M", "-o", memory.name, "--",
                entry["path"], "hello", str(iterations),
            ], timeout=30)
            if classify(result, True, expected) != "normal":
                raise RuntimeError("Benchmark output differs: " + entry["path"])
            memory.seek(0)
            rss = memory.read().strip()
        # GNU time can report zero for very short processes: preserve as unavailable.
        peak = int(rss) if rss.isdigit() and int(rss) > 0 else None
        samples[entry["path"]].append({
            "elapsed_seconds": result["elapsed_seconds"], "peak_rss_kib": peak,
        })
    rows = []
    for entry in candidates:
        values = samples[entry["path"]]
        times = [s["elapsed_seconds"] for s in values]
        median = statistics.median(times)
        rss_values = [s["peak_rss_kib"] for s in values if s["peak_rss_kib"] is not None]
        rows.append({
            **{k: entry[k] for k in ("case", "variant", "profile")},
            "median_seconds": median,
            "mad_seconds": statistics.median(abs(t - median) for t in times),
            "peak_rss_kib": max(rss_values) if rss_values else None,
            "samples": values,
        })
    base = {(r["case"], r["variant"]): r for r in rows if r["profile"] == "baseline"}
    for row in rows:
        reference = base.get((row["case"], row["variant"]))
        row["runtime_overhead_pct"] = (
            100 * (row["median_seconds"] - reference["median_seconds"]) / reference["median_seconds"]
            if reference else None
        )
        row["rss_delta_kib"] = (
            row["peak_rss_kib"] - reference["peak_rss_kib"]
            if reference and row["peak_rss_kib"] is not None
            and reference["peak_rss_kib"] is not None else None
        )
    return {
        "repeats": repeats, "iterations": iterations, "seed": seed,
        "method": "End-to-end process wall time including launch and GNU time; same O2 and valid input. "
                  "Randomized run order, one warm-up per binary. ASan excluded.",
        "rows": rows,
    }


def validation_errors(manifest, rows):
    errors = []
    for entry in manifest["entries"]:
        if entry["status"] != "built":
            errors.append(f"Build {entry['case']}/{entry['variant']}/{entry['profile']}: "
                          f"{entry['status']}: {entry.get('verification_errors', entry.get('reason'))}")
    for row in rows:
        if row.get("valid_input") and row["classification"] != "normal":
            errors.append(f"Valid input failed: {row['case']}/{row['variant']}/{row['profile']}/{row['input']}")
        if row.get("valid_input") is False and row["variant"] == "fixed":
            if row["classification"] != "input_rejected":
                errors.append("Fixed case did not reject oversized input: " + str(row))
    # A diagnostic baseline must actually expose the known inter-object errors.
    for case in ("stack_copy", "heap_copy"):
        hits = [r for r in rows if r["case"] == case and r["variant"] == "vulnerable"
                and r["profile"] == "asan" and r.get("input") == "overflow_40"]
        if not hits or any(r["classification"] != "detected_asan" for r in hits):
            errors.append("ASan did not reliably diagnose the known error: " + case)
    marker = [r for r in rows if r["case"] == "intra_object" and r["variant"] == "vulnerable"
              and r["profile"] == "baseline" and r.get("input") == "overflow_40"]
    if not marker or any(r["classification"] != "goal_reached" for r in marker):
        errors.append("Baseline did not reproduce the adjacent-marker corruption goal.")
    return errors


def evaluate(cc, repeats=7, iterations=200000, trials=3, seed=42):
    manifest = build(cc)
    directory = ROOT / "results" / cc
    directory.mkdir(parents=True, exist_ok=True)
    dump(directory / "manifest.json", manifest)
    # Overwrite a previous report before any new behavioral execution.
    (directory / "report.html").write_text("<!doctype html><title>Evaluation pending</title>"
                                         "<p>Evaluation in progress; results are not validated.</p>", encoding="utf-8")
    dump(directory / "results.json", {"status": "running", "environment": manifest["environment"]})
    rows = security_tests(manifest, trials)
    errors = validation_errors(manifest, rows)
    result = {
        "schema_version": 1, "environment": manifest["environment"],
        "security_trials": trials, "security": rows,
        "address_observations": address_observations(manifest),
        "benchmarks": {"rows": []}, "validation_errors": errors,
    }
    result["status"] = "validating"
    result["inputs"] = {"valid": VALID_INPUTS, "oversized": BAD_INPUTS}
    dump(directory / "results.json", result)
    if not errors:
        try:
            result["benchmarks"] = benchmarks(manifest, repeats, iterations, seed)
        except (RuntimeError, OSError) as exc:
            errors.append("Benchmark failed: " + str(exc))
    result["status"] = "failed" if errors else "complete"
    dump(directory / "results.json", result)
    with (directory / "security.csv").open("w", newline="", encoding="utf-8") as handle:
        fields = ["case", "variant", "profile", "input", "trial", "classification", "returncode"]
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    with (directory / "benchmarks.csv").open("w", newline="", encoding="utf-8") as handle:
        fields = ["case", "variant", "profile", "median_seconds", "mad_seconds",
                  "runtime_overhead_pct", "peak_rss_kib", "rss_delta_kib"]
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(result["benchmarks"]["rows"])
    from .report import render
    (directory / "report.html").write_text(render(result, manifest), encoding="utf-8")
    return result
