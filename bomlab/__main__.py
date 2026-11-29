"""Run with python3 -m bomlab; standard library only."""
import argparse
import json
import platform
import sys


def bounded(low, high):
    def parse(value):
        number = int(value)
        if not low <= number <= high:
            raise argparse.ArgumentTypeError(f"Expected {low}..{high}.")
        return number
    return parse


def main():
    parser = argparse.ArgumentParser(description="Linux x86-64 buffer-overflow evaluation lab")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("doctor", "build", "evaluate"):
        command = commands.add_parser(name)
        command.add_argument("--cc", choices=("gcc", "clang"), default="gcc")
        if name == "evaluate":
            command.add_argument("--repeats", type=bounded(3, 31), default=7)
            command.add_argument("--iterations", type=bounded(10000, 10000000), default=200000)
            command.add_argument("--trials", type=bounded(1, 30), default=3)
            command.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    if platform.system() != "Linux":
        parser.exit(2, "Use Linux x86-64 in an isolated VM. Native Windows execution is unsupported.\n")
    from . import engine
    try:
        if args.command == "doctor":
            result = engine.doctor(args.cc)
            print(json.dumps(result, indent=2))
            return bool(result["problems"])
        if args.command == "build":
            result = engine.build(args.cc)
            failures = [e for e in result["entries"] if e["status"] != "built"]
            print(json.dumps({"built": len(result["entries"]) - len(failures), "failures": failures}, indent=2))
            return bool(failures)
        result = engine.evaluate(args.cc, args.repeats, args.iterations, args.trials, args.seed)
        from collections import Counter
        print(json.dumps({
            "report": str(engine.ROOT / "results" / args.cc / "report.html"),
            "outcomes": dict(Counter(r["classification"] for r in result["security"])),
            "validation_errors": result["validation_errors"],
            "benchmark_rows": len(result["benchmarks"]["rows"]),
        }, indent=2))
        return bool(result["validation_errors"])
    except (RuntimeError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
