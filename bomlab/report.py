"""Standalone report. Escape every value; no remote scripts or assets."""
from collections import Counter
from html import escape
import json


def e(value):
    return escape(str(value), quote=True)


def table(headers, rows):
    head = "".join("<th>" + e(h) + "</th>" for h in headers)
    body = "".join("<tr>" + "".join("<td>" + e(v) + "</td>" for v in row) + "</tr>" for row in rows)
    return "<div class='scroll'><table><thead><tr>" + head + "</tr></thead><tbody>" + body + "</tbody></table></div>"


def number(value, digits=3):
    return "unavailable" if value is None else f"{value:.{digits}f}"


def render(result, manifest):
    security = result["security"]
    count = Counter(r["classification"] for r in security)
    profile_count = Counter((r["profile"], r["classification"]) for r in security)
    status = "CHECKS PASSED" if not result["validation_errors"] else "CHECKS FAILED"
    body = [
        "<h1>Buffer Overflow Mitigation Lab</h1>",
        "<p class='status'>" + status + "</p>",
        "<p>Controlled C examples · Linux x86-64 · "
        + e(result["environment"]["compiler"]) + "</p>",
        "<p>Coverage describes these examples and inputs only. A crash is not proof of prevention. "
        "Compiler hardening mitigates selected consequences; corrected variants reject oversized input.</p>",
        "<h2>Recorded outcomes</h2>",
        table(["Outcome", "Observations"], sorted(count.items())),
        table(["Profile", "Outcome", "Observations"],
              [(p, c, n) for (p, c), n in sorted(profile_count.items())]),
        "<h2>Benign workload cost</h2>",
        "<p>" + e(result["benchmarks"].get("method", "Benchmarks skipped because validation failed.")) + "</p>",
        "<p>Runtime comparisons include process launch and the measurement wrapper. "
        "MAD is median absolute deviation. Negative overhead can reflect noise. "
        "RSS is the maximum reported peak across repetitions, in KiB; zero readings are unavailable. "
        "These microbenchmarks do not establish application-wide performance.</p>",
    ]
    benches = result["benchmarks"]["rows"]
    body.append(table(
        ["Case", "Variant", "Profile", "Median ms", "MAD ms", "Overhead %", "Peak RSS KiB", "RSS change KiB"],
        [(r["case"], r["variant"], r["profile"], number(r["median_seconds"] * 1000),
          number(r["mad_seconds"] * 1000), number(r["runtime_overhead_pct"], 2),
          r["peak_rss_kib"] if r["peak_rss_kib"] is not None else "unavailable",
          r["rss_delta_kib"] if r["rss_delta_kib"] is not None else "unavailable") for r in benches],
    ))
    body += [
        "<h2>Runtime comparison</h2><p>Bar lengths show measured median process wall time.</p>",
        bars(benches),
        "<h2>Address observations</h2>",
        "<p>Distinct addresses across eight fresh processes. This records layout variation, "
        "not an ASLR attack-success rate. The lab does not change system-wide ASLR.</p>",
        table(["Profile", "Trials", "Distinct code addresses", "Distinct stack addresses"],
              [(r["profile"], r["trials"], r["distinct_code_addresses"], r["distinct_stack_addresses"])
               for r in result["address_observations"]]),
        "<h2>Binary verification</h2>",
        "<p>Stack and fortified-copy columns indicate observed symbols, not universal coverage.</p>",
        table(["Case", "Variant", "Profile", "Status", "NX", "PIE", "RELRO", "NOW", "Stack check", "Fortified copy", "ASan"],
              [(r["case"], r["variant"], r["profile"], r["status"],
                *[r.get("observed", {}).get(key, "unavailable")
                  for key in ("nx", "pie", "relro", "bind_now", "stack_check_symbol",
                              "fortify_copy_symbol", "asan_symbol")])
               for r in manifest["entries"]]),
        "<h2>Individual trials</h2>",
        table(["Case", "Variant", "Profile", "Input", "Trial", "Outcome", "Exit status"],
              [(r["case"], r["variant"], r["profile"], r.get("input"), r.get("trial"),
                r["classification"], r.get("returncode")) for r in security]),
        "<h2>Validation findings</h2>",
        "<pre>" + e(json.dumps(result["validation_errors"], indent=2)) + "</pre>",
        "<h2>Environment and source provenance</h2>",
        "<pre>" + e(json.dumps(result["environment"], indent=2)) + "</pre>",
        "<p>Raw diagnostics, exact compile commands, binary hashes, and samples are in "
        "<a href='results.json'>results.json</a> and <a href='manifest.json'>manifest.json</a>. "
        "Tables: <a href='security.csv'>security.csv</a>, <a href='benchmarks.csv'>benchmarks.csv</a>.</p>",
    ]
    return """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<title>Buffer Overflow Mitigation Lab</title><style>
body{font:16px/1.6 system-ui,sans-serif;max-width:1200px;margin:0 auto;padding:36px 24px;background:#10161d;color:#e4eaf0}
h1,h2{line-height:1.2;color:#fff}h2{margin-top:44px}.status{color:#86e0bd;font-weight:700}
a{color:#9bd2ff}.scroll{overflow:auto}table{border-collapse:collapse;width:100%;font-size:14px}
th,td{padding:10px 12px;text-align:left;border-bottom:1px solid #34404d}th{background:#1d2935}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#18222d;padding:16px}
.bar{display:grid;grid-template-columns:240px 1fr 100px;gap:12px;align-items:center;margin:5px 0;font-size:13px}
.track{background:#233140;height:14px}.fill{background:#7bbbe7;height:100%}
@media(max-width:650px){.bar{grid-template-columns:150px 1fr 65px}body{padding:20px 12px}}
</style></head><body>""" + "".join(body) + "</body></html>"


def bars(rows):
    if not rows:
        return "<p>No benchmark data.</p>"
    scale = max(r["median_seconds"] for r in rows) or 1
    return "".join(
        "<div class='bar'><span>" + e(r["case"] + "/" + r["variant"] + "/" + r["profile"])
        + "</span><div class='track'><div class='fill' style='width:"
        + f"{100*r['median_seconds']/scale:.3f}" + "%'></div></div><span>"
        + number(r["median_seconds"] * 1000) + " ms</span></div>"
        for r in rows
    )
