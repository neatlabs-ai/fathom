"""
FATHOM — command line.

    fathom scan example.com 10.0.0.0/24 --out report.json
    fathom scan -f targets.txt --ports 443,465,993,636 --report
    fathom view report.json          # open the dashboard on an existing report

A free NEATLABS tool. Find the certificates that die below the waterline
before the CA/Browser Forum phase-down finds them for you.
"""

from __future__ import annotations

import argparse
import asyncio
import dataclasses
import json
import sys
import tempfile
import webbrowser
from pathlib import Path

from . import analyzer, discovery, scanner
from . import report as report_html

BANNER = r"""
   ___      _   _
  | __|__ _| |_| |_  ___ _ __    FATHOM
  | _/ _` |  _| ' \/ _ \ '  \   certificate depth sounding
  |_|\__,_|\__|_||_\___/_|_|_|  neatlabs / open source
"""

DASHBOARD = Path(__file__).resolve().parent / "assets" / "dashboard.html"


def _bar(done, total, host, port):
    width = 28
    filled = int(width * done / total) if total else width
    sys.stderr.write(
        f"\r  sounding [{'='*filled}{' '*(width-filled)}] {done}/{total}  {host}:{port}      "
    )
    sys.stderr.flush()


def build_report(records: list[dict]) -> dict:
    assessed = []
    for rec in records:
        asmt = analyzer.assess(rec)
        assessed.append({**rec, "assessment": dataclasses.asdict(asmt)})

    assessed.sort(key=lambda a: (
        analyzer.TIER_ORDER[a["assessment"]["tier"]],
        -a["assessment"]["score"],
    ))
    summary = analyzer.fleet_summary(assessed)
    return {
        "tool": "FATHOM",
        "schedule": "CA/Browser Forum SC-081v3",
        "verdict": analyzer.fleet_verdict(summary),
        "summary": summary,
        "certs": assessed,
    }


def _read_targets(args) -> list[str]:
    targets = list(args.targets)
    if args.file:
        targets += Path(args.file).read_text(encoding="utf-8").splitlines()
    return [t for t in targets if t.strip()]


def serve_dashboard(report_path: Path):
    """Inject the report into the dashboard and open it in a browser."""
    html = DASHBOARD.read_text(encoding="utf-8")
    data = json.loads(Path(report_path).read_text(encoding="utf-8"))
    injected = html.replace(
        "/*__FATHOM_DATA__*/null/*__END__*/",
        json.dumps(data),
    )
    out = Path(tempfile.gettempdir()) / "fathom_dashboard.html"
    out.write_text(injected, encoding="utf-8")
    print(f"\n  dashboard → {out}")
    try:
        webbrowser.open(out.as_uri())
    except Exception:
        print("  (open the file above in your browser)")


def cmd_scan(args):
    print(BANNER, file=sys.stderr)
    targets = _read_targets(args)
    ports = [int(p) for p in args.ports.split(",")] if args.ports else None

    provenance = None
    if args.discover or args.brute:
        def say(m):
            sys.stderr.write(f"  · {m}\n"); sys.stderr.flush()
        records, provenance = asyncio.run(discovery.sound(
            targets, ports=ports, timeout=args.timeout, concurrency=args.concurrency,
            use_ct=args.discover or args.brute, use_brute=args.brute,
            resolve=not args.no_resolve,
            progress=None if args.quiet else _bar, say=say))
        sys.stderr.write("\n")
    else:
        records = asyncio.run(scanner.scan(
            targets, ports=ports, timeout=args.timeout,
            concurrency=args.concurrency, progress=None if args.quiet else _bar))
        sys.stderr.write("\n")

    report = build_report(records)
    if provenance:
        report["discovery"] = discovery.provenance_summary(provenance)
    s = report["summary"]
    v = report["verdict"]

    out_path = Path(args.out) if args.out else Path("fathom-report.json")
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(f"\n  {v['headline'].upper()} — {v['detail']}")
    if provenance:
        bs = report["discovery"]["by_source"]
        srcs = " · ".join(f"{n} {discovery.SOURCE_LABEL.get(k, k)}" for k, n in bs.items())
        print(f"  Hosts discovered:     {report['discovery']['total_hosts']}  ({srcs})")
    print(f"  Certificates surfaced:{s['total']}")
    print(f"  Below the waterline:  {s['below_waterline']}  ({s['below_waterline_pct']}%)")
    print(f"  Critical / Expired:   {s['tiers']['critical']} / {s['expired']}")
    print(f"  Cadence breaks @2027: {s['breaks_at_phase2']}    @2029: {s['breaks_at_phase3']}")
    print(f"\n  Report written → {out_path}")

    if args.html is not None:
        html_path = Path(args.html) if args.html else out_path.with_suffix(".html")
        html_path.write_text(report_html.render_html(report), encoding="utf-8")
        print(f"  HTML report   → {html_path}")
        if args.report:
            try:
                webbrowser.open(html_path.resolve().as_uri())
            except Exception:
                pass

    if args.report and args.html is None:
        serve_dashboard(out_path)


def cmd_report(args):
    rep = json.loads(Path(args.report_json).read_text(encoding="utf-8"))
    out = Path(args.out) if args.out else Path(args.report_json).with_suffix(".html")
    out.write_text(report_html.render_html(rep), encoding="utf-8")
    print(f"  HTML report → {out}")
    if not args.no_open:
        try:
            webbrowser.open(out.resolve().as_uri())
        except Exception:
            pass


def cmd_view(args):
    serve_dashboard(Path(args.report))


def main(argv=None):
    # Windows consoles default to a legacy codepage (cp1252) that can't encode
    # the ·, →, ● glyphs FATHOM prints; force UTF-8 where supported.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except Exception:
            pass

    p = argparse.ArgumentParser(
        prog="fathom",
        description="Certificate depth sounding for the CA/Browser Forum phase-down.",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scan", help="scan hosts and write a report")
    sc.add_argument("targets", nargs="*", help="hostnames, IPs, or CIDR blocks")
    sc.add_argument("-f", "--file", help="file with one target per line")
    sc.add_argument("--ports", help="comma list (default: web + mail + dir + db)")
    sc.add_argument("--discover", action="store_true",
                    help="expand domains via Certificate Transparency + cert SANs")
    sc.add_argument("--brute", action="store_true",
                    help="also try a common-subdomain DNS wordlist (implies --discover)")
    sc.add_argument("--no-resolve", action="store_true",
                    help="don't drop discovered names that fail DNS resolution")
    sc.add_argument("--out", help="output JSON path (default fathom-report.json)")
    sc.add_argument("--html", nargs="?", const="", default=None,
                    metavar="PATH",
                    help="also write a formatted HTML report (optional path)")
    sc.add_argument("--timeout", type=float, default=6.0)
    sc.add_argument("--concurrency", type=int, default=100)
    sc.add_argument("--report", action="store_true", help="open dashboard (or HTML report) when done")
    sc.add_argument("--quiet", action="store_true")
    sc.set_defaults(func=cmd_scan)

    rp = sub.add_parser("report", help="render an HTML report from an existing JSON report")
    rp.add_argument("report_json", help="path to a fathom report JSON")
    rp.add_argument("-o", "--out", help="output HTML path (default: alongside the JSON)")
    rp.add_argument("--no-open", action="store_true", help="don't open the report in a browser")
    rp.set_defaults(func=cmd_report)

    vw = sub.add_parser("view", help="open the dashboard for an existing report")
    vw.add_argument("report", help="path to a fathom report JSON")
    vw.set_defaults(func=cmd_view)

    args = p.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
