import argparse
import json
from pathlib import Path
import sys
from . import __version__
from .common import read_json, write_json
from .config import Config, VARIANTS
from .engine import scan
from .fetch import fetch_artifact, reference_download, snapshot
from .reports import sarif, validate_report

def parser():
    p = argparse.ArgumentParser(prog="packaudit", description="Static Python package audit. Target code is never installed or executed.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("gui", help="Open the Tkinter desktop interface")
    r = sub.add_parser("report", help="Render clearer reports from an existing finished run; never rescan")
    r.add_argument("source", help="Run directory or batch.json")
    r.add_argument("--output", required=True, help="New output directory")
    s = sub.add_parser("scan", help="Audit a local Wheel, sdist or DataDog ZIP, fully offline")
    s.add_argument("artifact"); s.add_argument("--config"); s.add_argument("--metadata"); s.add_argument("--reference")
    s.add_argument("--variant", choices=VARIANTS); s.add_argument("--json", dest="json_path", required=True)
    s.add_argument("--sarif"); s.add_argument("--require-metadata", action="store_true")
    s.add_argument("--html", help="Write an offline human-readable artifact report")
    for mode in ("scan-folder", "scan-project"):
        b = sub.add_parser(mode, help="Batch audit of archives" if mode == "scan-folder" else "Audit explicit pinned project dependencies")
        b.add_argument("source"); b.add_argument("--output", required=True); b.add_argument("--config"); b.add_argument("--reference")
        b.add_argument("--workers", type=int, default=2); b.add_argument("--memory-budget-mb", type=int, default=2048)
        b.add_argument("--resume", action="store_true"); b.add_argument("--no-cache", action="store_true")
        if mode == "scan-folder":
            b.add_argument("--exclude", action="append", default=[], help="Relative glob; repeatable")
        else:
            b.add_argument("--artifacts", help="Local Wheel/sdist directory")
            b.add_argument("--requirements", help="Requirements path relative to project; default auto-detection")
            b.add_argument("--extra", action="append", default=[])
            b.add_argument("--environment", help="JSON overrides for target PEP 508 marker environment")
            b.add_argument("--download", action="store_true", help="Explicitly allow PyPI downloads; never install or build")
    f = sub.add_parser("fetch", help="Download one exact artifact from PyPI; never install it")
    f.add_argument("name"); f.add_argument("version"); f.add_argument("filename"); f.add_argument("--dest", default="downloads"); f.add_argument("--config")
    m = sub.add_parser("snapshot", help="Save repository metadata, including unavailable states")
    m.add_argument("name"); m.add_argument("version"); m.add_argument("--output", required=True)
    rf = sub.add_parser("reference", help="Build a reference.json of popular PyPI names for typosquat checks")
    rf.add_argument("--output", required=True); rf.add_argument("--limit", type=int, default=10000)
    c = sub.add_parser("config", help="Write the complete prototype configuration")
    c.add_argument("--output", required=True)
    return p

def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "gui":
            from .gui import main as gui_main
            return gui_main()
        if args.command == "report":
            from .report_refresh import refresh_run
            refresh_run(args.source, args.output)
            print(f"HTML: {Path(args.output).resolve() / 'summary.html'}")
            return 0
        if args.command == "scan":
            config = Config.load(args.config)
            if args.variant:
                config.variant = args.variant
            if args.require_metadata:
                config.require_metadata = True
            
            inputs = {Path(p).resolve() for p in (args.artifact, args.config, args.metadata, args.reference) if p}
            outputs = [Path(p).resolve() for p in (args.json_path, args.sarif, args.html) if p]
            if any(p in inputs for p in outputs) or len(outputs) != len(set(outputs)):
                raise ValueError("Report paths must differ from inputs and each other")
            report = scan(args.artifact, config, read_json(args.metadata) if args.metadata else None,
                          read_json(args.reference) if args.reference else None)
            validate_report(report)
            write_json(args.json_path, report)
            if args.sarif:
                write_json(args.sarif, sarif(report))
            if args.html:
                from .batch_reports import artifact_html
                Path(args.html).parent.mkdir(parents=True, exist_ok=True)
                Path(args.html).write_text(artifact_html(report), encoding="utf-8")
            d, c = report["decision"], report["coverage"]
            print(f"{d['status']} | risk={d['score']:.3f}/10 | Python files={c['analyzed_python_files']}/{c['eligible_python_files']} | events={len(report['events'])} | issues={len(report['issues'])}")
            print(f"JSON: {Path(args.json_path).resolve()}")
            return {"no_findings_above_threshold": 0, "needs_review": 1, "incomplete": 2}[d["status"]]
        if args.command in ("scan-folder", "scan-project"):
            from .batch import run_batch
            def progress(summary, row):
                processed = sum(v for k, v in summary["states"].items() if k != "pending")
                print(f"[{processed}/{summary['found_archives']}] {Path(row['path']).name}: {row.get('status', row['state'])}", flush=True)
            options = dict(config=Config.load(args.config), workers=args.workers, memory_budget_mb=args.memory_budget_mb,
                reference=read_json(args.reference) if args.reference else None, resume=args.resume, use_cache=not args.no_cache, progress=progress)
            if args.command == "scan-folder":
                result = run_batch([args.source], args.output, excludes=args.exclude, **options)
            else:
                from .project import run_project
                result = run_project(args.source, args.output, artifacts=args.artifacts, requirements=args.requirements,
                    extras=args.extra, environment=read_json(args.environment) if args.environment else None,
                    download=args.download, **options)
            print(json.dumps(result["summary"], ensure_ascii=True, indent=2))
            print(f"HTML: {Path(args.output).resolve() / 'summary.html'}")
            if result["state"] == "cancelled":
                return 130
            return {"no_findings_above_threshold": 0, "needs_review": 1, "incomplete": 2}[result["summary"]["status"]]
        if args.command == "config":
            write_json(args.output, Config().to_dict())
        elif args.command == "fetch":
            artifact, metadata = fetch_artifact(args.name, args.version, args.filename, args.dest, Config.load(args.config))
            print(f"Artifact: {artifact.resolve()}\nMetadata: {metadata.resolve()}")
        elif args.command == "snapshot":
            write_json(args.output, snapshot(args.name, args.version))
        elif args.command == "reference":
            ref = reference_download(limit=args.limit)
            write_json(args.output, ref)
            print(f"Reference: {len(ref['names'])} names from {ref['source']} -> {Path(args.output).resolve()}")
        return 0
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f"packaudit: {exc}", file=sys.stderr)
        return 3

if __name__ == "__main__":
    raise SystemExit(main())
