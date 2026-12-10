from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time
import threading
from importlib.metadata import version
from . import __version__, RULESET_VERSION
from .archive import read_archive
from .common import digest, file_hash, issue
from .config import Config
from .metadata import local_metadata, metadata_features, state, suspicious_metadata_scan
from .scoring import score
from .syntax import analyze_source
from .explanation import assess

BOUNDARIES = ["bounded archive-local function/import/file flow; no complete transitive dependency graph or module initialization simulation",
              "native extensions and bytecode without source are unsupported",
              "activation is a static possibility, not a reachability proof",
              "API models are finite; absence of findings is not proof of safety"]

BOUNDARY_ISSUES = {"call_boundary", "interprocedural_boundary", "dynamic_arguments",
                   "unknown_propagation", "star_import", "scope_boundary",
                   "loop_budget", "literal_function_boundary", "unsupported_object"}

def analyze_core(path, config, snapshot=None, reference=None):
    path = Path(path)
    sha, size = file_hash(path, config.max_archive_bytes)
    contents = read_archive(path, config)
    if contents.format == "datadog":
        from .datadog import tree_metadata
        local, problems = tree_metadata(contents)
    else:
        local, problems = local_metadata(contents, path.name)
    problems = contents.issues + problems
    feature_local = {**local, "identities": []} if contents.format == "datadog" and not local["name"] else local
    features, provenance, extra = metadata_features(feature_local, path.name, sha, snapshot, reference, config)
    text_hits = suspicious_metadata_scan(contents)
    features["suspicious_metadata"] = state(int(bool(text_hits)), text_hits)
    problems.extend(extra)
    events, files = [], []
    from .interprocedural import ModuleIndex
    module_index = ModuleIndex(contents.files, config) if config.interprocedural else None
    expected = [p for p in contents.paths if p.endswith(".py")]
    analyzed = 0
    for relative in contents.paths:
        if relative.endswith((".so", ".pyd", ".dll", ".dylib", ".pyc", ".pyo")):
            problems.append(issue("unsupported_object", relative, "Native or bytecode content is outside analysis scope"))
        if not relative.endswith((".py", ".pth")):
            continue
        if relative not in contents.files:
            files.append({"path": relative, "parsed": False, "complete": False, "ast_nodes": 0})
            continue
        raw = contents.files[relative]
        context = "build" if relative in local["build"]["context_files"] else "import"
        
        parts = relative.replace("\\", "/").split("/")
        if context == "import" and (any(p in {"tests", "test", "examples", "docs", "benchmarks"} for p in parts[:-1]) or parts[-1].startswith("test_")):
            context = "unknown"
        if relative.endswith(".pth"):
            parts = relative.split("/")
            at_site = contents.format == "wheel" and (len(parts) == 1 or (len(parts) == 3 and parts[0].endswith(".data") and parts[1] in ("purelib", "platlib")))
            tree_pth = contents.format == "datadog"
            if tree_pth:
                parent = relative.rsplit("/", 1)[0] + "/" if "/" in relative else ""
                at_site = parent in local.get("installed_roots", [])
                if not at_site:
                    problems.append(issue("pth_activation_unknown", relative, "Cannot establish site-packages placement from source tree"))
            if not at_site and not tree_pth:
                files.append({"path": relative, "parsed": True, "complete": True, "ast_nodes": 0, "activation": "inactive_pth"})
                continue
            
            try:
                text = raw.decode("utf-8-sig")
                raw = "\n".join(line if line.startswith(("import ", "import\t")) else "" for line in text.splitlines()).encode("utf-8")
            except UnicodeError:
                problems.append(issue("pth_encoding", relative, "Cannot decode .pth as UTF-8")); continue
            context = "startup" if at_site else "unknown"
        result = analyze_source(raw, relative, config, context, module_index)
        events.extend(result.pop("events")); problems.extend(result.pop("issues"))
        files.append({"path": relative, "activation": context, **result})
        if relative.endswith(".py") and result["complete"]:
            analyzed += 1
        if len(events) > config.max_events:
            problems.append(issue("event_budget", message="Package-wide event budget exceeded"))
            events = events[:config.max_events]; break
    if module_index:
        problems.extend(module_index.issues)
    if not expected:
        problems.append(issue("no_python_sources", message="No Python source files; coverage is undefined"))
    optional = {"metadata_unavailable"} | BOUNDARY_ISSUES
    complete = not contents.rejected and not any(p["code"] not in optional for p in problems)
    if config.require_metadata and any(f["state"] == "unknown" for f in features.values()):
        complete = False
        problems.append(issue("required_metadata_missing", message="Required metadata or reference list is unavailable"))
    events = sorted({e["id"]: e for e in events}.values(), key=lambda e: (e["path"], e["line"], e["rule_id"], e["id"]))
    problems = sorted({digest(p): p for p in problems}.values(), key=lambda p: (p["path"], p["line"], p["code"], p["message"]))
    report = {"schema_version": "1.0", "tool": {"name": "PackAudit", "version": __version__, "ruleset": RULESET_VERSION,
        "python": platform.python_version(), "dependencies": {name: version(name) for name in ("rapidfuzz", "packaging")}},
        "artifact": {"filename": path.name, "name": local["name"], "version": local["version"], "sha256": sha, "bytes": size, "format": contents.format},
        "configuration": config.to_dict(), "configuration_sha256": digest(config.to_dict()),
        "metadata": {"local": local, "features": features, "provenance": provenance},
        "coverage": {"eligible_python_files": len(expected), "analyzed_python_files": analyzed,
                     "ratio": analyzed / len(expected) if expected else None, "complete": complete,
                     "enumeration_complete": not contents.rejected, "unpacked_bytes": contents.unpacked_bytes},
        "decision": score(features, events, complete, config), "events": events, "issues": problems, "files": files,
        "limitations": BOUNDARIES, "grammar_minor": min(config.grammar_minor, sys.version_info.minor)}
    report["decision"]["assessment"] = assess(report)
    report["semantic_sha256"] = digest(report)
    return report

def failed_report(path, config, code, message):
    features = {g: state(reason="worker did not complete") for g in config.group_weights["metadata"]}
    report = {"schema_version": "1.0", "tool": {"name": "PackAudit", "version": __version__, "ruleset": RULESET_VERSION,
                "python": platform.python_version(), "dependencies": {}},
              "artifact": {"filename": Path(path).name, "name": None, "version": None, "sha256": None, "bytes": None, "format": "unknown"},
              "configuration": config.to_dict(), "configuration_sha256": digest(config.to_dict()),
              "metadata": {"local": {}, "features": features, "provenance": {}},
              "coverage": {"eligible_python_files": 0, "analyzed_python_files": 0, "ratio": None, "complete": False, "enumeration_complete": False, "unpacked_bytes": 0},
              "decision": score(features, [], False, config), "events": [], "issues": [issue(code, message=message)],
              "files": [], "limitations": BOUNDARIES, "grammar_minor": min(config.grammar_minor, sys.version_info.minor)}
    
    report["decision"]["status"] = "incomplete"
    report["decision"]["assessment"] = assess(report)
    report["semantic_sha256"] = digest(report)
    return report

def scan(path, config=None, snapshot=None, reference=None, cancel_event=None):
    config = (config or Config()).validate()
    path = Path(path).resolve(strict=True)
    if not path.is_file():
        raise ValueError("Input must be an archive file")
    request = {"path": str(path), "config": config.to_dict(), "snapshot": snapshot, "reference": reference}
    worker = Path(__file__).with_name("_worker.py")
    start = time.perf_counter()
    started_at = datetime.now(timezone.utc).isoformat()
    env = {k: v for k, v in os.environ.items() if k.upper() not in ("PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP")}
    process = subprocess.Popen([sys.executable, "-I", str(worker)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, cwd=worker.parent.parent, env=env,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
    cancelled = False
    try:
        payload = json.dumps(request).encode()
        while True:
            if cancel_event is not None and cancel_event.is_set():
                process.kill(); process.communicate()
                report = failed_report(path, config, "cancelled", "Analysis cancelled; no negative verdict")
                cancelled = True
                break
            remaining = config.timeout_seconds - (time.perf_counter() - start)
            if remaining <= 0:
                raise subprocess.TimeoutExpired(process.args, config.timeout_seconds)
            try:
                out, err = process.communicate(payload, timeout=min(.25, remaining))
                break
            except subprocess.TimeoutExpired:
                payload = None
        if cancelled:
            pass
        elif process.returncode != 0:
            report = failed_report(path, config, "worker_failed", "Worker exited before completion; resource or parser failure")
        else:
            try:
                report = json.loads(out)
            except (ValueError, UnicodeError):
                report = failed_report(path, config, "worker_protocol", "Invalid worker response")
    except subprocess.TimeoutExpired:
        process.kill(); process.communicate()
        report = failed_report(path, config, "timeout", "Wall-clock analysis budget exceeded")
    except BaseException:
        process.kill(); process.communicate()
        raise
    report.setdefault("telemetry", {}).update({"duration_seconds": round(time.perf_counter() - start, 6),
        "started_at": started_at, "platform": platform.platform()})
    return report
