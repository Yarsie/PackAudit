from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from datetime import datetime, timezone
from importlib.metadata import version
from functools import lru_cache
import fnmatch
import json
import os
from pathlib import Path
import platform
import threading
import time
from . import __version__, RULESET_VERSION
from .common import digest, file_hash, read_json, write_json
from .config import Config
from .engine import scan
from .reports import validate_report, sarif
from .explanation import compact_assessment, LEVELS

SUPPORTED = (".whl", ".tar.gz", ".zip")
ARCHIVE_LIKE = (".tgz", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar", ".egg")

def discover(inputs, excludes=()):
    items, ignored, seen = [], [], set()
    for source in inputs:
        root = Path(source).absolute()
        if not root.exists():
            items.append({"path": str(root), "state": "unreadable", "reason": "Input does not exist"}); continue
        def onerror(exc):
            items.append({"path": str(exc.filename or root), "state": "unreadable", "reason": "Directory enumeration failed"})
        if root.is_symlink() or (hasattr(root, "is_junction") and root.is_junction()):
            items.append({"path": str(root), "state": "skipped", "reason": "Filesystem links are not followed"}); continue
        paths = []
        if root.is_dir():
            for folder, dirs, files in os.walk(root, followlinks=False, onerror=onerror):
                retained = []
                for name in sorted(dirs):
                    directory = Path(folder) / name
                    if directory.is_symlink() or (hasattr(directory, "is_junction") and directory.is_junction()):
                        ignored.append({"path": str(directory), "reason": "linked_directory"})
                    elif any(fnmatch.fnmatch(directory.relative_to(root).as_posix(), pattern) for pattern in excludes):
                        ignored.append({"path": str(directory), "reason": "excluded_directory"})
                    else:
                        retained.append(name)
                dirs[:] = retained
                paths.extend(Path(folder) / name for name in sorted(files))
        else:
            paths = [root]
        for path in paths:
            key = os.path.normcase(str(path.absolute()))
            if key in seen:
                continue
            seen.add(key)
            relative = path.relative_to(root).as_posix() if root.is_dir() else path.name
            supported = path.name.lower().endswith(SUPPORTED)
            archive_like = supported or path.name.lower().endswith(ARCHIVE_LIKE) or root.is_file()
            if not archive_like:
                ignored.append({"path": str(path), "reason": "not_an_archive"}); continue
            item = {"path": str(path), "state": "pending", "reason": None}
            if any(fnmatch.fnmatch(relative, pattern) for pattern in excludes):
                item.update(state="skipped", reason="Excluded by user pattern")
            elif path.is_symlink():
                item.update(state="skipped", reason="Filesystem links are not followed")
            elif not supported:
                item.update(state="unsupported", reason="Unsupported archive format")
            items.append(item)
    items.sort(key=lambda i: i["path"])
    for index, item in enumerate(items):
        item["id"] = digest({"path": item["path"], "index": index})[:24]
    return items, ignored

@lru_cache(maxsize=1)
def implementation_fingerprint():
    return digest({p.name: file_hash(p)[0] for p in sorted(Path(__file__).parent.glob("*.py"))})

def cache_fingerprint(sha, filename, config, metadata, reference):
    return digest({"artifact_sha256": sha, "filename": filename, "config": config.to_dict(),
        "metadata": metadata, "reference": reference, "tool": __version__, "rules": RULESET_VERSION,
        "implementation": implementation_fingerprint(),
        "python": platform.python_version(), "platform": platform.platform(),
        "dependencies": {name: version(name) for name in ("packaging", "rapidfuzz")}})

def verified_cached(path, key, sha):
    try:
        payload = read_json(path, limit=64 * 1024 * 1024)
        report = payload["report"]
        validate_report(report)
        semantic = {k: v for k, v in report.items() if k not in ("semantic_sha256", "telemetry")}
        if payload["key"] != key or report["artifact"]["sha256"] != sha or digest(semantic) != report["semantic_sha256"]:
            return None
        if any(p["code"] in {"cancelled", "timeout", "worker_failed", "analysis_error", "isolation_unavailable"} for p in report["issues"]):
            return None
        return report
    except (OSError, ValueError, KeyError, TypeError):
        return None
    except Exception:  
        return None

def run_batch(inputs, output, config=None, workers=2, memory_budget_mb=2048, reference=None,
              excludes=(), resume=False, use_cache=True, cancel_event=None, progress=None, extra=None):
    config = (config or Config()).validate()
    if type(workers) is not int or not 1 <= workers <= 16:
        raise ValueError("workers must be in 1..16")
    if memory_budget_mb < config.memory_mb:
        raise ValueError("Total worker memory budget is smaller than one worker limit")
    workers = min(workers, max(1, memory_budget_mb // config.memory_mb), os.cpu_count() or 1)
    output = Path(output).resolve()
    for source in inputs:
        path = Path(source).resolve()
        if output == path or (path.is_dir() and output.is_relative_to(path)):
            raise ValueError("Output directory must be outside input trees")
    output.mkdir(parents=True, exist_ok=True)
    lock_path = output / ".batch.lock"
    try:
        lock = lock_path.open("x", encoding="utf-8")
    except FileExistsError:
        raise ValueError("Output directory is locked by another run. For an abandoned process, verify it has stopped before removing .batch.lock.") from None
    lock.write(str(os.getpid())); lock.close()
    try:
        return _run(inputs, output, config, workers, memory_budget_mb, reference, excludes,
                    resume, use_cache, cancel_event or threading.Event(), progress, extra)
    finally:
        lock_path.unlink(missing_ok=True)

def _run(inputs, output, config, workers, memory_budget_mb, reference, excludes, resume, use_cache, stop, progress, extra):
    state_path = output / "batch.json"
    if state_path.exists() and not resume:
        raise ValueError("Output contains a previous run; choose another directory or use --resume")
    previous = read_json(state_path, limit=64 * 1024 * 1024) if resume and state_path.exists() else None
    items, ignored = discover(inputs, excludes)
    plan = {"inputs": [str(Path(p).resolve()) for p in inputs], "config": config.to_dict(), "reference": reference,
            "excludes": list(excludes), "tool": __version__, "ruleset": RULESET_VERSION}
    if previous and previous.get("plan_sha256") != digest(plan):
        raise ValueError("Resume configuration changed; use a new output directory")
    before = {i["path"]: i for i in previous["items"]} if previous else {}
    present = {i["path"] for i in items}
    for path, old in before.items():
        if path not in present:
            items.append({"id": old["id"], "path": path, "state": "unreadable", "reason": "Previously discovered input is no longer present"})
    start = time.perf_counter()
    report = {"schema_version": "1", "kind": "batch", "tool_version": __version__, "ruleset": RULESET_VERSION,
        "created_at": datetime.now(timezone.utc).isoformat(), "plan": plan, "plan_sha256": digest(plan),
        "workers": workers, "worker_memory_budget_mb": memory_budget_mb, "state": "running",
        "items": items, "ignored_files": ignored, "extra": extra or {}, "elapsed_seconds": 0.0}
    report["extra"]["discovery_gaps"] = sum(i["reason"] in {"linked_directory", "excluded_directory"} for i in ignored)
    cache = output / "cache"; details = output / "artifacts"
    cache.mkdir(exist_ok=True); details.mkdir(exist_ok=True)
    key_locks, gate = {}, threading.Lock()

    def process(item):
        row = dict(item)
        try:
            if stop.is_set():
                return {**row, "state": "cancelled", "reason": "Cancelled before scan"}
            path = Path(row["path"])
            sha, size = file_hash(path, config.max_archive_bytes)
            metadata = None
            for candidate in (path.with_name(path.name + ".metadata.json"), path.parent / "metadata.json"):
                if candidate.is_file():
                    metadata = read_json(candidate); break
            key = cache_fingerprint(sha, path.name, config, metadata, reference)
            row.update(sha256=sha, bytes=size, cache_key=key)
            with gate:
                guard = key_locks.setdefault(key, threading.Lock())
            with guard:
                result, reused = None, False
                old = before.get(row["path"])
                if resume and old and old.get("cache_key") == key:
                    result = verified_cached(cache / (key + ".json"), key, sha)
                if result is None and use_cache:
                    result = verified_cached(cache / (key + ".json"), key, sha)
                if result is not None:
                    reused = True
                else:
                    result = scan(path, config, metadata, reference, cancel_event=stop)
                    validate_report(result)
                    if result["artifact"]["sha256"] not in (sha, None) or file_hash(path, config.max_archive_bytes)[0] != sha:
                        raise ValueError("Input changed during analysis")
                if any(p["code"] == "cancelled" for p in result["issues"]):
                    return {**row, "state": "cancelled", "reason": "Cancelled during scan"}
                
                relative = "artifacts/" + row["id"]
                write_json(output / (relative + ".json"), result)
                write_json(output / (relative + ".sarif"), sarif(result))
                write_json(cache / (key + ".json"), {"key": key, "report": result})
                row.update(state="done", reused=reused, report=relative + ".json", sarif=relative + ".sarif",
                    name=result["artifact"]["name"], version=result["artifact"]["version"], format=result["artifact"]["format"],
                    score=result["decision"]["score"], status=result["decision"]["status"],
                    complete=result["coverage"]["complete"], coverage=result["coverage"],
                    events=len(result["events"]), issue_codes=sorted({p["code"] for p in result["issues"]}),
                    analysis_duration_seconds=result.get("telemetry", {}).get("duration_seconds"))
                row["assessment"] = compact_assessment(result)
                return row
        except Exception as exc:
            return {**row, "state": "error", "reason": f"{type(exc).__name__}: {str(exc)[:300]}"}

    def checkpoint():
        report["elapsed_seconds"] = round(time.perf_counter() - start, 3)
        report["summary"] = summarize(items, report["extra"])
        write_json(state_path, report)

    checkpoint()
    pending = iter(i for i in range(len(items)) if items[i]["state"] == "pending")
    pool = ThreadPoolExecutor(max_workers=workers)
    futures = {}
    def fill():
        while not stop.is_set() and len(futures) < workers:
            index = next(pending, None)
            if index is None:
                break
            futures[pool.submit(process, items[index])] = index
    try:
        fill()
        while futures:
            try:
                done, _ = wait(futures, timeout=.25, return_when=FIRST_COMPLETED)
            except KeyboardInterrupt:
                stop.set(); continue
            for future in done:
                index = futures.pop(future); items[index] = future.result()
                checkpoint()
                if progress:
                    progress(report["summary"], items[index])
            fill()
    except KeyboardInterrupt:
        stop.set()
    finally:
        if futures:
            stop.set()
        pool.shutdown(wait=True)
        for future, index in futures.items():
            items[index] = future.result()
        if stop.is_set():
            for item in items:
                if item["state"] == "pending":
                    item.update(state="cancelled", reason="Not started before cancellation")
        report["state"] = "cancelled" if stop.is_set() else "finished"
        checkpoint()
        from .batch_reports import export_batch
        export_batch(report, output)
    return report

def summarize(items, extra=None):
    done = [i for i in items if i["state"] == "done"]
    counts = {state: sum(i["state"] == state for i in items) for state in ("pending", "done", "error", "unsupported", "skipped", "cancelled", "unreadable")}
    statuses = {s: sum(i.get("status") == s for i in done) for s in ("needs_review", "no_findings_above_threshold", "incomplete")}
    unresolved = sum(i.get("state") == "unresolved" for i in (extra or {}).get("dependencies", []))
    complete = bool(items) and all(i["state"] == "done" and i["complete"] for i in items) and not unresolved and not (extra or {}).get("discovery_gaps")
    status = "needs_review" if statuses["needs_review"] else ("no_findings_above_threshold" if complete else "incomplete")
    return {"found_archives": len(items), "states": counts, "decisions": statuses,
        "risk_levels": {level: sum(i.get("assessment", {}).get("level") == level for i in done) for level in LEVELS},
        "completed_without_gaps": sum(i["complete"] for i in done), "coverage_complete": complete,
        "partial_warnings": sum(i["status"] == "needs_review" and not i["complete"] for i in done),
        "unique_artifacts": len({i["sha256"] for i in items if i.get("sha256")}),
        "duplicate_artifact_entries": sum(bool(i.get("sha256")) for i in items) - len({i["sha256"] for i in items if i.get("sha256")}),
        "unique_identified_projects": len({i["name"] for i in done if i.get("name")}),
        "unique_identified_versions": len({(i["name"], i.get("version")) for i in done if i.get("name")}),
        "skipped_directories": (extra or {}).get("discovery_gaps", 0),
        "unidentified_artifacts": sum(not i.get("name") for i in done),
        "cache_reused": sum(i.get("reused", False) for i in done),
        "unresolved_dependencies": unresolved, "max_risk_score": max((i["score"] for i in done), default=None),
        "status": status, "risk_interpretation": "0..10 index, not a probability; unknown coverage is never safety"}
