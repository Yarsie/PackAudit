from pathlib import Path
import re
import shlex
from packaging.requirements import Requirement, InvalidRequirement
from packaging.markers import default_environment
from packaging.utils import canonicalize_name, parse_wheel_filename, parse_sdist_filename
from packaging.version import Version
from .common import file_hash, read_json
from .config import Config
from .fetch import fetch_artifact, get_json
from .metadata import tomllib

def run_project(root, output, artifacts=None, requirements=None, extras=(), environment=None,
                download=False, config=None, **batch_options):
    from .batch import run_batch, summarize
    from .batch_reports import export_batch
    from .common import write_json
    config = config or Config()
    root, output = Path(root).resolve(), Path(output).resolve()
    if output == root or output.is_relative_to(root):
        raise ValueError("Output must be outside the project directory")
    rows, env = read_dependencies(root, requirements, extras, environment)
    downloads = output.parent / (output.name + "-downloads")
    selected = resolve_dependencies(rows, artifacts, download, downloads, config,
                                    cancel_event=batch_options.get("cancel_event"))
    context = {"mode": "project", "project": str(root), "dependencies": rows, "marker_environment": env,
               "scope": "explicit declared dependencies only", "transitive_graph_complete": False,
               "network_enabled": download}
    result = run_batch(selected, output, config=config, extra=context, **batch_options)
    by_path = {row["path"]: row for row in result["items"]}
    for dependency in rows:
        if dependency["state"] != "resolved":
            continue
        artifact = by_path.get(dependency["path"], {})
        if artifact.get("state") != "done" or artifact.get("name") != dependency["name"] or artifact.get("version") != dependency["version"]:
            dependency.update(state="unresolved", reason="Analyzed artifact identity did not confirm the requested pin")
    result["summary"] = summarize(result["items"], context)
    write_json(output / "batch.json", result)
    export_batch(result, output)
    return result

def read_dependencies(root, requirements=None, extras=(), environment=None):
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Project must be a directory")
    env = default_environment(); env.update(environment or {})
    rows, visited = [], set()

    def add(text, source, line=0):
        row = {"requirement": text, "source": source, "line": line, "state": "unresolved", "reason": None, "hashes": []}
        hashes = re.findall(r"--hash(?:=|\s+)sha256:([a-fA-F0-9]{64})(?=\s|$)", text)
        expression = re.sub(r"\s+--hash(?:=|\s+)sha256:[a-fA-F0-9]{64}(?=\s|$)", "", text).strip()
        try:
            if expression.startswith("-"):
                raise ValueError("Unsupported requirements option or constraint; not executed")
            req = Requirement(expression)
            row.update(name=str(canonicalize_name(req.name)), extras=sorted(req.extras), hashes=[h.lower() for h in hashes])
            if req.marker and not any(req.marker.evaluate({**env, "extra": extra}) for extra in ("", *extras)):
                row.update(state="not_applicable", reason="Marker is false in the recorded target environment")
            elif req.url:
                row["reason"] = "URL/VCS/local requirement is not fetched automatically"
            elif len(list(req.specifier)) != 1 or next(iter(req.specifier)).operator != "==" or "*" in next(iter(req.specifier)).version:
                row["reason"] = "Requires one exact ==version pin"
            else:
                row.update(version=str(Version(next(iter(req.specifier)).version)), state="pinned")
        except (ValueError, InvalidRequirement) as exc:
            row["reason"] = str(exc)[:200]
        rows.append(row)

    def requirements_file(path, depth=0):
        path = path.resolve()
        if not path.is_relative_to(root) or depth > 10 or path in visited:
            rows.append({"requirement": str(path), "state": "unresolved", "reason": "Include escapes project, cycles or exceeds depth"}); return
        visited.add(path)
        try:
            if path.stat().st_size > 2 * 1024 * 1024:
                raise ValueError("Requirements byte budget exceeded")
            text = path.read_text(encoding="utf-8-sig")
        except (OSError, ValueError) as exc:
            rows.append({"requirement": str(path), "state": "unresolved", "reason": str(exc)[:200]}); return
        text = re.sub(r"\\\r?\n", " ", text)
        for number, line in enumerate(text.splitlines(), 1):
            line = re.split(r"\s+#", line, maxsplit=1)[0].strip()
            if not line or line.startswith("#"):
                continue
            match = re.match(r"^(?:-r\s*|--requirement(?:=|\s+))(.+)$", line)
            if match:
                include = match.group(1).strip().strip('"\'')
                requirements_file(path.parent / include, depth + 1)
            else:
                add(line, str(path), number)
            if len(rows) > 10000:
                raise ValueError("Dependency count budget exceeded")

    if requirements:
        requirements_file(root / requirements)
    elif (root / "requirements.txt").is_file():
        requirements_file(root / "requirements.txt")
    elif (root / "pyproject.toml").is_file():
        path = root / "pyproject.toml"
        if path.stat().st_size > 2 * 1024 * 1024:
            raise ValueError("pyproject byte budget exceeded")
        data = tomllib.loads(path.read_text(encoding="utf-8-sig")); project = data.get("project", {})
        for dependency in project.get("dependencies", []):
            add(dependency, str(path))
        for extra in extras:
            if extra not in project.get("optional-dependencies", {}):
                rows.append({"requirement": extra, "state": "unresolved", "reason": "Requested extra is not declared"})
            for dependency in project.get("optional-dependencies", {}).get(extra, []):
                add(dependency, str(path))
        if "dependencies" in project.get("dynamic", []) or not project:
            rows.append({"requirement": "pyproject.toml", "state": "unresolved", "reason": "Dynamic or tool-specific dependency declarations are not resolved"})
    else:
        rows.append({"requirement": str(root), "state": "unresolved", "reason": "No supported dependency file; setup.py is never executed"})
    pins = {}
    for row in rows:
        if row["state"] == "pinned":
            pins.setdefault(row["name"], set()).add(row["version"])
    for row in rows:
        if row["state"] == "pinned" and len(pins[row["name"]]) != 1:
            row.update(state="unresolved", reason="Conflicting version pins")
    return rows, env

def resolve_dependencies(rows, artifacts=None, download=False, destination=None, config=None, cancel_event=None):
    config = config or Config()
    index = {}
    if artifacts:
        root = Path(artifacts).resolve(strict=True)
        for path in sorted(root.rglob("*")):
            if cancel_event is not None and cancel_event.is_set():
                break
            if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(root):
                continue
            try:
                if path.name.endswith(".whl"):
                    name, version, _, _ = parse_wheel_filename(path.name)
                elif path.name.endswith(".tar.gz"):
                    name, version = parse_sdist_filename(path.name)
                else:
                    continue
                index.setdefault((str(name), str(version)), []).append(path)
            except ValueError:
                continue
    selected = []
    for row in rows:
        if row["state"] != "pinned":
            continue
        if cancel_event is not None and cancel_event.is_set():
            row.update(state="unresolved", reason="Dependency resolution cancelled")
            continue
        try:
            paths = index.get((row["name"], row["version"]), [])
            if row["hashes"]:
                paths = [p for p in paths if file_hash(p, config.max_archive_bytes)[0] in row["hashes"]]
            if paths:
                hashes = {file_hash(p, config.max_archive_bytes)[0] for p in paths}
                if len(hashes) > 1:
                    row.update(state="unresolved", reason="Multiple artifacts match the pin; select one via a dedicated artifact directory or hashes"); continue
                artifact = paths[0]
            elif download:
                status, release = get_json(f"https://pypi.org/pypi/{row['name']}/{row['version']}/json")
                if status != "ok":
                    raise ValueError("Pinned PyPI release is unavailable")
                candidates = [e for e in release.get("urls", []) if not e.get("yanked") and e.get("size", 0) <= config.max_archive_bytes
                              and (e["filename"].endswith("-none-any.whl") or e["filename"].endswith(".tar.gz"))
                              and (not row["hashes"] or e.get("digests", {}).get("sha256") in row["hashes"])]
                if not candidates:
                    raise ValueError("No eligible universal Wheel/sdist matches pin and hashes")
                entry = sorted(candidates, key=lambda e: (not e["filename"].endswith(".whl"), e["filename"]))[0]
                artifact, _ = fetch_artifact(row["name"], row["version"], entry["filename"], Path(destination) / row["name"], config)
                
                if row["hashes"] and file_hash(artifact)[0] not in row["hashes"]:
                    raise ValueError("Downloaded file does not match requirement hashes")
            else:
                row.update(state="unresolved", reason="Pinned artifact is unavailable locally; network requires --download"); continue
            row.update(state="resolved", path=str(artifact.resolve()), artifact_sha256=file_hash(artifact)[0])
            selected.append(str(artifact.resolve()))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            row.update(state="unresolved", reason=str(exc)[:200])
    return sorted(set(selected))
