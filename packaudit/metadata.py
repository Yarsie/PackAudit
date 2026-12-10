from datetime import datetime, timezone
from email.parser import BytesParser
from email.policy import default
from pathlib import PurePosixPath
import base64
import csv
import io
import re
import sys
try:
    import tomllib
except ImportError:
    import tomli as tomllib
from packaging.utils import canonicalize_name, parse_wheel_filename, parse_sdist_filename
from packaging.version import Version, InvalidVersion
from rapidfuzz.distance import DamerauLevenshtein
from .archive import safe_member
from .common import digest, issue

NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
STDLIB_NAMES = frozenset(getattr(sys, "stdlib_module_names", ()))

def stdlib_similarity(name):

    hits = []
    for target in sorted(STDLIB_NAMES):
        if target.startswith("_"):
            continue
        if target == name:
            hits.append({"target": "stdlib:" + target, "distance": 0, "normalized_distance": 0.0})
            continue
        if abs(len(name) - len(target)) > 2:
            continue
        distance = DamerauLevenshtein.distance(name, target)
        length = max(len(name), len(target))
        if (length <= 4 and distance == 1) or (length > 4 and 0 < distance <= 2 and distance / length <= .25):
            hits.append({"target": "stdlib:" + target, "distance": distance, "normalized_distance": round(distance / length, 6)})
    return hits

def normalize(name):
    if not isinstance(name, str) or len(name) > 200 or not NAME.fullmatch(name):
        raise ValueError("invalid project name")
    return str(canonicalize_name(name))

def timestamp(value):
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc) if dt.tzinfo else None
    except ValueError:
        return None

def state(value=None, evidence=None, reason=None):
    return {"state": "unknown" if value is None else "known", "value": value,
            "evidence": evidence or [], "reason": reason}

def local_metadata(contents, filename):
    problems = []
    identities = []
    build = {"backend": None, "backend_paths": [], "context_files": [], "dynamic": []}
    try:
        if contents.format == "wheel":
            name, version, _, _ = parse_wheel_filename(filename)
        else:
            name, version = parse_sdist_filename(filename)
        identities.append({"source": "filename", "name": normalize(str(name)), "version": str(version)})
    except ValueError:
        problems.append(issue("filename_invalid", message="Distribution filename is not canonical"))

    roots = {p.split("/")[0] for p in contents.paths}
    root = next(iter(roots)) + "/" if contents.format == "sdist" and len(roots) == 1 else ""
    if contents.format == "sdist" and not root:
        problems.append(issue("sdist_layout", message="sdist must have one top-level directory"))
    metadata_paths = [p for p in contents.files if
        (contents.format == "wheel" and len(p.split("/")) == 2 and p.endswith(".dist-info/METADATA")) or
        (contents.format == "sdist" and p == root + "PKG-INFO")]
    if len(metadata_paths) != 1:
        problems.append(issue("metadata_missing", message="Expected exactly one distribution metadata file"))
    for path in sorted(metadata_paths):
        try:
            msg = BytesParser(policy=default).parsebytes(contents.files[path], headersonly=True)
            if len(msg.get_all("Name", [])) != 1 or len(msg.get_all("Version", [])) != 1:
                raise ValueError("ambiguous Name/Version")
            identities.append({"source": path, "name": normalize(str(msg["Name"])), "version": str(Version(str(msg["Version"])))})
        except (ValueError, TypeError):
            problems.append(issue("metadata_invalid", path, "Invalid or missing Name/Version"))
    project_path = root + "pyproject.toml"
    if project_path in contents.files:
        try:
            data = tomllib.loads(contents.files[project_path].decode("utf-8"))
            project = data.get("project", {})
            build_system = data.get("build-system", {})
            dynamic = project.get("dynamic", [])
            backend = build_system.get("build-backend")
            paths = build_system.get("backend-path", [])
            if not isinstance(dynamic, list) or not all(isinstance(x, str) for x in dynamic):
                raise ValueError("invalid dynamic fields")
            if backend is not None and (not isinstance(backend, str) or len(backend) > 200):
                raise ValueError("invalid backend")
            if not isinstance(paths, list) or not all(isinstance(x, str) for x in paths):
                raise ValueError("invalid backend paths")
            build.update(backend=backend, backend_paths=paths, dynamic=dynamic)
            if project.get("name") and project.get("version") and "version" not in dynamic:
                identities.append({"source": project_path, "name": normalize(project["name"]), "version": str(Version(project["version"]))})
            if backend and paths:
                module = backend.split(":")[0].replace(".", "/")
                for bp in paths:
                    base = root if bp in (".", "") else root + safe_member(bp) + "/"
                    candidates = [base + module + ".py", base + module + "/__init__.py"]
                    build["context_files"].extend(p for p in candidates if p in contents.files)
        except (ValueError, TypeError, UnicodeError, AttributeError):
            problems.append(issue("pyproject_invalid", project_path, "Cannot read declarative build configuration"))
    if contents.format == "sdist" and root + "setup.py" in contents.files:
        build["context_files"].append(root + "setup.py")
    build["context_files"] = sorted(set(build["context_files"]))

    if contents.format == "wheel":
        directories = sorted({p.split("/")[0] for p in contents.paths if p.split("/")[0].endswith(".dist-info")})
        if len(directories) != 1:
            problems.append(issue("wheel_layout", message="Expected one .dist-info directory"))
        else:
            folder = directories[0]
            try:
                nm, ver = folder[:-10].rsplit("-", 1)
                identities.append({"source": "dist-info", "name": normalize(nm), "version": str(Version(ver))})
            except ValueError:
                problems.append(issue("wheel_layout", folder, "Invalid .dist-info identity"))
            for basename in ("WHEEL", "RECORD"):
                if folder + "/" + basename not in contents.files:
                    problems.append(issue("wheel_layout", folder, f"Missing {basename}"))
            record = contents.files.get(folder + "/RECORD")
            if record:
                try:
                    seen = set()
                    for row in csv.reader(io.StringIO(record.decode("utf-8"))):
                        if len(row) != 3:
                            raise ValueError()
                        path, checksum, size = row
                        safe_member(path)
                        if path in seen or path not in contents.hashes:
                            raise ValueError()
                        seen.add(path)
                        actual = contents.hashes[path]
                        if path != folder + "/RECORD" and (not checksum or not size):
                            raise ValueError("Missing mandatory member hash/size")
                        if size and int(size) != actual["size"]:
                            raise ValueError()
                        if checksum:
                            algorithm, encoded = checksum.split("=", 1)
                            if algorithm != "sha256":
                                problems.append(issue("record_hash_unsupported", path, "Only RECORD sha256 hashes checked"))
                            elif base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)).hex() != actual["sha256"]:
                                raise ValueError()
                    absent = set(contents.hashes) - seen
                    absent = {p for p in absent if not p.endswith(("RECORD.jws", "RECORD.p7s"))}
                    if absent:
                        raise ValueError()
                except (ValueError, UnicodeError, csv.Error):
                    problems.append(issue("record_integrity", folder + "/RECORD", "RECORD is inconsistent with archive contents"))
    identity = next((i for i in identities if i["source"] not in ("filename", "dist-info")), identities[0] if identities else {"name": None, "version": None})
    return {"name": identity["name"], "version": identity["version"], "identities": identities,
            "build": build}, problems

METADATA_SCAN_LIMIT = 262144
METADATA_SCAN_PATTERNS = (
    ("typosquat_self_disclosure", re.compile(r"typosquat", re.I)),
    ("discord_webhook_endpoint", re.compile(r"discord(?:app)?\.com/api/webhooks", re.I)),
    ("discord_invite_link", re.compile(r"discord\.gg/|discord\.com/invite/", re.I)),
    ("exfiltration_service", re.compile(r"canarytokens|webhook\.site|requestbin|pipedream|interactsh|oastify|burpcollaborator|ngrok", re.I)),
)

def suspicious_metadata_scan(contents):

    hits = []
    for path in sorted(contents.files):
        base = path.rsplit("/", 1)[-1]
        if base not in {"METADATA", "PKG-INFO", "pyproject.toml"} and not path.endswith(".dist-info/METADATA"):
            continue
        text = contents.files[path][:METADATA_SCAN_LIMIT].decode("utf-8", "replace")
        for lineno, line in enumerate(text.splitlines(), 1):
            for label, pattern in METADATA_SCAN_PATTERNS:
                if pattern.search(line):
                    hits.append({"pattern": label, "file": path, "line": lineno, "excerpt": line.strip()[:160]})
                    if len(hits) >= 50:
                        return hits
    return hits

def metadata_features(local, filename, sha256, snapshot, reference, config):
    features = {g: state(reason="not available") for g in ("name_similarity", "short_history", "identity_mismatch")}
    features["name_similarity"] = state(reason="reference list not supplied" if reference is None else "package identity unavailable")
    provenance = {"snapshot_sha256": digest(snapshot) if snapshot is not None else None,
                  "reference_sha256": digest(reference) if reference is not None else None,
                  "captured_at": None, "reference_count": 0}
    provenance["reference_source"] = reference.get("source") if isinstance(reference, dict) else None
    problems = []
    identities = list(local["identities"])
    if reference is not None and local["name"]:
        names = reference.get("names") if isinstance(reference, dict) else None
        if not isinstance(names, list) or not 1 <= len(names) <= 10000:
            raise ValueError("reference.names must contain 1..10000 names")
        names = sorted({normalize(n) for n in names})
        provenance["reference_count"] = len(names)
        hits = []
        name = local["name"]
        for target in names:
            if target == name or abs(len(name) - len(target)) > 2:
                continue
            distance = DamerauLevenshtein.distance(name, target)
            length = max(len(name), len(target))
            if (length <= 4 and distance == 1) or (length > 4 and 0 < distance <= 2 and distance / length <= .25):
                hits.append({"target": target, "distance": distance, "normalized_distance": round(distance / length, 6)})
        features["name_similarity"] = state(int(bool(hits)), hits)
    if local["name"]:
        near = stdlib_similarity(local["name"])
        if near:
            previous = features["name_similarity"]
            features["name_similarity"] = state(1, list(previous.get("evidence") or []) + near)
    if snapshot is not None:
        if not isinstance(snapshot, dict) or snapshot.get("schema_version") != "1":
            raise ValueError("use a PackAudit snapshot (schema_version 1)")
        captured = timestamp(snapshot.get("captured_at"))
        provenance["captured_at"] = snapshot.get("captured_at")
        release = snapshot.get("release") or {}
        project = snapshot.get("project") or {}
        info = release.get("info", {})
        if info.get("name") and info.get("version"):
            identities.append({"source": "snapshot.release", "name": normalize(info["name"]), "version": str(Version(info["version"]))})
        files = release.get("urls", [])
        match = [f for f in files if f.get("filename") == filename]
        if match and match[0].get("digests", {}).get("sha256") != sha256:
            problems.append(issue("snapshot_hash_mismatch", message="Snapshot file hash differs from artifact"))
        if captured and match and snapshot.get("project_status") == "ok" and isinstance(project.get("releases"), dict):
            upload = timestamp(match[0].get("upload_time_iso_8601"))
            if upload and upload <= captured:
                age = (captured - upload).total_seconds() / 86400
                count = sum(1 for entries in project["releases"].values() if any(
                    timestamp(f.get("upload_time_iso_8601")) and timestamp(f["upload_time_iso_8601"]) <= upload for f in entries))
                features["short_history"] = state(int(age <= config.recent_days and count <= config.history_releases),
                    [{"release_age_days": round(age, 6), "releases_at_upload": count}])
        if snapshot.get("release_status") != "ok":
            problems.append(issue("metadata_unavailable", message="Repository snapshot does not contain release metadata"))
    comparable = {(i["name"], i["version"]) for i in identities}
    if len(identities) >= 2:
        features["identity_mismatch"] = state(int(len(comparable) > 1), identities)
    if any(i["code"] == "snapshot_hash_mismatch" for i in problems):
        features["identity_mismatch"] = state(1, identities, "snapshot hash mismatch")
    return features, provenance, problems
