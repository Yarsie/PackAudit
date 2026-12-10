from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from packaging.version import Version
from .archive import safe_member
from .common import file_hash, write_json
from .metadata import normalize

def allowed_url(url):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or parsed.hostname not in {"pypi.org", "files.pythonhosted.org"} or parsed.username or parsed.password or parsed.port not in (None, 443):
        raise ValueError("Only official HTTPS PyPI URLs are permitted")
    return url

class SafeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        allowed_url(newurl)
        return super().redirect_request(request, fp, code, msg, headers, newurl)

def response(url, timeout=20):
    request = urllib.request.Request(allowed_url(url), headers={"User-Agent": "PackAudit/0.1.0 (static academic audit)", "Accept": "application/json"})
    return urllib.request.build_opener(SafeRedirect()).open(request, timeout=timeout)

def get_json(url):
    try:
        with response(url) as stream:
            raw = stream.read(8 * 1024 * 1024 + 1)
        if len(raw) > 8 * 1024 * 1024:
            raise ValueError("Metadata response exceeds limit")
        result = json.loads(raw)
        if not isinstance(result, dict):
            raise ValueError("Unexpected metadata response")
        return "ok", result
    except urllib.error.HTTPError as exc:
        return f"http_{exc.code}", None
    except (urllib.error.URLError, TimeoutError):
        return "unavailable", None

def snapshot(name, version):
    name = normalize(name); version = str(Version(version))
    base = f"https://pypi.org/pypi/{urllib.parse.quote(name, safe='')}/"
    ps, project = get_json(base + "json")
    rs, release = get_json(base + urllib.parse.quote(version, safe="") + "/json")
    return {"schema_version": "1", "captured_at": datetime.now(timezone.utc).isoformat(),
            "request": {"name": name, "version": version}, "source_url": base,
            "project_status": ps, "release_status": rs, "project": project, "release": release}

REFERENCE_URL = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json"
REFERENCE_MAX_BYTES = 64 * 1024 * 1024

REFERENCE_HOSTS = {"hugovk.github.io", "hugovk.dev"}

def _reference_url_ok(url):
    parsed = urllib.parse.urlsplit(url)
    return (parsed.scheme == "https" and parsed.hostname in REFERENCE_HOSTS
            and not parsed.username and not parsed.password and parsed.port in (None, 443))

def reference_download(limit=10000, url=REFERENCE_URL):

    if not _reference_url_ok(url):
        raise ValueError("Reference downloads are restricted to https://hugovk.github.io / hugovk.dev")
    request = urllib.request.Request(url, headers={"User-Agent": "PackAudit/0.1.0 (static academic audit)"})
    
    class ReferenceRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            if not _reference_url_ok(newurl):
                raise ValueError("Reference redirect left the allowed hosts")
            return super().redirect_request(req, fp, code, msg, headers, newurl)
    opener = urllib.request.build_opener(ReferenceRedirect())
    with opener.open(request, timeout=60) as stream:
        raw = stream.read(REFERENCE_MAX_BYTES + 1)
    if len(raw) > REFERENCE_MAX_BYTES:
        raise ValueError("Reference response exceeds size limit")
    data = json.loads(raw)
    if isinstance(data, dict):
        rows = data.get("rows")
        if rows is None:
            rows = next((v for v in data.values() if isinstance(v, list) and v and isinstance(v[0], dict) and "project" in v[0]), None)
    else:
        rows = data if isinstance(data, list) else None
    if rows is None:
        raise ValueError("Unexpected reference response shape")
    names, seen = [], set()
    for row in rows:
        if isinstance(row, dict):
            name = row.get("project", row.get("name"))
            count = row.get("download_count", 0)
        else:
            name, count = row, 0
        if not isinstance(name, str):
            continue
        try:
            normalized = normalize(name)
        except ValueError:
            continue
        if normalized not in seen:
            seen.add(normalized)
            names.append((count if isinstance(count, (int, float)) else 0, normalized))
    names = [name for _, name in sorted(names, key=lambda item: -item[0])[:limit]]
    if not names:
        raise ValueError("Reference response contained no usable names")
    return {"source": url, "captured_at": datetime.now(timezone.utc).isoformat(), "names": names}

def fetch_artifact(name, version, filename, destination, config):
    if safe_member(filename) != filename or "/" in filename or not filename.endswith((".whl", ".tar.gz")):
        raise ValueError("Provide an exact .whl or .tar.gz filename, without directories")
    snap = snapshot(name, version)
    if snap["release_status"] != "ok":
        raise ValueError("Release metadata is unavailable")
    candidates = [x for x in snap["release"].get("urls", []) if x.get("filename") == filename]
    if len(candidates) != 1:
        raise ValueError("Filename not found in the specified release")
    entry = candidates[0]
    expected = entry.get("digests", {}).get("sha256", "")
    if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
        raise ValueError("Missing SHA-256 in repository response")
    if entry.get("size", 0) > config.max_archive_bytes:
        raise ValueError("Download exceeds archive byte budget")
    destination = Path(destination); destination.mkdir(parents=True, exist_ok=True)
    target = destination / filename
    if target.exists():
        if file_hash(target, config.max_archive_bytes)[0] != expected:
            raise FileExistsError("An existing file has a different hash; refusing to replace it")
    else:
        fd, temporary = tempfile.mkstemp(prefix=".packaudit-download-", dir=destination)
        try:
            sha = hashlib.sha256(); size = 0; start = time.monotonic()
            with os.fdopen(fd, "wb") as out, response(entry["url"]) as stream:
                while True:
                    block = stream.read(65536)
                    if not block:
                        break
                    size += len(block)
                    if size > config.max_archive_bytes or time.monotonic() - start > 120:
                        raise ValueError("Download resource budget exceeded")
                    sha.update(block); out.write(block)
            if sha.hexdigest() != expected:
                raise ValueError("Downloaded SHA-256 does not match repository metadata")
            
            with open(target, "xb") as out, open(temporary, "rb") as source:
                for block in iter(lambda: source.read(65536), b""):
                    out.write(block)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
    snap["artifact"] = {"filename": filename, "sha256": expected}
    metadata_path = destination / (filename + ".metadata.json")
    write_json(metadata_path, snap)
    return target, metadata_path
