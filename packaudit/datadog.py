import hashlib
import io
import re
import stat
import unicodedata
import zipfile
from pathlib import PurePosixPath
from email.parser import BytesParser
from email.policy import default
from packaging.version import Version
from .archive import ArchiveRejected, Contents, interesting, safe_member
from .common import issue

def read_datadog(path, config):
    result = Contents(format="datadog")
    members = 0

    def visit(source, prefix="", depth=0):
        nonlocal members
        if depth >= config.max_container_depth:
            raise ArchiveRejected("nested container depth budget exceeded")
        seen, regular, folded_files = set(), set(), set()
        with zipfile.ZipFile(source) as archive:
            members += len(archive.infolist())
            if members > config.max_members:
                raise ArchiveRejected("cumulative member count budget exceeded")
            for info in archive.infolist():
                name = safe_member(info.filename, virtual=True)

                key = unicodedata.normalize("NFC", name)
                mode = stat.S_IFMT(info.external_attr >> 16)
                if mode not in (0, stat.S_IFREG, stat.S_IFDIR):
                    raise ArchiveRejected("links or special members are not allowed")
                if key in seen or any('/'.join(key.split('/')[:i]) in regular for i in range(1, len(key.split('/')))):
                    raise ArchiveRejected("duplicate, case or file/directory collision")
                if not info.is_dir() and any(k.startswith(key + '/') for k in seen):
                    raise ArchiveRejected("file/directory collision")
                seen.add(key)
                if info.is_dir():
                    continue
                if key.casefold() in folded_files:
                    raise ArchiveRejected("case-colliding files")
                folded_files.add(key.casefold())
                regular.add(key)
                virtual = prefix + name.replace("%", "%25").replace("!", "%21")
                if info.file_size > config.max_unpacked_bytes - result.unpacked_bytes:
                    raise ArchiveRejected("cumulative decompressed byte budget exceeded")
                nested = name.lower().endswith((".zip", ".whl"))
                keep = interesting(name) or nested
                limit = config.max_archive_bytes if nested else config.max_file_bytes
                sha, size, buffer = hashlib.sha256(), 0, bytearray()
                with archive.open(info, pwd=b"infected" if info.flag_bits & 1 else None) as stream:
                    while block := stream.read(65536):
                        size += len(block); result.unpacked_bytes += len(block); sha.update(block)
                        if result.unpacked_bytes > config.max_unpacked_bytes:
                            raise ArchiveRejected("actual cumulative decompressed budget exceeded")
                        if keep and size <= limit:
                            buffer.extend(block)
                if size != info.file_size:
                    raise ArchiveRejected("member size mismatch")
                if nested:
                    result.containers.append({"path": virtual, "sha256": sha.hexdigest(), "bytes": size})
                    if size > limit:
                        raise ArchiveRejected("nested container byte budget exceeded")
                    try:
                        visit(io.BytesIO(buffer), virtual + "!/", depth + 1)
                    except ArchiveRejected:
                        raise
                    except (OSError, ValueError, RuntimeError, EOFError, zipfile.BadZipFile, NotImplementedError) as exc:
                        result.issues.append(issue("embedded_distribution", virtual,
                            f"Nested container could not be read ({type(exc).__name__}); contents not analyzed"))
                    continue
                result.paths.append(virtual)
                result.hashes[virtual] = {"sha256": sha.hexdigest(), "size": size}
                if keep and size <= limit:
                    result.files[virtual] = bytes(buffer)
                elif keep:
                    result.issues.append(issue("file_budget", virtual, "File exceeds analysis byte budget"))
                if name.lower().endswith((".tar.gz", ".tgz", ".7z")):
                    result.issues.append(issue("embedded_distribution", virtual, "Embedded distribution is outside source-tree analysis; not silently treated as analyzed"))
    try:
        visit(path)
    except (OSError, ValueError, RuntimeError, EOFError, zipfile.BadZipFile, NotImplementedError) as exc:
        result.rejected = True
        result.files.clear()
        result.issues.append(issue("archive_rejected", message=f"DataDog container rejected ({type(exc).__name__}): {str(exc)[:160]}"))
    result.paths.sort()
    
    result.issues.append(issue("original_distribution_unavailable", message="Source-tree container: original Wheel/sdist identity and RECORD integrity are not established"))
    return result

def tree_metadata(contents):
    from .metadata import normalize, tomllib
    identities, problems, installed_roots, source_roots = [], [], set(), set()
    build = {"backend": None, "backend_paths": [], "context_files": [], "dynamic": []}
    def parent(path):
        return path.rsplit("/", 1)[0] + "/" if "/" in path else ""
    for path, raw in sorted(contents.files.items()):
        if path.endswith(".dist-info/METADATA") or path.rsplit("/", 1)[-1] == "PKG-INFO":
            try:
                msg = BytesParser(policy=default).parsebytes(raw, headersonly=True)
                if len(msg.get_all("Name", [])) != 1 or len(msg.get_all("Version", [])) != 1:
                    raise ValueError("Missing or ambiguous identity")
                identities.append({"source": path, "name": normalize(str(msg["Name"])), "version": str(Version(str(msg["Version"])))})
                if path.endswith(".dist-info/METADATA"):
                    installed_roots.add(parent(path.rsplit("/", 1)[0]))
                elif ".egg-info/" not in path:
                    source_roots.add(parent(path))
            except (ValueError, TypeError):
                problems.append(issue("metadata_invalid", path, "Invalid identity in source-tree metadata"))
        if path.rsplit("/", 1)[-1] == "pyproject.toml":
            try:
                data = tomllib.loads(raw.decode("utf-8")); project = data.get("project", {}); bs = data.get("build-system", {})
                root = parent(path); source_roots.add(root)
                if project.get("name") and project.get("version") and "version" not in project.get("dynamic", []):
                    identities.append({"source": path, "name": normalize(project["name"]), "version": str(Version(project["version"]))})
                backend = bs.get("build-backend")
                if isinstance(backend, str):
                    module = backend.split(":", 1)[0].replace(".", "/")
                    for relative in bs.get("backend-path", []):
                        base = root if relative in (".", "") else root + safe_member(relative) + "/"
                        build["context_files"].extend(p for p in (base + module + ".py", base + module + "/__init__.py") if p in contents.files)
            except (ValueError, TypeError, AttributeError, UnicodeError):
                problems.append(issue("pyproject_invalid", path, "Cannot read declarative source-tree build metadata"))
    
    build["context_files"].extend(p for p in contents.paths if p.rsplit("/", 1)[-1] == "setup.py")
    build["context_files"] = sorted(set(build["context_files"]))
    unique = {(x["name"], x["version"]) for x in identities}
    if len(unique) == 1:
        name, version = next(iter(unique))
    elif not unique:
        
        layout = set()
        for path in contents.paths:
            for part in path.split("/")[:-1]:
                for pattern in (r"^(.+)-([0-9][0-9A-Za-z.!+_-]*)\.(?:dist-info|egg-info)$",
                                r"^(.+)-([0-9][0-9A-Za-z.!+_-]*)$"):
                    match = re.fullmatch(pattern, part)
                    if match:
                        try:
                            layout.add((normalize(match.group(1)), str(Version(match.group(2)))))
                        except (ValueError, TypeError):
                            pass
                        break
        if len(layout) == 1:
            name, version = next(iter(layout))
            identities.append({"source": "layout", "name": name, "version": version})
        else:
            name = version = None
            problems.append(issue("metadata_missing", message="Cannot assign one verified identity to source-tree container"))
    else:
        name = version = None
        problems.append(issue("tree_identity_ambiguous", message="Cannot assign one verified identity to source-tree container"))
    return {"name": name, "version": version, "identities": identities, "build": build,
            "installed_roots": sorted(installed_roots), "source_roots": sorted(source_roots),
            "original_integrity": "not_available", "nested_containers": contents.containers}, problems
