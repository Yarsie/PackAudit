from dataclasses import dataclass, field
import re
import hashlib
import stat
import tarfile
import unicodedata
import zipfile
from .common import issue

class ArchiveRejected(ValueError):
    pass

@dataclass
class Contents:
    files: dict = field(default_factory=dict)
    hashes: dict = field(default_factory=dict)
    paths: list = field(default_factory=list)
    issues: list = field(default_factory=list)
    rejected: bool = False
    unpacked_bytes: int = 0
    format: str = "unknown"
    containers: list = field(default_factory=list)

RESERVED = re.compile(r"^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)", re.I)

def safe_member(name, *, virtual=False):
    if not isinstance(name, str) or not name or len(name) > 1024:
        raise ArchiveRejected("invalid or overlong path")
    if "\\" in name or ":" in name or name.startswith("/") or any(ord(c) < 32 or ord(c) == 127 for c in name):
        raise ArchiveRejected("absolute, alternate-stream or ambiguous path")
    parts = name.rstrip("/").split("/")
    if any(p in ("", ".", "..") or not virtual and (p[-1:] in (" ", ".") or RESERVED.match(p)) for p in parts):
        raise ArchiveRejected("unsafe path component")
    return "/".join(parts)

def interesting(path):
    return path.endswith((".py", ".pth")) or path.rsplit("/", 1)[-1] in ("METADATA", "PKG-INFO", "pyproject.toml", "WHEEL", "RECORD")

def read_archive(path, config):
    if str(path).lower().endswith(".zip"):
        from .datadog import read_datadog
        return read_datadog(path, config)
    result = Contents()
    seen, files_seen = {}, set()
    count = 0
    def register(name, isdir):
        nonlocal count
        count += 1
        if count > config.max_members:
            raise ArchiveRejected("member count budget exceeded")
        name = safe_member(name)
        key = unicodedata.normalize("NFC", name).casefold()
        if key in seen:
            raise ArchiveRejected("duplicate or case-insensitive path collision")
        parents = key.split("/")
        if any("/".join(parents[:i]) in files_seen for i in range(1, len(parents))):
            raise ArchiveRejected("file/directory collision")
        if not isdir and any(k.startswith(key + "/") for k in seen):
            raise ArchiveRejected("file/directory collision")
        seen[key] = isdir
        if not isdir:
            files_seen.add(key)
            result.paths.append(name)
        return name

    def consume(name, stream, declared):
        if declared > config.max_unpacked_bytes - result.unpacked_bytes:
            raise ArchiveRejected("declared unpacked byte budget exceeded")
        keep = interesting(name)
        buffer = bytearray()
        size = 0
        sha = hashlib.sha256()
        for block in iter(lambda: stream.read(65536), b""):
            size += len(block)
            sha.update(block)
            result.unpacked_bytes += len(block)
            if result.unpacked_bytes > config.max_unpacked_bytes:
                raise ArchiveRejected("actual unpacked byte budget exceeded")
            if keep and size <= config.max_file_bytes:
                buffer.extend(block)
        if size != declared:
            raise ArchiveRejected("member length mismatch")
        result.hashes[name] = {"sha256": sha.hexdigest(), "size": size}
        if keep and size > config.max_file_bytes:
            result.issues.append(issue("file_budget", name, "File exceeds analysis byte budget"))
        elif keep:
            result.files[name] = bytes(buffer)

    try:
        if str(path).endswith(".whl"):
            result.format = "wheel"
            with zipfile.ZipFile(path) as archive:
                if len(archive.infolist()) > config.max_members:
                    raise ArchiveRejected("member count budget exceeded")
                for info in archive.infolist():
                    mode = info.external_attr >> 16
                    kind = stat.S_IFMT(mode)
                    if kind not in (0, stat.S_IFREG, stat.S_IFDIR) or info.flag_bits & 1:
                        raise ArchiveRejected("links, special or encrypted members are not allowed")
                    name = register(info.filename, info.is_dir())
                    if not info.is_dir():
                        with archive.open(info) as stream:
                            consume(name, stream, info.file_size)
        elif str(path).endswith(".tar.gz"):
            result.format = "sdist"
            
            with tarfile.open(path, "r|gz") as archive:
                for info in archive:
                    if not (info.isfile() or info.isdir()) or info.sparse is not None:
                        raise ArchiveRejected("links, sparse and special members are not allowed")
                    name = register(info.name, info.isdir())
                    if info.isfile():
                        with archive.extractfile(info) as stream:
                            consume(name, stream, info.size)
        else:
            raise ArchiveRejected("supported inputs: .whl and .tar.gz")
    except (ArchiveRejected, OSError, ValueError, EOFError, tarfile.TarError, zipfile.BadZipFile, RuntimeError) as exc:
        result.rejected = True
        result.files.clear()
        result.issues.append(issue("archive_rejected", message=str(exc)[:200]))
    result.paths.sort()
    return result
