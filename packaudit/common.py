import hashlib
import json
import os
from pathlib import Path
import tempfile
import time

def canonical_bytes(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode()

def digest(value):
    return hashlib.sha256(canonical_bytes(value)).hexdigest()

def file_hash(path, limit=None):
    sha = hashlib.sha256()
    size = 0
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(65536), b""):
            size += len(block)
            if limit is not None and size > limit:
                raise ValueError("archive byte budget exceeded")
            sha.update(block)
    return sha.hexdigest(), size

def read_json(path, limit=10 * 1024 * 1024):
    with open(path, "rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("JSON byte budget exceeded")
    return json.loads(data)

def write_json(path, value):
    
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".packaudit-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(value, stream, ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False)
            stream.write("\n")
        for attempt in range(7):
            try:
                os.replace(temp, path)
                break
            except PermissionError:
                if os.name != "nt" or attempt == 6:
                    raise
                time.sleep(.05 * 2 ** attempt)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)

def issue(code, path="", message="", line=0):
    return {"code": code, "path": path, "line": line, "message": message}
