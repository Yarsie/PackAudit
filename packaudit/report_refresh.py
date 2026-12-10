from copy import deepcopy
from pathlib import Path
import shutil

from .batch import summarize
from .batch_reports import export_batch
from .common import read_json, write_json
from .explanation import compact_assessment, POLICY_VERSION
from .reports import validate_report

def load_run(path):
    path = Path(path).resolve()
    report = read_json(path, limit=64 * 1024 * 1024)
    if report.get("kind") != "batch" or report.get("state") not in ("finished", "cancelled"):
        raise ValueError("Виберіть batch.json завершеного або скасованого запуску.")
    for row in report["items"]:
        if row.get("report"):
            detail = (path.parent / row["report"]).resolve()
            if not detail.is_relative_to(path.parent):
                raise ValueError("Шлях індивідуального звіту виходить за межі запуску.")
            value = read_json(detail, limit=64 * 1024 * 1024)
            validate_report(value)
            row["assessment"] = compact_assessment(value)
    report["summary"] = summarize(report["items"], report.get("extra"))
    return report

def refresh_run(source, destination):
    source, destination = Path(source).resolve(), Path(destination).resolve()
    source_file = source / "batch.json" if source.is_dir() else source
    if destination == source_file.parent or destination.is_relative_to(source_file.parent):
        raise ValueError("Виберіть нову папку поза оригінальним запуском.")
    if destination.exists():
        raise ValueError("Папка нового звіту вже існує; виберіть іншу.")
    report = deepcopy(load_run(source_file))
    
    copies = []
    for row in report["items"]:
        for key in ("report", "sarif"):
            if row.get(key):
                original = (source_file.parent / row[key]).resolve()
                target = (destination / row[key]).resolve()
                if not original.is_relative_to(source_file.parent) or not target.is_relative_to(destination):
                    raise ValueError("Шлях звіту виходить за межі папки запуску.")
                if not original.is_file():
                    raise ValueError("Файл звіту відсутній: " + str(original))
                copies.append((original, target))
    destination.mkdir(parents=True)
    for original, target in copies:
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(original, target)
    report["presentation"] = {"policy_version": POLICY_VERSION, "original_run": str(source_file),
                              "rescanned": False, "note": "Original numeric decisions and artifact JSON/SARIF preserved; explanations regenerated."}
    write_json(destination / "batch.json", report)
    export_batch(report, destination)
    return report
