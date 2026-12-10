from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from queue import Queue
from threading import Event, Thread
import traceback

from .batch import run_batch
from .common import read_json
from .config import Config
from .project import run_project

@dataclass
class ScanRequest:
    mode: str
    source: str
    output: str
    artifacts: str = ""
    download: bool = False
    config_path: str = ""
    reference_path: str = ""
    workers: int = 2
    memory_budget_mb: int = 2048
    resume: bool = False
    use_cache: bool = True
    excludes: tuple = ()
    requirements: str = ""
    extras: tuple = ()
    environment_path: str = ""

    def validate(self):
        if self.mode not in ("single", "folder", "project"):
            raise ValueError("Невідомий режим сканування.")
        if not self.source.strip() or not self.output.strip():
            raise ValueError("Виберіть джерело та папку результатів.")
        source, output = Path(self.source).resolve(), Path(self.output).resolve()
        if self.mode == "single":
            if not source.is_file():
                raise ValueError("Виберіть файл пакета.")
        elif not source.is_dir():
            raise ValueError("Виберіть наявну папку.")
        protected = [source]
        if self.mode == "project" and self.artifacts:
            artifact_root = Path(self.artifacts).resolve()
            if not artifact_root.is_dir():
                raise ValueError("Папку локальних архівів не знайдено.")
            protected.append(artifact_root)
        for path in protected:
            if output == path or (path.is_dir() and output.is_relative_to(path)):
                raise ValueError("Збережіть результати поза папкою джерела та локальних архівів.")
        if output.exists() and not output.is_dir():
            raise ValueError("Шлях результатів має бути папкою.")
        if (output / "batch.json").exists() and not self.resume:
            raise ValueError("Тут уже є запуск. Виберіть нову папку або увімкніть відновлення в параметрах.")
        if self.resume and not (output / "batch.json").is_file():
            raise ValueError("Для відновлення виберіть папку попереднього запуску з batch.json.")
        if not 1 <= self.workers <= 16 or self.memory_budget_mb < 128:
            raise ValueError("Кількість процесів: 1–16; бюджет пам’яті: щонайменше 128 МБ.")
        config = Config.load(self.config_path or None)
        if self.memory_budget_mb < config.memory_mb:
            raise ValueError(f"Бюджет пам’яті має бути не менше {config.memory_mb} МБ на один процес.")
        reference = read_json(self.reference_path) if self.reference_path else None
        environment = read_json(self.environment_path) if self.environment_path else None
        if environment is not None and (not isinstance(environment, dict) or
                                        not all(isinstance(v, str) for v in environment.values())):
            raise ValueError("Середовище маркерів має бути JSON-об’єктом із текстовими значеннями.")
        return config, reference, environment

class ScanJob:
    def __init__(self, request):
        self.request = deepcopy(request)
        self.events = Queue()
        self.cancel_event = Event()
        self.thread = None

    def start(self):
        if self.thread is not None:
            raise RuntimeError("Job already started")
        prepared = self.request.validate()
        self.thread = Thread(target=self._run, args=(prepared,), name="packaudit-gui-scan", daemon=False)
        self.thread.start()

    def cancel(self):
        self.cancel_event.set()

    def _run(self, prepared):
        config, reference, environment = prepared
        request = self.request
        def progress(summary, row):
            self.events.put(("progress", (deepcopy(summary), deepcopy(row))))
        options = dict(config=config, reference=reference, workers=request.workers,
                       memory_budget_mb=request.memory_budget_mb, resume=request.resume,
                       use_cache=request.use_cache, cancel_event=self.cancel_event, progress=progress)
        try:
            if request.mode == "project":
                result = run_project(request.source, request.output, artifacts=request.artifacts or None,
                                     requirements=request.requirements or None, extras=request.extras,
                                     environment=environment, download=request.download, **options)
            else:
                result = run_batch([request.source], request.output,
                                   excludes=request.excludes if request.mode == "folder" else (), **options)
            self.events.put(("done", result))
        except Exception as exc:
            self.events.put(("error", {"message": str(exc), "traceback": traceback.format_exc()}))

def result_rows(report):
    
    rows = list(report["items"])
    for i, dependency in enumerate(report.get("extra", {}).get("dependencies", [])):
        if dependency["state"] == "unresolved":
            rows.append({"id": f"dependency-{i}", "path": dependency["requirement"],
                         "name": dependency.get("name"), "version": dependency.get("version"),
                         "state": "unresolved", "reason": dependency.get("reason"), "complete": False})
    return rows
