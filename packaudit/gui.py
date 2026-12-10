from datetime import datetime
import os
from pathlib import Path
from queue import Empty
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import webbrowser

from . import __version__
from .batch_reports import LABELS
from .common import read_json
from .gui_service import ScanJob, ScanRequest, result_rows
from .explanation import LEVELS, ORDER, compact_assessment, detail_text, reason_text

BG = "#f5f6f8"
INK = "#202832"
MUTED = "#697684"
ACCENT = "#25766c"
MODES = {
    "single": ("Окремий пакет", "Виберіть один Wheel, sdist або ZIP для статичного аналізу.", "Файл пакета"),
    "folder": ("Папка пакетів", "Знайдемо архіви у вибраній папці та всіх її підпапках.", "Папка з пакетами"),
    "project": ("Залежності проєкту", "Явно зафіксовані версії у requirements.txt або pyproject.toml. Транзитивні залежності автоматично не розв’язуються.", "Папка проєкту"),
}
STATUS = {**LABELS, "unresolved": "Залежність не перевірена"}
FILTERS = {"Усі результати": None, "Високий ризик": "high", "Підозрілі ознаки": "suspicious",
           "Небезпечного зв’язку не встановлено": "signals", "Суттєвих ознак не виявлено": "no_signals",
           "Недостатньо даних": "unknown", "Неповний аналіз": "partial",
           "Помилки та пропуски": "other"}

def new_output():
    return str(Path.cwd() / "runs" / ("gui_" + datetime.now().strftime("%Y%m%d_%H%M%S_%f")))

def row_status(row):
    return row.get("status", row["state"])

class PackAuditApp:
    def __init__(self, root):
        self.root = root
        root.title("PackAudit — статичний аудит пакетів")
        root.geometry("1200x850")
        root.minsize(1050, 760)
        root.configure(bg=BG)
        self.mode = "single"
        self.sources = {mode: "" for mode in MODES}
        self.source = tk.StringVar()
        self.output = tk.StringVar(value=new_output())
        self.artifacts = tk.StringVar()
        self.download = tk.BooleanVar(value=False)
        self.search = tk.StringVar()
        self.filter = tk.StringVar(value="Усі результати")
        self.status = tk.StringVar(value="Готово до сканування")
        self.metrics = [tk.StringVar(value="—") for _ in range(5)]
        self.settings = dict(config_path="", reference_path="", workers=2, memory_budget_mb=2048,
                             resume=False, use_cache=True, excludes=(), requirements="", extras=(), environment_path="")
        self.job = None
        self.rows = {}
        self.result = None
        self.report_output = None
        self.closing = False
        self.last_output = None
        self._styles()
        self._layout()
        self._set_mode("single")
        self.search.trace_add("write", lambda *_: self._refresh_rows())
        root.protocol("WM_DELETE_WINDOW", self._close)
        root.after(100, self._poll)

    def _styles(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(".", font=("Segoe UI", 10), background=BG, foreground=INK)
        style.configure("TFrame", background=BG)
        style.configure("Card.TFrame", background="white")
        style.configure("TLabel", background=BG)
        style.configure("Muted.TLabel", foreground=MUTED)
        style.configure("Title.TLabel", font=("Segoe UI", 23, "bold"))
        style.configure("Card.TLabel", background="white")
        style.configure("Number.TLabel", background="white", font=("Segoe UI", 24, "bold"))
        style.configure("TButton", padding=(12, 8), borderwidth=0, background="#e9edf0")
        style.map("TButton", background=[("active", "#dce4e7")])
        style.configure("Primary.TButton", background=ACCENT, foreground="white", font=("Segoe UI", 10, "bold"))
        style.map("Primary.TButton", background=[("disabled", "#bcc9c6"), ("active", "#1d625a")], foreground=[("disabled", "#ffffff")])
        style.configure("TEntry", fieldbackground="white", padding=7, bordercolor="#dce1e6", lightcolor="#dce1e6", darkcolor="#dce1e6")
        style.configure("TCombobox", padding=6, fieldbackground="white")
        style.configure("Treeview", background="white", fieldbackground="white", rowheight=35, borderwidth=0, font=("Segoe UI", 10))
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"), background="#edf1f4", padding=8, relief="flat")
        style.map("Treeview", background=[("selected", "#dceee9")], foreground=[("selected", INK)])
        style.configure("Horizontal.TProgressbar", background=ACCENT, troughcolor="#e4e9eb", borderwidth=0, thickness=4)

    def _layout(self):
        sidebar = tk.Frame(self.root, bg="#182b2a", width=210)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)
        tk.Label(sidebar, text="◈  PackAudit", bg="#182b2a", fg="white", font=("Segoe UI", 21, "bold")).pack(anchor="w", padx=22, pady=(28, 4))
        tk.Label(sidebar, text="СТАТИЧНИЙ АУДИТ", bg="#182b2a", fg="#9bb5b1", font=("Segoe UI", 8)).pack(anchor="w", padx=24)
        tk.Label(sidebar, text="РЕЖИМ СКАНУВАННЯ", bg="#182b2a", fg="#9bb5b1", font=("Segoe UI", 8)).pack(anchor="w", padx=24, pady=(43, 12))
        self.mode_buttons = {}
        for i, (mode, (title, _, _)) in enumerate(MODES.items(), 1):
            button = tk.Button(sidebar, text=f"0{i}   {title}", command=lambda m=mode: self._set_mode(m),
                               anchor="w", bg="#182b2a", fg="#d3e0dd", activebackground="#304c47",
                               activeforeground="white", relief="flat", bd=0, padx=14, pady=14,
                               font=("Segoe UI", 10), cursor="hand2", disabledforeground="#6c8580")
            button.pack(fill="x", padx=10, pady=3)
            self.mode_buttons[mode] = button
        tk.Label(sidebar, text=f"Версія {__version__}\nЛокальний аналіз\nБез запуску коду пакетів", justify="left", bg="#182b2a", fg="#9bb5b1", font=("Segoe UI", 9)).pack(side="bottom", anchor="w", padx=24, pady=26)
        main = ttk.Frame(self.root, padding=(27, 24, 27, 16))
        main.pack(side="left", fill="both", expand=True)
        heading = ttk.Frame(main)
        heading.pack(fill="x")
        self.title = ttk.Label(heading, style="Title.TLabel")
        self.title.pack(side="left")
        self.settings_button = ttk.Button(heading, text="Параметри", command=self._settings)
        self.settings_button.pack(side="right", pady=5)
        self.load_button = ttk.Button(heading, text="Відкрити запуск…", command=self._load_run)
        self.load_button.pack(side="right", padx=6, pady=5)
        self.subtitle = ttk.Label(main, style="Muted.TLabel", wraplength=820)
        self.subtitle.pack(fill="x", pady=(5, 20))
        self.inputs = ttk.Frame(main)
        self.inputs.pack(fill="x")
        self.inputs.columnconfigure(0, weight=1)
        self.source_label = ttk.Label(self.inputs)
        self.source_label.grid(row=0, column=0, sticky="w", pady=(0, 5))
        self.source_entry = ttk.Entry(self.inputs, textvariable=self.source)
        self.source_entry.grid(row=1, column=0, sticky="ew")
        self.source_button = ttk.Button(self.inputs, text="Вибрати…", command=self._browse_source)
        self.source_button.grid(row=1, column=1, padx=(8, 0))
        self.project_inputs = ttk.Frame(self.inputs)
        self.project_inputs.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(10, 0))
        self.project_inputs.columnconfigure(0, weight=1)
        ttk.Label(self.project_inputs, text="Локальні архіви залежностей (необов’язково)").grid(row=0, column=0, sticky="w", pady=(0, 5))
        self.artifacts_entry = ttk.Entry(self.project_inputs, textvariable=self.artifacts)
        self.artifacts_entry.grid(row=1, column=0, sticky="ew")
        self.artifacts_button = ttk.Button(self.project_inputs, text="Вибрати…", command=lambda: self._directory(self.artifacts))
        self.artifacts_button.grid(row=1, column=1, padx=(8, 0))
        self.download_check = ttk.Checkbutton(self.project_inputs, text="Дозволити завантаження відсутніх архівів із PyPI", variable=self.download)
        self.download_check.grid(row=2, column=0, columnspan=2, sticky="w", pady=(8, 0))
        ttk.Label(self.inputs, text="Папка результатів запуску").grid(row=3, column=0, sticky="w", pady=(12, 5))
        self.output_entry = ttk.Entry(self.inputs, textvariable=self.output)
        self.output_entry.grid(row=4, column=0, sticky="ew")
        self.output_button = ttk.Button(self.inputs, text="Вибрати…", command=lambda: self._directory(self.output))
        self.output_button.grid(row=4, column=1, padx=(8, 0))
        actions = ttk.Frame(main)
        actions.pack(fill="x", pady=(14, 12))
        self.start_button = ttk.Button(actions, text="Почати сканування", style="Primary.TButton", command=self._start)
        self.start_button.pack(side="left")
        self.cancel_button = ttk.Button(actions, text="Зупинити", command=self._cancel, state="disabled")
        self.cancel_button.pack(side="left", padx=8)
        self.html_button = ttk.Button(actions, text="Відкрити звіт ↗", command=self._open_summary, state="disabled")
        self.html_button.pack(side="right")
        self.progress = ttk.Progressbar(main, mode="determinate")
        self.progress.pack(fill="x")
        ttk.Label(main, textvariable=self.status, style="Muted.TLabel", wraplength=820).pack(fill="x", pady=(7, 12))
        cards = ttk.Frame(main)
        cards.pack(fill="x", pady=(0, 12))
        for i, label in enumerate(("Звітів аналізу", "Високий ризик", "Підозрілі ознаки", "Без встановленої загрози", "Невизначено / пропущено")):
            cards.columnconfigure(i, weight=1, uniform="card")
            card = ttk.Frame(cards, style="Card.TFrame", padding=(14, 9))
            card.grid(row=0, column=i, sticky="ew", padx=(0 if i == 0 else 8, 0))
            ttk.Label(card, textvariable=self.metrics[i], style="Number.TLabel").pack(anchor="w")
            ttk.Label(card, text=label, style="Card.TLabel", font=("Segoe UI", 9)).pack(anchor="w")
        filters = ttk.Frame(main)
        filters.pack(fill="x", pady=(0, 8))
        ttk.Label(filters, text="Результати", font=("Segoe UI", 12, "bold")).pack(side="left")
        self.filter_box = ttk.Combobox(filters, textvariable=self.filter, values=list(FILTERS), state="readonly", width=24)
        self.filter_box.pack(side="right")
        self.filter_box.bind("<<ComboboxSelected>>", lambda _: self._refresh_rows())
        ttk.Entry(filters, textvariable=self.search, width=20).pack(side="right", padx=8)
        ttk.Label(filters, text="Пошук", style="Muted.TLabel").pack(side="right")
        panes = ttk.Panedwindow(main, orient="vertical")
        table = ttk.Frame(panes)
        table.columnconfigure(0, weight=1)
        table.rowconfigure(0, weight=1)
        self.tree = ttk.Treeview(table, columns=("name", "status", "reason", "score", "coverage"), show="headings", selectmode="browse", height=5)
        for key, label, width in (("name", "Пакет / архів", 200), ("status", "Оцінка небезпеки", 200), ("reason", "Основна причина", 270), ("score", "Індекс / 10", 85), ("coverage", "Покриття", 90)):
            self.tree.heading(key, text=label)
            self.tree.column(key, width=width, minwidth=70, stretch=key in ("name", "status"))
        self.tree.grid(row=0, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(table, orient="vertical", command=self.tree.yview)
        scroll.grid(row=0, column=1, sticky="ns")
        horizontal = ttk.Scrollbar(table, orient="horizontal", command=self.tree.xview)
        horizontal.grid(row=1, column=0, sticky="ew")
        self.tree.configure(yscrollcommand=scroll.set, xscrollcommand=horizontal.set)
        for tag, color in (("high", "#b32632"), ("suspicious", "#9a5a16"), ("signals", "#536574"), ("no_signals", "#25766c"), ("unknown", "#7b688c"), ("error", "#ad3f42")):
            self.tree.tag_configure(tag, foreground=color)
        self.tree.bind("<<TreeviewSelect>>", self._details)
        self.tree.bind("<Double-1>", lambda _: self._open_artifact())
        panes.add(table, weight=3)
        detail_frame = ttk.Frame(panes, padding=(0, 10, 0, 0))
        detail_head = ttk.Frame(detail_frame)
        detail_head.pack(fill="x", pady=(0, 6))
        ttk.Label(detail_head, text="Обґрунтування", font=("Segoe UI", 10, "bold")).pack(side="left")
        self.artifact_report_button = ttk.Button(detail_head, text="Звіт пакета ↗", command=self._open_artifact, state="disabled")
        self.artifact_report_button.pack(side="right")
        self.detail = tk.Text(detail_frame, height=4, wrap="word", bg="white", fg=INK, relief="flat", padx=12, pady=9, font=("Segoe UI", 10), state="disabled")
        detail_scroll = ttk.Scrollbar(detail_frame, command=self.detail.yview)
        detail_scroll.pack(side="right", fill="y")
        self.detail.pack(fill="both", expand=True)
        self.detail.configure(yscrollcommand=detail_scroll.set)
        panes.add(detail_frame, weight=2)
        self._detail_text("Виберіть результат, щоб переглянути оцінку, події та обмеження аналізу.")
        footer = ttk.Frame(main)
        footer.pack(side="bottom", fill="x", pady=(10, 0))
        ttk.Label(footer, text="Небезпека й покриття оцінюються окремо. Індекс — не ймовірність шкідливості.", style="Muted.TLabel", font=("Segoe UI", 8)).pack(side="left")
        self.folder_button = ttk.Button(footer, text="Файли звіту ↗", command=self._open_folder, state="disabled")
        self.folder_button.pack(side="right")
        panes.pack(fill="both", expand=True)
        self.lockable = [self.source_entry, self.source_button, self.output_entry, self.output_button,
                         self.artifacts_entry, self.artifacts_button, self.download_check, self.settings_button, self.start_button, self.load_button]

    def _set_mode(self, mode):
        if self.job:
            return
        self.sources[self.mode] = self.source.get()
        self.mode = mode
        self.source.set(self.sources[mode])
        title, subtitle, label = MODES[mode]
        self.title.configure(text=title)
        reference_hint = "Схожість назв: еталонний список задано." if self.settings["reference_path"] else "Схожість назв: не перевіряється — задайте еталон у параметрах."
        self.subtitle.configure(text=subtitle + "\n" + reference_hint)
        self.source_label.configure(text=label)
        if mode == "project":
            self.project_inputs.grid()
        else:
            self.project_inputs.grid_remove()
        for key, button in self.mode_buttons.items():
            button.configure(bg="#304c47" if key == mode else "#182b2a", fg="white" if key == mode else "#d3e0dd")

    def _directory(self, variable):
        value = filedialog.askdirectory(parent=self.root, title="Виберіть папку", mustexist=True)
        if value:
            variable.set(value)

    def _browse_source(self):
        if self.mode == "single":
            value = filedialog.askopenfilename(parent=self.root, title="Виберіть пакет", filetypes=[("Архіви пакетів", "*.whl *.tar.gz *.zip"), ("Усі файли", "*.*")])
            if value:
                self.source.set(value)
        else:
            self._directory(self.source)

    def _settings(self):
        dialog = tk.Toplevel(self.root)
        dialog.title("Параметри сканування")
        dialog.transient(self.root)
        dialog.resizable(False, False)
        body = ttk.Frame(dialog, padding=24)
        body.pack(fill="both", expand=True)
        fields = [("workers", "Паралельні процеси (1–16)"), ("memory_budget_mb", "Загальний бюджет пам’яті, МБ"),
                  ("config_path", "Конфігурація аналізу, JSON"), ("reference_path", "Еталонні назви пакетів, JSON"),
                  ("excludes", "Виключення для папки (по одному glob у рядку)"),
                  ("requirements", "Файл вимог відносно проєкту (автоматично, якщо порожньо)"),
                  ("extras", "Додаткові групи проєкту (через кому)"),
                  ("environment_path", "Середовище маркерів проєкту, JSON")]
        variables = {}
        for index, (key, label) in enumerate(fields):
            ttk.Label(body, text=label).grid(row=index * 2, column=0, columnspan=2, sticky="w", pady=(8, 4))
            value = self.settings[key]
            if key == "excludes":
                variable = tk.Text(body, height=3, width=62, font=("Segoe UI", 10), relief="solid", bd=1)
                variable.insert("1.0", "\n".join(value))
                variable.grid(row=index * 2 + 1, column=0, columnspan=2, sticky="ew")
            else:
                variable = tk.StringVar(value=", ".join(value) if isinstance(value, tuple) else str(value))
                ttk.Entry(body, textvariable=variable, width=62).grid(row=index * 2 + 1, column=0, sticky="ew")
                if key.endswith("_path"):
                    def choose(v=variable):
                        path = filedialog.askopenfilename(parent=dialog, filetypes=[("JSON", "*.json")])
                        if path:
                            v.set(path)
                    ttk.Button(body, text="…", width=3, command=choose).grid(row=index * 2 + 1, column=1, padx=(6, 0))
            variables[key] = variable
        resume = tk.BooleanVar(value=self.settings["resume"])
        cache = tk.BooleanVar(value=self.settings["use_cache"])
        ttk.Checkbutton(body, text="Відновити запуск у вказаній папці результатів", variable=resume).grid(row=16, column=0, columnspan=2, sticky="w", pady=(14, 5))
        ttk.Checkbutton(body, text="Використовувати перевірений кеш запуску", variable=cache).grid(row=17, column=0, columnspan=2, sticky="w")
        def save():
            try:
                values = {k: (v.get("1.0", "end").strip() if k == "excludes" else v.get().strip()) for k, v in variables.items()}
                for key in ("workers", "memory_budget_mb"):
                    values[key] = int(values[key])
                if not 1 <= values["workers"] <= 16 or values["memory_budget_mb"] < 128:
                    raise ValueError("Процеси: 1–16; пам’ять: від 128 МБ.")
                values["excludes"] = tuple(line.strip() for line in values["excludes"].splitlines() if line.strip())
                values["extras"] = tuple(v.strip() for v in values["extras"].split(",") if v.strip())
                self.settings.update(values, resume=resume.get(), use_cache=cache.get())
                self._set_mode(self.mode)
                dialog.destroy()
            except ValueError as exc:
                messagebox.showerror("Перевірте параметри", str(exc), parent=dialog)
        ttk.Button(body, text="Зберегти", style="Primary.TButton", command=save).grid(row=18, column=0, columnspan=2, sticky="e", pady=(16, 0))
        dialog.grab_set()

    def _load_run(self):
        if self.job:
            return
        path = filedialog.askopenfilename(parent=self.root, title="Виберіть batch.json попереднього запуску", filetypes=[("Зведений звіт", "batch.json")])
        if not path:
            return
        try:
            from .report_refresh import load_run
            result = load_run(path)
            self.result = result
            self.report_output = Path(path).resolve().parent
            self.rows = {r["id"]: r for r in result_rows(result)}
            self.search.set("")
            self.filter.set("Усі результати")
            self._refresh_rows()
            self._summary(result["summary"], final=result["state"])
            self.html_button.configure(state="normal")
            self.folder_button.configure(state="normal")
            self._detail_text("Завантажено попередні результати. Пояснення в інтерфейсі оновлені без повторного сканування. HTML старого запуску залишається у початковому вигляді; для нового HTML використайте команду packaudit report.")
        except Exception as exc:
            messagebox.showerror("Не вдалося відкрити запуск", str(exc), parent=self.root)

    def _busy(self, busy):
        for control in self.lockable:
            control.configure(state="disabled" if busy else "normal")
        for button in self.mode_buttons.values():
            button.configure(state="disabled" if busy else "normal")
        self.cancel_button.configure(state="normal" if busy else "disabled")

    def _start(self):
        if self.job:
            return
        if self.output.get() == self.last_output and not self.settings["resume"]:
            self.output.set(new_output())
        request = ScanRequest(self.mode, self.source.get().strip(), self.output.get().strip(),
                              artifacts=self.artifacts.get().strip(), download=self.download.get(), **self.settings)
        job = ScanJob(request)
        try:
            job.start()
        except (OSError, ValueError, TypeError) as exc:
            messagebox.showerror("Не вдалося почати", str(exc), parent=self.root)
            return
        self.job = job
        self.rows.clear()
        self.result = None
        self.report_output = Path(request.output).resolve()
        self.last_output = self.output.get()
        self._refresh_rows()
        self._detail_text("Сканування триває. Результати з’являтимуться поступово.")
        for metric in self.metrics:
            metric.set("—")
        for button in (self.html_button, self.folder_button, self.artifact_report_button):
            button.configure(state="disabled")
        self._busy(True)
        self.status.set("Підготовка: пошук архівів і зіставлення залежностей…")
        self.progress.configure(mode="indeterminate")
        self.progress.start(15)

    def _cancel(self):
        if self.job:
            self.job.cancel()
            self.cancel_button.configure(state="disabled")
            self.status.set("Зупинка… Зберігаємо отримані результати. Поточний мережевий запит може потребувати часу.")

    def _poll(self):
        if self.job:
            for _ in range(150):
                try:
                    kind, payload = self.job.events.get_nowait()
                except Empty:
                    break
                if kind == "progress":
                    summary, row = payload
                    self.rows[row["id"]] = row
                    self._insert_row(row)
                    self._summary(summary)
                else:
                    self.progress.stop()
                    self.progress.configure(mode="determinate")
                    self.job = None
                    self._busy(False)
                    if kind == "done":
                        self.result = payload
                        self.rows = {r["id"]: r for r in result_rows(payload)}
                        self._refresh_rows()
                        self._summary(payload["summary"], final=payload["state"])
                        self.html_button.configure(state="normal")
                        self.folder_button.configure(state="normal")
                        self._detail_text("Виберіть рядок для пояснення. Повні події, обмеження та залежності наведено у звіті.")
                    else:
                        self.status.set("Сканування завершилося з помилкою. Перевірте джерело й параметри.")
                        self._detail_text(payload["message"] + "\n\n" + payload["traceback"])
                        if not self.closing:
                            messagebox.showerror("Помилка сканування", payload["message"], parent=self.root)
                    if self.closing:
                        self.root.destroy()
                        return
                    break
        self.root.after(100, self._poll)

    def _summary(self, summary, final=None):
        states = summary["states"]
        incomplete = sum(1 for row in self.rows.values() if row["state"] != "pending" and
                         (row["state"] != "done" or row.get("assessment", {}).get("level") == "unknown"))
        levels = summary.get("risk_levels", {})
        for variable, value in zip(self.metrics, (states["done"], levels.get("high", 0), levels.get("suspicious", 0), levels.get("signals", 0) + levels.get("no_signals", 0), incomplete)):
            variable.set(str(value))
        processed = states["done"] + states["error"]
        self.progress.stop()
        self.progress.configure(mode="determinate", maximum=max(1, summary["found_archives"]), value=processed)
        prefix = "Скасовано" if final == "cancelled" else "Завершено" if final else "Сканування"
        suffix = f" · Не перевірено залежностей: {summary['unresolved_dependencies']}" if summary["unresolved_dependencies"] else ""
        if states["cancelled"]:
            suffix += f" · Скасовано: {states['cancelled']}"
        if not self.job or not self.job.cancel_event.is_set():
            self.status.set(f"{prefix} · Звітів: {states['done']} із {summary['found_archives']} архівів · Помилок: {states['error']}{suffix}")

    def _matches(self, row):
        query = self.search.get().strip().casefold()
        if query and query not in f"{row.get('name', '')} {row.get('version', '')} {row['path']}".casefold():
            return False
        selected = FILTERS[self.filter.get()]
        level = row.get("assessment", {}).get("level")
        return (selected is None or level == selected or
                (selected == "partial" and row["state"] == "done" and not row.get("complete")) or
                (selected == "other" and row["state"] != "done"))

    def _insert_row(self, row):
        key = row["id"]
        if not self._matches(row):
            if self.tree.exists(key):
                self.tree.delete(key)
            return
        name = f"{row['name']}  {row.get('version') or ''}" if row.get("name") else Path(row["path"]).name
        assessment = row.get("assessment", {})
        score = "—" if row.get("score") is None or not assessment.get("score_available", True) else f"{row['score']:.2f}"
        complete = "Повний" if row.get("complete") else "Неповний" if row["state"] == "done" else "—"
        status = assessment.get("level", row_status(row))
        values = (name, LEVELS.get(status, STATUS.get(status, status)), assessment.get("headline", reason_text(row.get("reason"))), score, complete)
        if self.tree.exists(key):
            self.tree.item(key, values=values, tags=(status,))
        else:
            self.tree.insert("", "end", iid=key, values=values, tags=(status,))

    def _refresh_rows(self):
        selected = self.tree.selection()
        children = self.tree.get_children()
        if children:
            self.tree.delete(*children)
        for row in sorted(self.rows.values(), key=lambda r: (ORDER.get(r.get("assessment", {}).get("level"), 9), -(r.get("score") or 0), r["path"])):
            self._insert_row(row)
        if selected and self.tree.exists(selected[0]):
            self.tree.selection_set(selected[0])
        else:
            self.artifact_report_button.configure(state="disabled")

    def _detail_text(self, text):
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", text)
        self.detail.configure(state="disabled")

    def _selected(self):
        selection = self.tree.selection()
        return self.rows.get(selection[0]) if selection else None

    def _details(self, _=None):
        row = self._selected()
        self.artifact_report_button.configure(state="disabled")
        if not row:
            return
        lines = [row["path"], STATUS.get(row_status(row), row_status(row))]
        if row.get("reason"):
            lines.append("Причина: " + reason_text(row["reason"]))
        if row.get("report") and self.report_output:
            try:
                path = self._report_path(row["report"])
                report = read_json(path, limit=64 * 1024 * 1024)
                lines = [row["path"], "", detail_text(report)]
                if path.with_suffix(".html").is_file():
                    self.artifact_report_button.configure(state="normal")
            except (OSError, ValueError, KeyError, TypeError) as exc:
                lines.append("Не вдалося прочитати звіт: " + str(exc))
        self._detail_text("\n".join(lines))

    def _report_path(self, relative):
        path = (self.report_output / relative).resolve()
        if not path.is_relative_to(self.report_output):
            raise ValueError("Шлях звіту виходить за межі папки результатів.")
        return path

    def _open(self, path):
        try:
            if not path.exists():
                raise ValueError("Звіт ще не створено або файл переміщено.")
            if os.name == "nt":
                os.startfile(str(path))
            else:
                webbrowser.open(path.as_uri())
        except (OSError, ValueError) as exc:
            messagebox.showerror("Не вдалося відкрити", str(exc), parent=self.root)

    def _open_summary(self):
        if self.report_output:
            self._open(self.report_output / "summary.html")

    def _open_folder(self):
        if self.report_output:
            self._open(self.report_output)

    def _open_artifact(self):
        row = self._selected()
        if row and row.get("report"):
            self._open(self._report_path(row["report"]).with_suffix(".html"))

    def _close(self):
        if self.job:
            self.closing = True
            self._cancel()
            self.status.set("Завершуємо поточне сканування та зберігаємо результати перед закриттям…")
        else:
            self.root.destroy()

def main():
    root = tk.Tk()
    PackAuditApp(root)
    root.mainloop()
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
