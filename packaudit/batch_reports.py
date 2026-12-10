import csv
import json
from collections import Counter
from html import escape
from pathlib import Path
from .common import read_json
from .explanation import assess, compact_assessment, LEVELS, ORDER, FEATURES, CONTEXT, issue_text, reason_text

LABELS = {"needs_review": "Потребує перевірки", "no_findings_above_threshold": "Без спрацьовувань вище порога",
          "incomplete": "Неповний аналіз", "error": "Помилка", "unreadable": "Недоступно",
          "skipped": "Пропущено", "unsupported": "Непідтримуваний формат", "cancelled": "Скасовано", "pending": "Очікує"}
EXPLANATIONS = {"secret_to_network": "Позначене значення з джерела секретів передається мережевому приймачу.",
    "system_to_network": "Відомості про систему передаються у мережевий виклик.",
    "decoded_to_exec": "Результат декодування передається операції виконання коду або команди.",
    "network_to_exec": "Дані, отримані з мережі, передаються операції виконання.",
    "file_to_exec": "Вміст локального файлу передається операції виконання коду або команди.",
    "secret_access": "Доступ до потенційно чутливого джерела.", "network": "Мережева операція.",
    "execution": "Операція виконання коду або системної команди.", "indirection": "Декодування, компіляція або непрямий виклик."}

def esc(value):
    return escape(str(value if value is not None else "—"), quote=True)

def page(title, body):
    return f'''<!doctype html><html lang="uk"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; base-uri 'none'; form-action 'none'">
<title>{esc(title)}</title><style>body{{font:16px/1.55 system-ui,sans-serif;margin:32px auto;max-width:1280px;padding:0 20px;color:#202936;background:#fafbfc}}h1,h2{{line-height:1.2}}table{{border-collapse:collapse;width:100%;background:white;margin:20px 0}}th,td{{border:1px solid #d9e1eb;padding:10px;text-align:left;vertical-align:top;overflow-wrap:anywhere}}th{{background:#eaf0f7}}code{{overflow-wrap:anywhere}}.notice{{padding:16px;border-left:5px solid #d08700;background:#fff5db}}.cards{{display:flex;gap:16px;flex-wrap:wrap}}.card{{padding:16px 24px;border:1px solid #d9e1eb;background:white}}.card b{{display:block;font-size:26px}}a{{color:#1556a0}}details{{margin:16px 0}}small{{color:#536174}}@media print{{body{{max-width:none;margin:0}}details{{break-inside:avoid}}}}</style>
<body><h1>{esc(title)}</h1>{body}<footer><small>PackAudit — статичний аналіз. Бал є індексом, а не ймовірністю шкідливості.</small></footer></body></html>'''

def csv_safe(value):
    text = str(value if value is not None else "")
    return "'" + text if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")) else text

def artifact_html(report):
    a, d, c = report["artifact"], report["decision"], report["coverage"]
    assessment = assess(report)
    body = f'<p>{esc(a["name"])} · {esc(a["version"])} · {esc(a["format"])}</p>'
    body += f'<h2>{esc(assessment["label"])}</h2><p><b>{esc(assessment["headline"])}</b></p>'
    body += f'<p class="notice">{esc(assessment["recommendation"])}</p><p>{esc(assessment["limitations"])}</p>'
    body += '<h2>Основні причини</h2>'
    for number, finding in enumerate(assessment["findings"], 1):
        confidence = {"confirmed": "підтверджено статичною моделлю", "possible": "можлива операція; точне зіставлення не встановлене", "heuristic": "евристична ознака"}[finding["confidence"]]
        body += f'<h3>{number}. {esc(finding["title"])}</h3><p>{esc(finding["description"])}</p><p>Підстава: {esc(confidence)}.</p>'
        if finding["locations"]:
            body += '<table><tr><th>Місце</th><th>Операція</th><th>Контекст і ланцюжок</th></tr>'
            for location in finding["locations"][:100]:
                trace = ' → '.join(f'{step["kind"]}: {step["path"]}:{step["line"]}' for step in location["trace"])
                certainty = "підтверджено моделлю" if location["certainty"] == "confirmed" else "можливо"
                body += f'<tr><td>{esc(location["path"])}:{location["line"]}</td><td>{esc(location["api"])}<br>{esc(certainty)}</td><td>{esc(CONTEXT.get(location["activation"], location["activation"]))}<br>{esc(trace)}</td></tr>'
            body += '</table>'
            if len(finding["locations"]) > 100:
                body += f'<p>Показано 100 із {len(finding["locations"])} місць. Повний список — у JSON.</p>'
    if not assessment["findings"]:
        body += '<p>Знахідок немає. Перевірте покриття та невиконані перевірки нижче перед будь-яким висновком про безпечність.</p>'
    body += '<h2>Схожість назви та інші метадані</h2><table><tr><th>Перевірка</th><th>Результат</th><th>Докази</th></tr>'
    for check in assessment["metadata_checks"]:
        evidence = json.dumps(check["evidence"], ensure_ascii=False, indent=2) if check["evidence"] else 'Доказів немає / даних недостатньо.'
        body += f'<tr><td>{esc(check["title"])}</td><td>{esc(check["detail"])}</td><td><details><summary>Джерела та значення</summary><pre style="white-space:pre-wrap">{esc(evidence)}</pre></details></td></tr>'
    provenance = report["metadata"].get("provenance", {})
    body += f'</table><p>Еталонних назв: {provenance.get("reference_count", 0)}. Джерело списку: {esc(provenance.get("reference_source"))}. SHA-256 списку: {esc(provenance.get("reference_sha256"))}.</p>'
    body += '<p>Схожість назв означає лише можливий typosquatting. Для твердження про маскування потрібно встановити цільовий пакет і додаткові докази. Dependency confusion потребує відомостей про приватні залежності організації.</p>'
    cp = assessment["coverage"]
    labels = {"complete": "без виявлених прогалин у заданій області", "partial": "часткове", "not_assessed": "не оцінено",
              "unavailable": "не перевірено: оригінального дистрибутива немає", "not_fully_verified": "повністю не підтверджено", "no_detected_gaps": "перевірки підтримуваного формату не виявили прогалин; підпис видавця не перевірявся"}
    body += f'<h2>Покриття, окремо від небезпеки</h2><p>Аналіз вихідного коду: <b>{esc(labels[cp["source"]])}</b>. Синтаксично прочитано {cp["parsed_python_files"]} / {c["eligible_python_files"]} Python-файлів; без локальних обмежень проаналізовано {c["analyzed_python_files"]}.</p>'
    body += f'<p>Перевірка дистрибутива: {esc(labels[cp["distribution_integrity"]])}. Загальне покриття: {esc(labels[cp["overall"]])}. Часткове покриття не скасовує вже встановлених небезпечних зв’язків.</p>'
    body += '<h2>Як отримано числовий індекс</h2>'
    if assessment["score_available"]:
        body += f'<p>Індекс: <b>{d["score"]:.3f} / 10</b>; експериментальний поріг: {d["threshold"]}. Порогове рішення: {esc(LABELS[d["status"]])}.</p>'
    else:
        body += '<p><b>Індекс не показано: бракує результатів аналізу вмісту.</b> Технічне значення score у JSON не є оцінкою безпечності.</p>'
    body += f'<p>{esc(assessment["basis"])}</p><p>Модель: {esc(d.get("model", "legacy-v1"))}. У behavioral-v2 звичайні операції та метадані разом обмежені 1,5 бала; сильні внески дають простежені потоки та окремі контекстні ознаки. Нативний вміст у файлі Python і прихований фоновий запуск є підставами перевірки, а не доказом шкідливого вмісту. Повторні події однієї групи не збільшують її внесок. Індекс не є відсотком ризику.</p>'
    body += '<table><tr><th>Контур</th><th>Група</th><th>Внесок у бал</th></tr>'
    for item in d["contributions"]:
        body += f'<tr><td>{esc(item["contour"])}</td><td>{esc(item["group"])}</td><td>{item["points"]}</td></tr>'
    body += '</table><h2>Обмеження та невиконані перевірки</h2>'
    for code, count in assessment["issue_counts"].items():
        body += f'<details><summary>{esc(issue_text(code))} — {count}</summary><p>Код: <code>{esc(code)}</code></p><ul>'
        for problem in (p for p in report["issues"] if p["code"] == code):
            body += f'<li>{esc(problem["path"])}:{problem["line"]} — {esc(problem["message"])}</li>'
        body += '</ul></details>'
    if not report["issues"]:
        body += '<p>Обмежень під час цього запуску не зафіксовано. Загальні межі моделі залишаються чинними.</p>'
    body += '<h2>Технічний журнал подій</h2>'
    ordered = sorted(report["events"], key=lambda e: (e["contour"] != "correlation", e["certainty"] != "confirmed", e["path"], e["line"]))
    for e in ordered[:1000]:
        group = e["group"].removeprefix("early_")
        explanation = EXPLANATIONS.get(group, e["message"])
        body += f'<details><summary>{esc(e["rule_id"])} — {esc(e["path"])}:{e["line"]}</summary><p>{esc(explanation)}</p><p>API: {esc(e["api"])}; контекст: {esc(e["activation"])}; впевненість моделі: {esc(e["certainty"])}; область: {esc(e["scope"])}.</p><ol>'
        for step in e["trace"]:
            body += f'<li>{esc(step["kind"])}: {esc(step["path"])}:{step["line"]}</li>'
        body += '</ol></details>'
    if len(report["events"]) > 1000:
        body += '<p>HTML показує перші 1000 подій. Повний список міститься у JSON/SARIF.</p>'
    body += '<h2>Відтворюваність</h2>'
    body += f'<p>SHA-256 артефакту: <code>{esc(a["sha256"])}</code>.</p><p>Аналізатор: {esc(report["tool"]["version"])}; правила: {esc(report["tool"]["ruleset"])}; пояснення: {esc(assessment["policy_version"])}; конфігурація: {esc(report["configuration_sha256"])}; семантичний результат: {esc(report["semantic_sha256"])}.</p>'
    return page(a["filename"], body)

def export_batch(report, output):
    output = Path(output); summary = report["summary"]
    rows = []
    for original in report["items"]:
        row = dict(original)
        if row.get("report"):
            detail = (output / row["report"]).resolve()
            if not detail.is_relative_to(output.resolve()):
                raise ValueError("Artifact report path escapes output directory")
            single = read_json(detail, limit=64 * 1024 * 1024)
            row["assessment"] = compact_assessment(single)
            detail.with_suffix(".html").write_text(artifact_html(single), encoding="utf-8")
        value = row.get("assessment", {})
        row.update(risk_level=value.get("level"), risk_label=value.get("label"), main_reason=value.get("headline"),
                   displayed_score=row.get("score") if value.get("score_available") else None)
        rows.append(row)
    rows.sort(key=lambda r: (ORDER.get(r.get("risk_level"), 9), -(r.get("score") or 0), r["path"]))
    columns = ["path", "name", "version", "risk_level", "risk_label", "main_reason", "displayed_score", "complete", "format", "sha256", "state", "status", "score", "events", "reused", "reason", "report"]
    with (output / "summary.csv").open("w", newline="", encoding="utf-8-sig") as out:
        writer = csv.writer(out); writer.writerow(columns)
        writer.writerows([csv_safe(row.get(k)) for k in columns] for row in rows)
    levels = Counter(r.get("risk_level") for r in rows if r["state"] == "done")
    cards = [("Знайдено архівів", summary["found_archives"]), ("Звітів аналізу", summary["states"]["done"]),
             ("Високий ризик", levels["high"]), ("Підозрілі ознаки", levels["suspicious"]), ("Недостатньо даних", levels["unknown"])]
    body = f'<p>Стан запуску: {esc({"finished":"завершено", "cancelled":"зупинено користувачем", "running":"виконується"}.get(report["state"],report["state"]))}. Скасовані архіви не вважаються перевіреними.</p><div class="cards">'
    body += ''.join(f'<div class="card">{esc(k)}<b>{esc(v)}</b></div>' for k, v in cards) + '</div>'
    body += f'<p>Небезпечного зв’язку не встановлено: {levels["signals"]}; суттєвих ознак не виявлено: {levels["no_signals"]}. Це категорії доказів, а не підтверджені мітки «шкідливий / безпечний».</p>'
    body += f'<p>Завершено без прогалин: {summary["completed_without_gaps"]}; повне покриття всього вибору: {esc(summary["coverage_complete"])}. Унікальних SHA-256: {summary["unique_artifacts"]}; повторних записів: {summary["duplicate_artifact_entries"]}; результатів із кешу: {summary["cache_reused"]}.</p>'
    body += f'<p>Помилок: {summary["states"]["error"]}; недоступних: {summary["states"]["unreadable"]}; непідтримуваних: {summary["states"]["unsupported"]}; пропущених: {summary["states"]["skipped"]}; скасованих: {summary["states"]["cancelled"]}.</p>'
    body += f'<p>Ідентифікованих проєктів: {summary["unique_identified_projects"]}; пар назва/версія: {summary["unique_identified_versions"]}; артефактів без підтвердженої назви: {summary["unidentified_artifacts"]}; пропущених директорій: {summary["skipped_directories"]}. Неархівних/службових записів поза чергою: {len(report["ignored_files"])}.</p>'
    body += '<p class="notice">Бал — індекс ризику, не відсоток імовірності. Відсутність попереджень не є доказом безпеки. Мітки датасету не використовуються для прийняття рішення.</p>'
    body += '<h2>Артефакти — спочатку найсильніші сигнали</h2><table><tr><th>Файл / пакет</th><th>Оцінка небезпеки</th><th>Основна причина</th><th>Індекс</th><th>Покриття</th><th>Звіт / причина</th></tr>'
    for row in rows:
        status = row.get("status", row["state"])
        links = esc(reason_text(row.get("reason")))
        if row.get("report"):
            html = row["report"].removesuffix(".json") + ".html"
            links = f'<a href="{esc(html)}">Пояснення</a> · <a href="{esc(row["report"])}">JSON</a> · <a href="{esc(row["sarif"])}">SARIF</a>'
        coverage = "повне" if row.get("complete") else "часткове" if row["state"] == "done" else "не оцінено"
        body += f'<tr><td>{esc(row["path"])}<br><small>{esc(row.get("name"))} {esc(row.get("version"))}</small></td><td>{esc(row.get("risk_label") or LABELS.get(status,status))}</td><td>{esc(row.get("main_reason") or reason_text(row.get("reason")))}</td><td>{esc(row.get("displayed_score"))}</td><td>{coverage}</td><td>{links}</td></tr>'
    body += '</table>'
    dependencies = report.get("extra", {}).get("dependencies", [])
    if dependencies:
        body += '<h2>Залежності проєкту</h2><p>Перевіряються лише явні записи. Повноту транзитивного графа не встановлено.</p><table><tr><th>Вимога</th><th>Стан</th><th>Причина</th></tr>'
        for row in dependencies:
            body += f'<tr><td>{esc(row.get("requirement"))}</td><td>{esc(row["state"])}</td><td>{esc(row.get("reason"))}</td></tr>'
        body += '</table>'
    body += f'<p>Тривалість запуску: {report["elapsed_seconds"]} с; паралельних worker: {report["workers"]}; версія: {esc(report["tool_version"])}.</p><p><a href="batch.json">Повний зведений JSON</a> · <a href="summary.csv">CSV для Excel</a></p>'
    (output / "summary.html").write_text(page("Звіт пакетного аудиту PackAudit", body), encoding="utf-8")
