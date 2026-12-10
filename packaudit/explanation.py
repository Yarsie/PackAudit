from collections import Counter

POLICY_VERSION = "8"
LEVELS = {
    "high": "Високий ризик",
    "suspicious": "Підозрілі ознаки",
    "signals": "Небезпечного зв’язку не встановлено",
    "no_signals": "Суттєвих ознак не виявлено",
    "unknown": "Недостатньо даних для оцінки",
}
ORDER = {level: i for i, level in enumerate(LEVELS)}
GROUPS = {
    "credential_store_read": ("Читання збережених паролів або cookie браузера", "Простежено SQL-запит до таблиці logins/cookies із вибіркою password_value/encrypted_value та читання результату через той самий SQLite-курсор. Це доступ до сховища облікових даних, а не звичайне використання SQLite. У звіті наведено рядки запиту й читання. Дозвіл користувача, розшифрування та передавання цих даних назовні цим правилом не встановлено."),
    "file_to_exec": ("Виконання вмісту локального файлу", "Простежено передавання вмісту локального файла в операцію виконання коду або команди (exec/eval/compile-ланцюжок, файл у позиції скрипта). Файл може бути частиною пакета, записаним під час аналізованого коду або отриманим з мережі — дивіться трасу. Фактичне виконання не встановлено."),
    "file_to_network": ("Передавання локального файла при імпорті / встановленні", "Простежено передавання вмісту локального файла в мережу в ранньому контексті. Сам файл не обов’язково містить секрет: перевірте його призначення та очікуваність передавання. Фактичний запуск і згода користувача не встановлюються."),
    "socket_to_shell": ("Мережевий сокет під’єднано до інтерактивної оболонки", "Простежено спробу мережевого з’єднання, перенаправлення стандартних входу й виходу на той самий сокет та запуск інтерактивної оболонки. Це механізм віддаленого керування оболонкою (reverse shell); успішність з’єднання під час виконання не перевірялася."),
    "unsafe_deserialization": ("Потенційне виконання коду через десеріалізацію", "Під час імпорту / встановлення викликається небезпечна десеріалізація: torch.load з явним weights_only=False або підтримуваний pickle/dill/joblib-виклик із локальним файловим чи декодованим джерелом. Вміст серіалізованого об’єкта не досліджено; виклик сам по собі не доводить наявності шкідливого навантаження."),
    "hidden_background_process": ("Прихований фоновий запуск процесу при імпорті / встановленні", "Простежено запуск локальної функції через daemon-потік, а в ній — subprocess.Popen з вимкненими stdout і stderr у ранньому контексті. Це підстава перевірити команду та її призначення; вміст дочірнього процесу цим правилом не доведено шкідливим."),
    "native_masquerade": ("Нативний виконуваний вміст у файлі Python", "У файлі .py або .pth виявлено структурний заголовок PE/ELF замість Python-коду. Це невідповідність типу вмісту та розширення, що потребує перевірки. Заголовок не доводить запуск файла або шкідливість його машинного коду; нативний вміст не аналізувався."),
    "startup_network_exec": ("Мережеві звернення та запуск процесів у прихованій програмі .pth", "У рядку exec стартового .pth-файла розібрано програму, що містить і мережеві звернення, і запуск процесів. Це підозріле поєднання під час запуску Python; зв’язок даних між цими операціями цим правилом не доведено."),
    "system_to_network": ("Передавання відомостей про систему", "Значення з джерела імені комп’ютера, користувача, робочого каталогу або мережевих параметрів передається в мережевий виклик. Перевірте, чи це очікувана телеметрія та чи погоджена вона користувачем."),
    "secret_to_network": ("Передача чутливих даних у мережу", "Аналізатор простежив передачу значення з джерела потенційних секретів до мережевого виклику."),
    "decoded_to_exec": ("Виконання декодованого вмісту", "Результат декодування передається операції виконання коду або команди."),
    "network_to_exec": ("Виконання отриманих із мережі даних", "Дані з мережевого джерела передаються операції виконання."),
    "execution": ("Виконання коду або системних команд", "Знайдено операцію виконання. Вона може бути легітимною; значення мають аргументи та контекст виклику."),
    "network": ("Мережеві звернення", "Знайдено мережеві виклики. Саме підключення не доводить передавання секретів або шкідливість адресата."),
    "secret_access": ("Доступ до потенційно чутливих даних", "Знайдено звернення до джерел, які можуть містити секрети. Факт витоку окремо не встановлено."),
    "indirection": ("Декодування або непрямі виклики", "Знайдено перетворення чи непрямий виклик. Це може ускладнювати перевірку, але саме по собі не доводить приховування шкідливого коду."),
}
FEATURES = {"name_similarity": "Схожість назви / можливий typosquatting",
            "short_history": "Коротка історія публікацій", "identity_mismatch": "Узгодженість назви та версії",
            "suspicious_metadata": "Сумнівні самоописи в метаданих"}
CONTEXT = {"startup": "під час запуску Python через .pth", "import": "у коді імпорту модуля",
           "build": "у контексті збирання / встановлення", "unknown": "активацію не встановлено",
           "function": "у тілі функції"}
ISSUES = {
    "serialized_payload_unexamined": "Знайдено небезпечний виклик десеріалізації; семантику серіалізованого вмісту не проаналізовано.",
    "deserialization_policy_unknown": "Параметр weights_only не визначено явно; значення за замовчуванням залежить від версії PyTorch і не вгадується.",
    "native_masquerade": "Файл з розширенням Python містить нативний виконуваний вміст. Його поведінка виходить за межі Python AST-аналізу.",
    "original_distribution_unavailable": "Немає оригінального дистрибутива: цілісність Wheel/sdist не підтверджена. Це не скасовує знахідок у доступному коді.",
    "dynamic_arguments": "Не вдалося точно визначити аргументи, передані через *args або **kwargs.",
    "unknown_propagation": "Не встановлено, як невідомий виклик перетворює дані або які має побічні ефекти.",
    "dynamic_name": "Не вдалося визначити динамічно вибране ім’я, атрибут або імпорт.",
    "scope_boundary": "Передавання даних через межу області видимості не змодельоване повністю.",
    "star_import": "Імпорт через * не дозволив точно встановити всі імена.",
    "archive_rejected": "Читач відхилив архів: аналіз вмісту не завершено. Технічна причина наведена нижче.",
    "embedded_distribution": "У контейнері є вкладений дистрибутив, який ця версія не проаналізувала.",
    "metadata_missing": "Недостатньо однозначних метаданих для визначення пакета.",
    "metadata_unavailable": "Метадані репозиторію недоступні.",
    "timeout": "Перевищено час аналізу. Оцінка небезпеки не отримана.",
    "worker_failed": "Процес аналізу завершився без результату.",
    "analysis_error": "Аналізатор не зміг завершити обробку.",
    "isolation_unavailable": "Не вдалося створити потрібну ізоляцію; аналіз не розпочато.",
    "worker_protocol": "Не вдалося прочитати відповідь процесу аналізу.",
    "cancelled": "Аналіз скасовано користувачем.",
    "no_python_sources": "Доступних вихідних Python-файлів не знайдено.",
    "file_budget": "Файл перевищує встановлений ліміт розміру.",
    "parse_error": "Python-файл не вдалося синтаксично розібрати.",
    "unsupported_object": "Нативний код або байткод не входить до області цього статичного аналізатора.",
    "required_metadata_missing": "Для обраного режиму бракує обов’язкових метаданих.",
    "record_integrity": "Вміст архіву не узгоджується з його RECORD.",
}
BLOCKING = {"archive_rejected", "timeout", "worker_failed", "analysis_error", "isolation_unavailable", "worker_protocol", "cancelled"}

def issue_text(code):
    return ISSUES.get(code, "Обмеження аналізу; дивіться технічні подробиці та місце виникнення.")

def reason_text(reason):
    text = str(reason or "")
    if "archive byte budget exceeded" in text:
        return "Архів перевищує дозволений розмір. За потреби збільште max_archive_bytes у конфігурації та повторіть перевірку."
    if "Cancelled" in text or "cancellation" in text:
        return "Сканування цього об’єкта скасовано; висновку про безпечність немає."
    return text

def metadata_checks(report):
    metadata = report["metadata"]
    features, provenance = metadata["features"], metadata.get("provenance", {})
    checks = []
    for key, title in FEATURES.items():
        feature = features.get(key, {"state": "unknown", "evidence": []})
        known = feature.get("state") == "known"
        positive = known and bool(feature.get("value"))
        if not known:
            if key == "name_similarity":
                detail = ("Не перевірено: еталонний список назв не задано. Додайте JSON із names у параметрах або через --reference."
                          if not provenance.get("reference_count") else "Не перевірено: не вдалося однозначно визначити назву пакета.")
            elif key == "suspicious_metadata":
                detail = "Не оцінено: у доступному вмісті немає текстових метаданих для перевірки."
            elif key == "short_history":
                detail = "Не оцінено: потрібен придатний знімок історії релізів із датами та відповідністю цьому артефакту."
            else:
                detail = "Не оцінено: бракує незалежних узгоджених джерел назви та версії."
        elif key == "name_similarity":
            hits = feature.get("evidence", [])
            detail = ("Можливий typosquatting: " + "; ".join(f"схожість із {h['target']} (відстань редагування {h['distance']})" for h in hits)
                      + ". Схожість не доводить намір і не означає тотожність видавців."
                      if positive else "Близьких назв у заданому списку не знайдено. Це не перевірка всього PyPI і не доказ відсутності маскування.")
        elif key == "short_history":
            detail = "Невеликий вік релізу та коротка історія за обраними межами." if positive else "Ознака короткої історії не спрацювала за обраними межами."
        elif key == "suspicious_metadata":
            patterns = sorted({h.get("pattern", "?") for h in feature.get("evidence", [])})
            detail = ("У метаданих виявлено підозрілі самоописи: " + "; ".join(patterns) +
                      ". Це евристика тексту, а не доказ наміру; легітимні пакети також можуть згадувати подібні сервіси.") if positive else "Відкритих підозрілих самоописів у метаданих не знайдено."
        else:
            detail = "Джерела назви/версії або хеш знімка суперечать артефакту." if positive else "Доступні джерела назви й версії узгоджені; видавця та його доброчесність це не підтверджує."
        checks.append({"key": key, "title": title, "state": "signal" if positive else "checked" if known else "unknown",
                       "detail": detail, "evidence": feature.get("evidence", []), "technical_reason": feature.get("reason")})
    return checks

def _corroborated_identity(report):

    features = report.get("metadata", {}).get("features", {})

    def hit(key):
        feature = features.get(key, {})
        return feature.get("state") == "known" and feature.get("value") == 1

    metadata_evidence = features.get('suspicious_metadata', {}).get('evidence', [])

    corroborating_text = hit('suspicious_metadata') and any(
        e.get('pattern') in {'typosquat_self_disclosure', 'discord_webhook_endpoint', 'exfiltration_service'}
        for e in metadata_evidence)
    return hit("name_similarity") and (corroborating_text or hit('identity_mismatch') or hit('short_history'))

def assess(report):
    events, coverage, decision = report["events"], report["coverage"], report["decision"]
    counts = Counter(p["code"] for p in report["issues"])
    checks = metadata_checks(report)
    grouped = {}
    
    for event in events:
        group = event["group"].removeprefix("early_")
        grouped.setdefault(group, []).append(event)
    findings = []
    for group, members in grouped.items():
        confirmed = [e for e in members if e["certainty"] == "confirmed"]
        correlation = any(e["contour"] == "correlation" for e in confirmed)
        early_exec = group == "execution" and any(e["activation"] in ("import", "startup", "build") for e in confirmed)
        level = "high" if correlation and group not in {"system_to_network", "file_to_network"} else "suspicious" if correlation or (group in {"startup_network_exec", "hidden_background_process", "native_masquerade", "unsafe_deserialization", "credential_store_read"} and confirmed) else "signals"
        title, description = GROUPS.get(group, (group, members[0]["message"]))
        if early_exec:
            title = "Виконання коду під час імпорту, запуску або встановлення"
        locations = []
        seen = set()
        for event in sorted(members, key=lambda e: (e["certainty"] != "confirmed", e["path"], e["line"])):
            key = (event["path"], event["line"], event["api"], event["activation"], event["certainty"])
            if key in seen:
                continue
            seen.add(key)
            locations.append({k: event[k] for k in ("path", "line", "api", "activation", "certainty", "trace", "rule_id")})
        findings.append({"kind": group, "level": level, "title": title, "description": description,
                         "confidence": "confirmed" if confirmed else "possible", "locations": locations})
    for check in checks:
        if check["state"] == "signal":
            findings.append({"kind": check["key"], "level": "signals", "title": check["title"],
                             "description": check["detail"], "confidence": "heuristic", "locations": []})
    findings.sort(key=lambda f: (ORDER[f["level"]], f["confidence"] != "confirmed", f["kind"]))
    blocked = bool(BLOCKING.intersection(counts))
    if findings:
        level = findings[0]["level"]
        if level == "signals" and (decision["status"] == "needs_review" or _corroborated_identity(report)):
            level = "suspicious"
        headline = findings[0]["title"]
    else:
        level = "no_signals" if coverage["complete"] else "unknown"
        headline = "У межах виконаних перевірок суттєвих ознак не знайдено." if level == "no_signals" else "Даних недостатньо, щоб зробити висновок про небезпеку."
    if blocked and not findings:
        headline = issue_text(next(code for code in counts if code in BLOCKING))
    elif not findings and level == 'unknown':
        if 'no_python_sources' in counts:
            headline = issue_text('no_python_sources')
        elif 'file_budget' in counts:
            headline = 'Частину файлів пропущено через ліміт розміру; достатніх ознак не отримано.'
        elif 'parse_error' in counts:
            headline = 'Частину вихідного коду не вдалося синтаксично прочитати; перевірте відповідні файли та версію синтаксису Python.'
        elif 'original_distribution_unavailable' in counts:
            headline = 'У доступному коді ознак не знайдено; цілісність оригінального дистрибутива не перевірена.'
    recommendations = {
        "high": "Не встановлюйте й не імпортуйте до перевірки наведеного ланцюжка. Звірте код і походження з довіреним релізом; розгляньте заміну версії.",
        "suspicious": "Відкладіть використання до перевірки наведених ознак, походження пакета та контексту операцій.",
        "signals": "За виявленими операціями небезпечний зв’язок не встановлено. Це не підтвердження безпечності. Самі загальні API не вимагають окремої ручної перевірки; врахуйте наведені прогалини покриття.",
        "no_signals": "Це не гарантія безпеки. Перевірте походження пакета та врахуйте перелік невиконаних перевірок метаданих.",
        "unknown": "Не використовуйте цей результат як дозвіл на встановлення. Усуньте наведені перешкоди та повторіть аналіз.",
    }
    sourcefiles = [f for f in report["files"] if f["path"].endswith((".py", ".pth"))]
    pyfiles = [f for f in sourcefiles if f["path"].endswith(".py")]
    parsed = sum(bool(f.get("parsed")) for f in pyfiles)
    source_complete = bool(sourcefiles) and coverage["enumeration_complete"] and all(
        f.get("complete") for f in sourcefiles) and len(pyfiles) == coverage["eligible_python_files"] and not blocked
    if level == 'unknown' and source_complete and set(counts) == {'original_distribution_unavailable'}:
        recommendations['unknown'] = 'Доступний код проаналізовано без знахідок. Для перевірки цілісності потрібен оригінальний wheel/sdist; повторний запуск того самого архіву або збільшення часу цього не усуває. Безпечність не підтверджено.'
    return {"policy_version": POLICY_VERSION, "level": level, "label": LEVELS[level], "headline": headline,
            "recommendation": recommendations[level], "findings": findings, "metadata_checks": checks,
            "score_available": not blocked and bool(events or pyfiles),
            "coverage": {"overall": "complete" if coverage["complete"] else "partial",
                         "source": "not_assessed" if blocked or not any(f.get("parsed") for f in sourcefiles) else "complete" if source_complete else "partial",
                         "parsed_python_files": parsed,
                         "distribution_integrity": "unavailable" if "original_distribution_unavailable" in counts else "not_fully_verified" if not coverage["complete"] else "no_detected_gaps"},
            "issue_counts": dict(sorted(counts.items())),
            "basis": "Рівень визначається характером доказів, окремо від експериментального бала. Звичайні API та виконання при імпорті самі по собі не потребують ручної перевірки. Попередження потребує простеженого небезпечного потоку або досягнення налаштованого порога.",
            "limitations": "Статичні ознаки не підтверджують фактичного виконання або намір автора. Мітки датасету й зовнішні бази шкідливих пакетів у цей висновок не входять."}

def compact_assessment(report):
    value = assess(report)
    return {key: value[key] for key in ("policy_version", "level", "label", "headline", "score_available", "coverage")}

def detail_text(report, limit=100):
    value = assess(report)
    decision, coverage = report["decision"], report["coverage"]
    lines = [value["label"].upper(), value["headline"], "", "Що робити: " + value["recommendation"],
             "", "Основні причини (за пріоритетом):"]
    for finding in value["findings"]:
        lines += ["• " + finding["title"], "  " + finding["description"]]
        for location in finding["locations"][:20]:
            certainty = "підтверджено моделлю" if location["certainty"] == "confirmed" else "можлива операція"
            lines.append(f"  {location['path']}:{location['line']} · {location['api']} · {CONTEXT.get(location['activation'], location['activation'])} · {certainty}")
            if location["trace"]:
                lines.append("  Ланцюжок: " + " → ".join(f"{s['kind']} {s['path']}:{s['line']}" for s in location["trace"]))
        if len(finding["locations"]) > 20:
            lines.append("  Решта місць — у HTML/JSON-звіті.")
    if not value["findings"]:
        lines.append("Знахідок немає; врахуйте повноту та обмеження нижче.")
    lines += ["", "Перевірки метаданих:"]
    for check in value["metadata_checks"]:
        lines.append(f"• {check['title']}: {check['detail']}")
    lines += ["", f"Покриття: синтаксично прочитано {value['coverage']['parsed_python_files']} / {coverage['eligible_python_files']} Python-файлів; без локальних обмежень — {coverage['analyzed_python_files']}.",
              "Обмеження (кількість):"]
    for code, count in value["issue_counts"].items():
        lines.append(f"• {issue_text(code)} [{code}: {count}]")
    lines += ["", f"Експериментальний бал: {decision['score']:.3f} / 10; поріг: {decision['threshold']}." if value["score_available"] else "Бал не показано: аналіз вмісту не дав достатніх даних.",
              "Внески в бал: " + "; ".join(f"{c['group']} +{c['points']:.3f}" for c in decision["contributions"]),
              value["basis"], value["limitations"], "", "Події (технічні подробиці):"]
    ordered = sorted(report["events"], key=lambda e: (e["contour"] != "correlation", e["certainty"] != "confirmed", e["path"], e["line"]))
    for event in ordered[:limit]:
        lines.append(f"• {event['rule_id']} · {event['path']}:{event['line']} · {event['api']}")
    if len(ordered) > limit:
        lines.append(f"Показано {limit} із {len(ordered)} подій; повний список — у JSON/SARIF.")
    lines += ["", "SHA-256: " + str(report["artifact"]["sha256"])]
    return "\n".join(lines)
