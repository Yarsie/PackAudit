# Зовнішні специфікації та залежності

- Локальна схема `packaudit/schemas/sarif-2.1.0.schema.json` завантажена без змін з [OASIS SARIF 2.1.0, COS02](https://docs.oasis-open.org/sarif/sarif/v2.1.0/cos02/schemas/sarif-schema-2.1.0.json). Вона використовується лише для перевірки формату. Права на специфікацію та схему належать їхнім правовласникам; [сторінка стандарту](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html).
- [PyPI JSON API](https://docs.pypi.org/api/json/) — отримання конкретного релізу та історії публікацій.
- [Специфікація Wheel](https://packaging.python.org/en/latest/specifications/binary-distribution-format/) — METADATA, WHEEL, RECORD і структура артефакту.
- [Python ast](https://docs.python.org/3.14/library/ast.html) — побудова AST без виконання коду.
- [RapidFuzz Damerau–Levenshtein](https://rapidfuzz.github.io/RapidFuzz/Usage/distance/DamerauLevenshtein.html) — повна метрика, не Optimal String Alignment.
- [Windows Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects) — обмеження пам’яті worker.

Залежності встановлюються через `pip`, їхні ліцензії збережено у відповідних встановлених дистрибутивах. Завантажений приклад packaging 25.0 належить своєму проєкту й містить власні ліцензійні файли. Він використовується як вхідний артефакт для smoke test, не як частина реалізації PackAudit.
