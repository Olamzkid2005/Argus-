# Библиотека RedCat — 1 687 скилов

Текущая коллекция содержит **1 685 скиллов из 112 upstream-репозиториев** и **2 локальных скилла RedCat**.
Скиллы сгруппированы по задачам; дубли удалены, лучший кандидат выбран по полноте, гибкости и вариативности.

## Происхождение и лицензии

- Исходные репозитории, pinned commits и пути находятся в `MANIFEST.tsv` и `LINKS.tsv`.
- Найденные тексты upstream-лицензий находятся в `upstream-licenses/`; результаты аудита — в `LICENSES.tsv`.
- Upstream-контент сохраняет исходные лицензии и условия использования.
- 136 задач без адекватного скилла задокументированы в `GAPS.tsv`.
- Публичный репозиторий без лицензии сам по себе не даёт права на перераспространение; проверяй условия конкретного скилла перед коммерческим использованием.

## Структура

```
library/
├── INDEX.tsv             ← роутер, категория, кластер, путь, тир, балл, описание
├── INDEX.md              ← читаемый индекс
├── INDEX.rank.json       ← предвычисленные статистики ranker v2
├── MANIFEST.tsv          ← provenance и оценки
├── LINKS.tsv             ← ссылки на источники и pinned commits
├── GAPS.tsv              ← задачи без адекватного скилла
├── LICENSES.tsv          ← результаты license audit
├── upstream-licenses/    ← тексты upstream-лицензий
└── <category>/<cluster>--<skill-name>/
```

## Тиры качества

| Тир | Балл (из 30) | Количество |
|---|---|---:|
| elite | ≥24 | 279 |
| strong | 18–23 | 811 |
| usable | 12–17 | 476 |
| thin | 8–11 | 121 |

## Покрытие по категориям

| Категория | Скиллов | Elite |
|---|---:|---:|
| ad-attacks | 54 | 11 |
| ai-llm-redteam | 19 | 3 |
| c2 | 23 | 1 |
| cloud-attacks | 25 | 12 |
| cred-access | 21 | 1 |
| cryptography | 17 | 8 |
| evasion | 60 | 13 |
| exfiltration | 6 | 0 |
| exploit-dev | 58 | 15 |
| iot-hardware | 26 | 4 |
| lateral-movement | 31 | 6 |
| methodology | 700 | 87 |
| mobile | 43 | 6 |
| network-exploit | 17 | 7 |
| persistence | 25 | 1 |
| privesc | 67 | 6 |
| recon-osint | 57 | 6 |
| reporting | 15 | 6 |
| weaponization | 20 | 0 |
| web-exploit | 368 | 73 |
| web-recon-js | 4 | 2 |
| web3 | 10 | 2 |
| wireless | 21 | 9 |

## Использование

- Для машинного поиска: `grep -i "<keyword>" library/INDEX.tsv`.
- Для provenance: используй `MANIFEST.tsv` и `LINKS.tsv`.
- После изменения `INDEX.tsv` выполни `python3 skills/redcat/scripts/build_rank.py --index library/INDEX.tsv --out library/INDEX.rank.json`.
