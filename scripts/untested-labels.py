#!/usr/bin/env python3
"""Підписи дій і станів у src/, яких не згадує ЖОДЕН тест.

Інструмент інвентарю, а не гард: підпис може бути покритий інакше (класом,
регуляркою), тож кожен рядок виводу — кандидат на перевірку, не вирок. Але
кожен дефект раунду 12/2026 «неперевірене» (галерея без завантаження, рядок
файлу без назв, екран збою поза системою) знайшовся саме в цьому списку.

    python3 scripts/untested-labels.py
"""
import glob
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
tests = ''.join(
    open(f, encoding='utf-8').read()
    for f in glob.glob(f'{ROOT}/tests/**/*.ts*', recursive=True)
    if os.path.isfile(f) and not os.path.basename(f).startswith('_')
)
src = glob.glob(f'{ROOT}/src/screens/*.tsx') + glob.glob(f'{ROOT}/src/components/**/*.tsx', recursive=True)
PATTERNS = [
    r"aria-label=\{tr\('([^']+)'", r"label:\s*tr\('([^']+)'", r"title=\{tr\('([^']+)'",
    r"<button[^>]*>\s*\{tr\('([^']+)'", r"actionLabel:\s*tr\('([^']+)'",
    r"onClick=\{[^}]*\}[^>]*>\s*(?:<[^>]+>\s*)*\{tr\('([^']+)'",
]
total = 0
for f in sorted(src):
    s = open(f, encoding='utf-8').read()
    found = set()
    for p in PATTERNS:
        for m in re.finditer(p, s, re.S):
            k = m.group(1).split('{0}')[0].strip()
            if len(k) >= 3:
                found.add(k)
    miss = sorted(k for k in found if k not in tests)
    if miss:
        total += len(miss)
        print(f"{os.path.relpath(f, ROOT)} :: {' | '.join(miss)}")
print(f'\nбез жодної згадки в тестах: {total}')
