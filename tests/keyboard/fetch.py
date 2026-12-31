#!/usr/bin/env python3
"""Дістати відео й покадрові журнали установки з логів завдання GitHub Actions.

    gh api repos/<repo>/actions/jobs/<id>/logs > job.log
    python3 tests/keyboard/fetch.py job.log <тека>

run.sh друкує файли як base64 між маркерами — сховище артефактів GitHub із пісочниці закрите проксі.
"""
import base64, gzip, os, re, sys

src, dst = sys.argv[1], sys.argv[2]
cur, buf = None, []
stamp = re.compile(r'^\ufeff?\d{4}-\d\d-\d\dT[\d:.]+Z ')
for line in open(src, encoding='utf-8', errors='replace'):
    s = stamp.sub('', line.rstrip('\n'))
    if s.startswith('<<<FILE '):
        cur, buf = s[8:].strip(), []
    elif s.startswith('>>>FILE') and cur:
        data = base64.b64decode(''.join(buf))
        path = os.path.join(dst, cur)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if path.endswith('.gz'):
            path, data = path[:-3], gzip.decompress(data)
        open(path, 'wb').write(data)
        print(f'{path}  {len(data) // 1024} КБ')
        cur = None
    elif cur:
        buf.append(s.strip())
