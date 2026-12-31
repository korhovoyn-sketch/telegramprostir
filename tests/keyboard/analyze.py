#!/usr/bin/env python3
"""Розбір одного сценарію установки (tests/ios, tests/android): що бачила людина і що робив код.

    python3 tests/keyboard/analyze.py <тека>/<сценарій>.log [--events] [--heights] [--strip T0 T1 out.png]

`--heights` — як мінялись висота екрана, відступ, вікно й масштаб: поворот і календар видно лише так.

Міряє рівно ті дефекти, які власник бачив на пристрої, — на старому й новому коді однаково:
  ПІДКЛАДКА  наш `--keyboard-h` > 0, коли клавіатура вже йде або пішла (чорна плита знизу);
  ЗСУВ       екран зʼїхав разом із шапкою: вебвʼю прокручене нативно, а оболонка за ним не встигла. Сама лише
             прокрутка (contentOffset ≠ 0) ще не зсув — високий документ їздить ПІД закріпленою оболонкою;
  КУРСОР     каретка UIKit відірвана від поля, в якому стоїть фокус (на Android її малює сам рушій — не міряється);
  ПОЛЕ       поле у фокусі лишається під клавіатурою після того, як вона відкрилась;
  МАСШТАБ    сторінку збільшено двома пальцями (`testPinch`): у застосунку цього бути не може;
  ВИСОТА     екран застосунку став нижчим: ні клавіатура, ні щипок його висоти міняти не мусять;
  ЧОРНЕ      найвища чорна смуга вмісту в кадрах відео (потрібні ffmpeg, numpy, Pillow);
  ПОРОЖНЄ    найвища смуга ОДНОГО кольору на всю ширину: рушій ще не домалював екран. Окремо від чорного,
             бо підфарбована сторінка перетворює чорну діру на синю — міра «чорного» її вже не бачить.
"""
import bisect, json, math, os, re, subprocess, sys

BITS = 20

def load(path):
    rows = []
    for line in open(path, encoding='utf-8', errors='replace'):
        m = re.match(r'^([\d.]+) (\S+) (.*)$', line.rstrip('\n'))
        if m: rows.append((float(m[1]), m[2], m[3]))
    rows.sort(key=lambda r: r[0])
    return rows

def parse(rows):
    native, js, events = [], [], []
    for t, k, s in rows:
        if k == 'N':
            d = {'t': t}
            for key, rx in (('frame', r'frame=([-\d.]+):([-\d.]+)'), ('pres', r'pres=([-\d.]+):([-\d.]+)'), ('off', r'off=([-\d.]+)/([-\d.]+)'), ('caret', r'caret=([-\d.]+),([-\d.]+),([-\d.]+)')):
                m = re.search(rx, s)
                d[key] = tuple(float(x) for x in m.groups()) if m else None
            m = re.search(r'content=([-\d.]+)', s); d['content'] = float(m[1]) if m else None
            native.append(d)
        elif k == 'J':
            try: j = json.loads(s)
            except Exception: continue
            for et, name, val in j.pop('ev', []): events.append((et, name, str(val)))
            j['t'] = t; js.append(j)
        else: events.append((t, k, s))
    events.sort(key=lambda e: e[0])
    return native, js, events

def at(seq, t):
    """Останній стан не пізніше t (рядки пишуться лише на зміну)."""
    lo, hi = 0, len(seq) - 1
    if not seq or seq[0]['t'] > t: return None
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if seq[mid]['t'] <= t: lo = mid
        else: hi = mid - 1
    return seq[lo]

def runs(flags):
    out, cur = [], None
    for t, v in flags:
        if v is not None and cur is None: cur = [t, t, v]
        elif v is not None: cur[1] = t; cur[2] = v if abs(v) > abs(cur[2]) else cur[2]
        elif cur is not None: out.append(cur); cur = None
    if cur: out.append(cur)
    return out

def in_order(frames):
    """Кадр без нашого годинника (домашній екран, перехід між застосунками) дає випадковий час. Час справжніх не спадає —
    лишаємо найдовший такий ряд: відкинути «менший за попередній» не можна, один випадковий кадр зʼїв би секунди після себе."""
    tops, idx, prev = [], [], [None] * len(frames)
    for i, f in enumerate(frames):
        k = bisect.bisect_right(tops, f[0])
        prev[i] = idx[k - 1] if k else None
        if k == len(tops): tops.append(f[0]); idx.append(i)
        else: tops[k], idx[k] = f[0], i
    out, i = [], idx[-1] if idx else None
    while i is not None: out.append(frames[i]); i = prev[i]
    return out[::-1]

def main():
    path = sys.argv[1]
    rows = load(path)
    if not rows: print('порожній журнал'); return
    native, js, events = parse(rows)
    t0 = next((t for t, k, s in events if k == 'TOUCH'), rows[0][0]) - 500
    px = lambda s: float(re.sub(r'[^\d.-]', '', s or '') or 0)
    for t, k, s in events:
        if k == 'INFO': print(s)

    # чи є клавіатура: висота з останнього willChange
    kb, kbh = [], 0.0
    for t, k, s in events:
        m = re.match(r'willChange h=([\d.]+)', s) if k == 'KB' else None
        if m: kb.append((t, float(m[1])))
    def kb_at(t):
        h = 0.0
        for tt, hh in kb:
            if tt <= t: h = hh
            else: break
        return h

    if '--events' in sys.argv:
        for t, k, s in events:
            if t >= t0: print(f'{(t - t0) / 1000:8.3f}  {k:12s} {s[:150]}')

    if '--heights' in sys.argv:
        last = None
        seq = [(j['t'], None, j) for j in js] + [(t, f'клавіатура {s}', None) for t, k, s in events if k == 'KB' and s.startswith('willChange')] \
            + [(t, f'{k}: {s}', None) for t, k, s in events if k in ('врізи', 'видимість', 'CRASH', 'JSERROR')]
        for t, text, j in sorted(seq, key=lambda x: x[0]):
            if text: print(f'{(t - t0) / 1000:8.3f}  {text[:90]}'); continue
            zoom = j['vv'][3] if j.get('vv') else 1
            cur = (j['tgvh'], j['kbh'], j['ih'], (j.get('act') or ['—'])[0], round(zoom, 1), round((j.get('root') or [0])[0] / 10))
            if cur != last: print(f"{(t - t0) / 1000:8.3f}  екран {cur[0]:6s} під клавіатурою {cur[1]:6s} вікно {cur[2]:4d}  зсув {(j.get('root') or [0])[0]:6.1f}  ×{zoom:.2f}  {cur[3]}")
            last = cur

    print('\n— ПІДКЛАДКА: --keyboard-h > 0 без клавіатури')
    r = runs([(j['t'], px(j['kbh']) if px(j['kbh']) > 2 and kb_at(j['t']) == 0 else None) for j in js if j['t'] >= t0])
    for a, b, v in r: print(f'   {(a - t0) / 1000:7.3f}–{(b - t0) / 1000:7.3f}s  {b - a:5.0f} мс  до {v:.0f}px')
    print(f'   разом: {len(r)}')

    # `off` — «модель/екран»: друге число — те, що видно посеред анімації. Координати сторінки (`root`, `act`) — від її
    # власної прокрутки `sy`. Сторінка звітує не щокадру, тож беремо її стан трохи пізніший за момент.
    def lifted(n):
        j = at(js, n['t'] + 60) if n and n['off'] else None
        return n['off'][1] - (j.get('sy') or 0) if j else 0.0
    def shift_at(n):
        j = at(js, n['t'] + 60) if n else None
        return lifted(n) - (j['root'][0] if j and j.get('root') else 0)

    print('— ЗСУВ: екран зʼїхав разом із шапкою')
    r = runs([(n['t'], shift_at(n) if abs(shift_at(n)) > 1 else None) for n in native if n['t'] >= t0])
    for a, b, v in r: print(f'   {(a - t0) / 1000:7.3f}–{(b - t0) / 1000:7.3f}s  {b - a:5.0f} мс  до {v:.1f}px')
    print(f'   разом: {len(r)}')

    print('— КУРСОР: каретка поза полем')
    flags = []
    for n in native:
        if n['t'] < t0 or not n['caret']: flags.append((n['t'], None)); continue
        j = at(js, n['t'] + 60)
        if not j or not j.get('act'): flags.append((n['t'], None)); continue
        cy = n['caret'][1] + n['caret'][2] / 2
        top, h = j['act'][1] - lifted(n), j['act'][2]
        d = 0 if top - 3 <= cy <= top + h + 3 else (cy - (top + h / 2))
        flags.append((n['t'], d if abs(d) > 3 else None))
    r = [x for x in runs(flags) if x[1] - x[0] > 120]
    for a, b, v in r: print(f'   {(a - t0) / 1000:7.3f}–{(b - t0) / 1000:7.3f}s  {b - a:5.0f} мс  на {v:+.1f}px')
    print(f'   разом: {len(r)}')

    print('— ПОЛЕ: у фокусі, але не видно')
    flags = []
    for j in js:
        t = j['t']; n = at(native, t)
        if t < t0 or not j.get('act') or not n or kb_at(t) == 0: flags.append((t, None)); continue
        H = max(x['frame'][0] + x['frame'][1] for x in native if x['frame'])
        visible_bottom = min(n['pres'][0] + n['pres'][1], H - kb_at(t)) - n['pres'][0]
        top = j['act'][1] - lifted(n)
        bottom = top + min(j['act'][2], 40)
        bad = bottom - visible_bottom if bottom > visible_bottom + 2 else (top - 44 if top < 40 else None)
        flags.append((t, bad))
    r = runs(flags)
    for a, b, v in r: print(f'   {(a - t0) / 1000:7.3f}–{(b - t0) / 1000:7.3f}s  {b - a:5.0f} мс  {"під клавіатурою на" if v > 0 else "під шапкою на"} {abs(v):.0f}px')
    print(f'   разом: {len(r)}')

    print('— МАСШТАБ: сторінку збільшено')
    r = runs([(j['t'], j['vv'][3] if j.get('vv') and abs(j['vv'][3] - 1) > 0.01 else None) for j in js if j['t'] >= t0])
    for a, b, v in r: print(f'   {(a - t0) / 1000:7.3f}–{(b - t0) / 1000:7.3f}s  {b - a:5.0f} мс  до ×{v:.2f}')
    print(f'   разом: {len(r)}')

    print('— ВИСОТА: екран нижчий, ніж був')
    full = max((px(j['tgvh']) for j in js), default=0)
    r = runs([(j['t'], full - px(j['tgvh']) if full - px(j['tgvh']) > 2 else None) for j in js if j['t'] >= t0])
    for a, b, v in r: print(f'   {(a - t0) / 1000:7.3f}–{(b - t0) / 1000:7.3f}s  {b - a:5.0f} мс  на {v:.0f}px із {full:.0f}')
    print(f'   разом: {len(r)}')

    video = path[:-4] + '.mp4'
    if not os.path.exists(video): return
    try:
        import numpy as np
        from PIL import Image
    except ImportError:
        print('(відео пропущено: немає numpy/Pillow)'); return
    d = os.path.join(os.path.dirname(path), '_frames_' + os.path.basename(path)[:-4])
    if not os.path.isdir(d):
        os.makedirs(d)
        subprocess.run(['ffmpeg', '-v', 'error', '-y', '-i', video, '-fps_mode', 'passthrough', '-enc_time_base', '-1', os.path.join(d, 'f%05d.png')], check=True)
    info = next((s for t, k, s in events if k == 'INFO'), '')
    m = re.search(r'екран ([\d.]+)x([\d.]+) top=([\d.]+)', info)
    W, H, top = (float(m[1]), float(m[2]), float(m[3])) if m else (390, 844, 125)
    frames = []
    # У кадрі лише 20 молодших бітів часу, тож він «перекручується» кожні 2.3 год — буває й посеред сценарію.
    lo, hi, lap = rows[0][0] - 2000, rows[-1][0] + 2000, (1 << BITS) * 8.0
    for f in sorted(x for x in os.listdir(d) if x.endswith('.png')):
        im = np.asarray(Image.open(os.path.join(d, f)).convert('RGB')).astype(int)
        sc = im.shape[1] / W
        y = int((top - 12) * sc); w = (W - 40) / BITS
        v = 0
        for i in range(BITS): v = (v << 1) | int(im[y, int((20 + (i + .5) * w) * sc)].mean() > 128)
        ms = v * 8.0 + lap * math.ceil((lo - v * 8.0) / lap)
        a = im[int(top * sc) + 2:, 4:-4:6]
        def tallest(flags):
            best, s = 0, None
            for y2, b in enumerate(list(flags) + [False]):
                if b and s is None: s = y2
                if not b and s is not None: best = max(best, y2 - s); s = None
            return best / sc
        dark = (a.max(axis=2) <= 24).mean(axis=1) > 0.985
        # Рядок вмісту однаковим не буває: картка й поле екрана різного кольору. Допуск 7 — шум H.264.
        flat = (a.max(axis=1) - a.min(axis=1)).max(axis=1) <= 7
        if ms <= hi: frames.append((ms, tallest(dark), f, tallest(flat)))
    frames = in_order(frames)
    json.dump({'t0': t0, 'frames': frames, 'top': top, 'W': W, 'H': H}, open(os.path.join(d, 'index.json'), 'w'))
    print('— ЧОРНЕ: смуга в кадрах відео (≥ 24px)')
    r = runs([(fr[0], fr[1] if fr[1] >= 24 else None) for fr in frames if fr[0] >= t0])
    for a, b, v in r: print(f'   {(a - t0) / 1000:7.3f}–{(b - t0) / 1000:7.3f}s  {b - a:5.0f} мс  до {v:.0f}px')
    print(f'   разом: {len(r)}  ({len(frames)} кадрів)')
    print('— ПОРОЖНЄ: смуга одного кольору (≥ 60px; низ цифрової клавіатури — до 46)')
    r = runs([(fr[0], fr[3] if fr[3] >= 60 else None) for fr in frames if fr[0] >= t0])
    for a, b, v in r: print(f'   {(a - t0) / 1000:7.3f}–{(b - t0) / 1000:7.3f}s  {b - a:5.0f} мс  до {v:.0f}px')
    print(f'   разом: {len(r)}')

    if '--strip' in sys.argv:
        i = sys.argv.index('--strip'); a, b, out = float(sys.argv[i + 1]), float(sys.argv[i + 2]), sys.argv[i + 3]
        pick = [(fr[0], fr[2]) for fr in frames if a <= (fr[0] - t0) / 1000 <= b]
        step = max(1, len(pick) // 26); pick = pick[::step][:28]
        from PIL import ImageDraw
        tw = 180; ims = []
        for ms, f in pick:
            im = Image.open(os.path.join(d, f)).convert('RGB'); im = im.resize((tw, int(im.height * tw / im.width)))
            ImageDraw.Draw(im).text((4, 2), f'{(ms - t0) / 1000:.3f}', fill=(255, 255, 0)); ims.append(im)
        if ims:
            cols = 14; h = ims[0].height; rowsn = (len(ims) + cols - 1) // cols
            sh = Image.new('RGB', (cols * (tw + 4), rowsn * (h + 4)), (120, 0, 0))
            for k, im in enumerate(ims): sh.paste(im, ((k % cols) * (tw + 4), (k // cols) * (h + 4)))
            sh.save(out); print('кадри →', out)

main()
