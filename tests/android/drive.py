#!/usr/bin/env python3
"""Водій емулятора: справжні тапи (`adb input`) по справжніх полях і перевірка після кожного.

    python3 tests/android/drive.py <журнал> <edit|rent|search|aside>

Координати полів сторінка пише сама (рядки `F` від tests/keyboard/page.js): дерево доступності WebView
вмикає в рушії інші гілки коду, а тут перевіряємо те, що бачить звичайна людина.
Код виходу 1 — якщо хоч одна перевірка не пройшла.
"""
import json, os, re, subprocess, sys, time
from urllib.parse import quote

LOG, SCENARIO = sys.argv[1], sys.argv[2]
KB_MIN = 120  # як у src/lib/viewportModel.ts


def adb(*a):
    return subprocess.run(['adb', *a], capture_output=True, text=True).stdout


class Trace:
    """Журнал, що росте: останній стан сторінки (J), полів (F), рамки (N) і клавіатури (KB)."""
    def __init__(self, path):
        self.f = open(path, encoding='utf-8', errors='replace')
        self.rest = ''
        self.density = 1.0
        self.screen = (0.0, 0.0)
        self.fields, self.frame, self.js, self.kb = [], None, None, 0.0
        self.worst = {}

    def pump(self):
        data = self.rest + self.f.read()
        *lines, self.rest = data.split('\n')
        for line in lines:
            m = re.match(r'^[\d.]+ (\S+) (.*)$', line)
            if not m:
                continue
            k, s = m[1], m[2]
            if k == 'F': self.fields = json.loads(s)
            elif k == 'N': self.frame = [float(x) for x in re.search(r'frame=([-\d.]+):([-\d.]+)', s).groups()] + [float(re.search(r'off=([-\d.]+)', s)[1])]
            elif k == 'KB' and s.startswith('willChange'): self.kb = float(s.split('h=')[1])
            elif k == 'INFO':
                print(s)
                self.density = float(re.search(r'density=([\d.]+)', s)[1])
                self.screen = tuple(float(x) for x in re.search(r'екран ([\d.]+)x([\d.]+)', s).groups())
            elif k in ('CRASH', 'NAVFAIL', 'BRIDGE'): print(f'::warning::{k} {s}')
            elif k == 'J':
                j = json.loads(s)
                for _, name, val in j.pop('ev', []):
                    if name.startswith('JS'): print(f'::warning::{name} {val}')
                self.js = j
                # Найгірший кадр РУХУ, а не лише спокій: саме тут екран «стрибає».
                for key, v in (('екран зсунуто', j['root'][0] if j.get('root') else 0), ('документ прокручено', j['sy']), ('оболонку прокручено', j.get('rst') or 0), ('visualViewport зсунуто', j['vv'][2] if j.get('vv') else 0)):
                    if abs(v) > abs(self.worst.get(key, 0)): self.worst[key] = v
        return self

    def field(self, name):
        self.pump()
        return next((f for f in self.fields if f[0] == name), None)


T = Trace(LOG)
bad = []


def settle(seconds=1.8):
    time.sleep(seconds)
    T.pump()


def until_calm(check, limit=8.0):
    """Перевіряти, доки зійдеться або вийде час: перший показ клавіатури на емуляторі триває секунди.
    Рух між станами міряється окремо — покадрово (`worst` і analyze.py)."""
    end = time.time() + limit
    while True:
        time.sleep(0.5)
        T.pump()
        p = check()
        if not p:
            time.sleep(0.8); T.pump()   # не проскочив — стоїть
            p = check()
            if not p: return p
        if time.time() > end: return p


class HostGone(Exception):
    """Хост зник з екрана: на раннері таке буває, і до застосунку це не стосується."""


def report(step, problems):
    if problems and 'app.prostir.kb' not in on_top():
        print(f'::warning::{SCENARIO} · {step}: хоста немає на екрані ({on_top()[:120]})')
        print(adb('shell', 'dumpsys', 'activity', 'exit-info', 'app.prostir.kb')[:1500], adb('logcat', '-b', 'crash', '-d')[-2500:])
        raise HostGone
    print(f'  {"ПРОБЛЕМА" if problems else "ок":9s}{step}' + (': ' + '; '.join(problems) if problems else ''), flush=True)
    bad.extend(f'{step}: {p}' for p in problems)
    if problems: print(f'::error::{SCENARIO} · {step}: {"; ".join(problems)}')


def on_top():
    m = re.search(r'topResumedActivity.*', adb('shell', 'dumpsys', 'activity', 'activities'))
    return m[0] if m else '?'


def start(nav, first):
    """Відкрити екран. Не відкрився — причина (журнал падінь) і одна повторна спроба: емулятор на раннері теж падає."""
    for attempt in (1, 2):
        T.fields = []
        adb('shell', 'am', 'force-stop', 'app.prostir.kb')
        adb('logcat', '-b', 'crash', '-c')
        adb('shell', 'am', 'start', '-W', '-n', 'app.prostir.kb/.Main', '--es', 'nav', quote('|'.join(nav), safe=''), '--es', 'opts', 'lite')
        for _ in range(150):
            if T.field(first):
                settle(2.5)
                return
            time.sleep(0.3)
        print(f'::warning::{SCENARIO}: екран не відкрився, спроба {attempt} ({first}); на екрані: {on_top()[:120]}')
        print(adb('logcat', '-b', 'crash', '-d')[-3000:])
    print(f'::error::{SCENARIO}: екран не відкрився двічі')
    sys.exit(1)


def tap(name):
    f = T.field(name)
    if not f: report(f'тап «{name}»', ['поля немає на екрані']); return
    x, y = f[1] + f[3] / 2, f[2] + min(f[4], 60) / 2
    if not (0 < y < T.frame[1]): report(f'тап «{name}»', [f'поле поза видимим екраном: y={y:.0f} із {T.frame[1]:.0f}']); return
    adb('shell', 'input', 'tap', str(round(x * T.density)), str(round((T.frame[0] + y) * T.density)))


def tap_at(x, y):
    adb('shell', 'input', 'tap', str(round(x * T.density)), str(round((T.frame[0] + y) * T.density)))


def swipe(y1, y2, ms=350):
    # Поле екрана ліворуч від карток: під навантаженням емулятор інколи бере початок свайпу за тап, і
    # посеред форми він відкривав би клавіатуру не тому полю.
    x = 6 * T.density
    adb('shell', 'input', 'swipe', *[str(round(v)) for v in (x, (T.frame[0] + y1) * T.density, x, (T.frame[0] + y2) * T.density, ms)])
    settle(1.2)


def px(v): return float(v[:-2]) if v and v.endswith('px') else 0.0


def common():
    j, p = T.js, []
    if abs(j['root'][0]) > 1: p.append(f'екран зсунуто на {j["root"][0]}px')
    if j['sy'] or (j.get('rst') or 0) or T.frame[2]: p.append(f'прокручено не вміст: документ {j["sy"]}, оболонка {j.get("rst")}, вебвʼю {T.frame[2]}')
    if j.get('vv') and (j['vv'][2] or j['vv'][3] != 1): p.append(f'visualViewport: зсув {j["vv"][2]}, масштаб {j["vv"][3]}')
    if abs(j['ih'] - T.frame[1]) > 1.5: p.append(f'innerHeight {j["ih"]} ≠ рамка {T.frame[1]}')
    return p


def opened(name, step=None):
    def check():
        j, p = T.js, common()
        if T.kb < KB_MIN: p.append('клавіатура не відкрилась')
        if not j.get('act') or j['act'][0] != name: p.append(f'у фокусі не те поле: {j.get("act")}')
        else:
            top, bottom = j['act'][1], j['act'][1] + min(j['act'][2], 40)
            if bottom > j['ih'] + 1: p.append(f'поле під клавіатурою на {bottom - j["ih"]:.0f}px')
            if top < 44: p.append(f'поле під шапкою: top={top}')
        if 'kb-open' not in j['cls']: p.append('застосунок не знає про клавіатуру')
        full, cover = px(j['tgvh']), px(j['kbh'])
        if abs(full - cover - j['ih']) > 2: p.append(f'висота: екран {full}, під клавіатурою {cover}, видно {j["ih"]}')
        return p
    report(step or f'відкрито «{name}»', until_calm(check))


def closed(step):
    def check():
        j, p = T.js, common()
        if T.kb > 0: p.append('клавіатура не закрилась')
        if 'kb-open' in j['cls']: p.append('застосунок вважає клавіатуру відкритою')
        if px(j['kbh']) != 0: p.append(f'відступ під клавіатуру лишився: {j["kbh"]}')
        if abs(px(j['tgvh']) - j['ih']) > 1.5: p.append(f'екран {j["tgvh"]} ≠ вікно {j["ih"]}')
        return p
    report(step, until_calm(check))


def text(s): adb('shell', 'input', 'text', s); time.sleep(0.6)
def back(): adb('shell', 'input', 'keyevent', '4')
def done_key():
    """Клавіша «✓» самої клавіатури (правий нижній кут). Не `keyevent 66`: натискання повз клавіатуру приходить
    посеред незавершеного слова, чого на телефоні не буває."""
    w, h = T.screen
    adb('shell', 'input', 'tap', str(round((w - 32) * T.density)), str(round((h - 78) * T.density)))
def outside(): tap_at(4, 70)


def into_view(name, low=0.75):
    """Прокрутити пальцем, доки поле не стане у видимій частині."""
    for _ in range(8):
        f = T.field(name)
        if f and 90 < f[2] < T.frame[1] * low: return
        h = T.frame[1]
        swipe(h * 0.6, h * 0.3) if not f or f[2] >= T.frame[1] * low else swipe(h * 0.4, h * 0.7)


def edit():
    start(['БЦ Рубін', 'Офіс 102', '@Редагувати обʼєкт'], 'Назва обʼєкта')
    tap('Назва обʼєкта'); opened('Назва обʼєкта'); text('1')
    back(); closed('«Назад» ховає клавіатуру, фокус лишається')
    tap('Назва обʼєкта'); opened('Назва обʼєкта', 'те саме поле ще раз після «Назад»')
    into_view('Корисна площа, м²')
    tap('Корисна площа, м²'); opened('Корисна площа, м²', 'літерна → цифрова'); text('4')
    tap('Розрахункова площа, м²'); opened('Розрахункова площа, м²')
    outside(); closed('тап повз поле')
    into_view('Опис обʼєкта', 0.95)
    tap('Опис обʼєкта'); opened('Опис обʼєкта', 'опис унизу форми'); text('Test'); opened('Опис обʼєкта', 'опис після набору')
    back(); closed('«Назад» з опису')


def rent():
    start(['БЦ Рубін', 'Офіс 102', 'Здати в оренду'], 'Орендар')
    tap('Орендар'); opened('Орендар'); text('Pro')
    into_view('Орендна ставка', 0.95)
    tap('Орендна ставка'); opened('Орендна ставка'); text('88')
    into_view('Ставка експлуатаційних', 0.95)
    tap('Ставка експлуатаційних'); opened('Ставка експлуатаційних')
    outside(); closed('тап повз поле')
    into_view('Орендар')
    tap('Орендар'); opened('Орендар', 'орендар удруге'); text('Pro')
    done_key(); closed('клавіша «Готово» на незавершеному слові')


def search():
    start(['БЦ Рубін'], 'Пошук обʼєкта...')
    tap('Пошук обʼєкта...'); opened('Пошук обʼєкта...'); text('102')
    opened('Пошук обʼєкта...', 'пошук після набору')
    outside(); closed('тап повз поле')


def aside():
    """Те, що трапляється посеред набору: календар замість клавіатури, вихід із застосунку й повернення."""
    start(['БЦ Рубін', 'Офіс 102', 'Здати в оренду'], 'Орендар')
    tap('Орендар'); opened('Орендар'); text('Pro')
    into_view('Договір від', 0.95)
    tap('Договір від'); closed('дата: відкрито календар, а не клавіатуру')
    back(); closed('календар закрито')
    into_view('Орендна ставка', 0.95)
    tap('Орендна ставка'); opened('Орендна ставка', 'ставка після дати'); text('8')
    adb('shell', 'input', 'keyevent', '3'); time.sleep(2.5)
    adb('shell', 'am', 'start', '--activity-reorder-to-front', '-n', 'app.prostir.kb/.Main'); settle(2.5)
    # Чи поверне система клавіатуру — її справа; екран мусить відповідати тому, що є.
    if T.kb > KB_MIN: opened('Орендна ставка', 'повернулись: клавіатура на місці')
    else: closed('повернулись: клавіатури немає')
    into_view('Орендар')
    tap('Орендар'); opened('Орендар', 'орендар після повернення')
    # Дію натиснули, не ховаючи клавіатури: поле зникає разом з екраном.
    into_view('Здати в оренду', 0.95)
    tap('Здати в оренду'); closed('здано в оренду: екран інший, клавіатури немає')


for attempt in (1, 2):
    try:
        {'edit': edit, 'rent': rent, 'search': search, 'aside': aside}[SCENARIO]()
        break
    except HostGone:
        bad.clear(); T.worst.clear()
        if attempt == 2: print(f'::error::{SCENARIO}: хост зник двічі'); sys.exit(1)
T.pump()
moved = {k: v for k, v in T.worst.items() if abs(v) > 1}
report('жодного стрибка екрана за весь сценарій', [f'{k}: до {v}px' for k, v in moved.items()])
print(f'{SCENARIO}: {"ПРОБЛЕМ " + str(len(bad)) if bad else "усе гаразд"}')
sys.exit(1 if bad else 0)
