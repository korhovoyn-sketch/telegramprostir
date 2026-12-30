import { describe, it, expect } from 'vitest'
import { ViewportModel, KB_MIN, type ViewportSignals, type ViewportView } from '@/lib/viewportModel'

/**
 * Модель висоти й клавіатури проти ЗАПИСАНИХ послідовностей подій.
 *
 * Три фікси поспіль лікували не те, бо тести моделювали стани, яких на пристрої не буває: вікно й
 * visualViewport мінялись разом, клавіатура «відкривалась» без поля у фокусі. Числа й порядок подій тут —
 * зі справжнього WebKit (симулятори iPhone, tests/ios), а не з уяви. Новий режим клієнта = нова стрічка тут.
 */

type Step =
  | { at: number; focus: boolean }
  | { at: number; tg: number; stable?: number }
  | { at: number; win: number; width?: number }
  | { at: number; vv: number }

/** Програє стрічку й повертає стан після КОЖНОЇ події — рівно тих, на які реагує застосунок. */
function play(start: { width?: number; h: number; tg?: number }, steps: Step[]) {
  const s: ViewportSignals = {
    width: start.width ?? 390, layoutH: start.h, visualH: start.h,
    tgH: start.tg ?? start.h, tgStableH: start.tg ?? start.h, typing: false,
  }
  const m = new ViewportModel()
  m.reported(s)
  const out: (ViewportView & { at: number; layoutH: number })[] = [{ at: 0, layoutH: s.layoutH, ...m.resolve(s) }]
  for (const e of steps) {
    if ('focus' in e) s.typing = e.focus
    if ('win' in e) { s.layoutH = e.win; if (e.width) s.width = e.width }
    if ('vv' in e) s.visualH = e.vv
    if ('tg' in e) { s.tgH = e.tg; s.tgStableH = e.stable ?? e.tg; m.reported(s) }
    out.push({ at: e.at, layoutH: s.layoutH, ...m.resolve(s) })
  }
  return { out, last: out[out.length - 1], model: m, signals: s }
}

const FULL = 719
/** iPhone 17e, iOS 26.5: літерна клавіатура 335, цифрова 308 (висота вебвʼю 384 і 411). */
const OPEN: Step[] = [
  { at: 0, focus: true }, { at: 480, tg: 384 }, { at: 880, win: 384 }, { at: 881, vv: 384 },
]
const SWITCH: Step[] = [
  { at: 2000, focus: false }, { at: 2001, focus: true }, { at: 2140, tg: 411 }, { at: 2490, win: 411 }, { at: 2491, vv: 411 },
]
/** Закриття: вікно виросло, а visualViewport ще 536 мс показує клавіатуру, якої вже немає. */
const CLOSE: Step[] = [
  { at: 5000, focus: false }, { at: 5056, tg: FULL }, { at: 5237, win: FULL }, { at: 5773, vv: FULL },
]

describe('iPhone: стрічки зі справжнього WebKit', () => {
  it('ВІДКРИТТЯ: видима частина правильна ОДРАЗУ зі звітом, а не через 0.4 с разом із вікном', () => {
    const { out } = play({ h: FULL }, OPEN)
    const [, focus, report, win, vv] = out
    expect(focus).toMatchObject({ open: false, shellH: FULL, coverH: 0 })
    // Клавіатура ще накриває сторінку: оболонка повна, знизу під клавіатурою 335.
    expect(report).toMatchObject({ open: true, shellH: FULL, visibleH: 384, coverH: 335 })
    // Вебвʼю стиснулось: ту саму видиму частину тепер дає вікно — накривати більше нічого.
    expect(win).toMatchObject({ open: true, shellH: 384, visibleH: 384, coverH: 0 })
    expect(vv).toMatchObject({ open: true, shellH: 384, visibleH: 384, coverH: 0 })
    expect(out.every((s) => s.fullH === FULL), 'мірило фону попливло під клавіатуру').toBe(true)
  })

  it('ЗАКРИТТЯ: жодної миті не вважаємо, що знизу лежить клавіатура (чорна плита 308–335px)', () => {
    const { out } = play({ h: FULL }, [...OPEN, ...CLOSE])
    const closing = out.filter((s) => s.at >= 5000)
    expect(closing).toHaveLength(4)
    for (const s of closing) {
      expect(s, `t=${s.at}`).toMatchObject({ open: false, coverH: 0, shellH: FULL, fullH: FULL })
    }
  })

  it('ЗМІНА літерної на цифрову: оболонка йде за звітом, нічого не стрибає й не «закривається»', () => {
    const { out } = play({ h: FULL }, [...OPEN, ...SWITCH.filter((e) => !('focus' in e))])
    const sw = out.filter((s) => s.at >= 2000)
    for (const s of sw) expect(s, `t=${s.at}`).toMatchObject({ open: true, coverH: 0, shellH: 411, visibleH: 411 })
  })

  it('ЗМІНА цифрової на літерну: зайві 27px під вищою клавіатурою видно як накриті, доки вікно не стиснеться', () => {
    const { out } = play({ h: FULL }, [
      ...OPEN, ...SWITCH.filter((e) => !('focus' in e)), { at: 4000, tg: 384 }, { at: 4350, win: 384 }, { at: 4351, vv: 384 },
    ])
    expect(out.find((s) => s.at === 4000)).toMatchObject({ open: true, shellH: 411, visibleH: 384, coverH: 27 })
    expect(out.find((s) => s.at === 4350)).toMatchObject({ open: true, shellH: 384, visibleH: 384, coverH: 0 })
  })

  it('iOS 18.6: інші висоти, той самий порядок', () => {
    const { out } = play({ h: FULL }, [
      { at: 0, focus: true }, { at: 100, tg: 383 }, { at: 500, win: 383 }, { at: 501, vv: 383 },
      { at: 3000, focus: false }, { at: 3010, tg: FULL }, { at: 3075, win: FULL }, { at: 3530, vv: FULL },
    ])
    expect(Math.max(...out.filter((s) => s.at >= 3000).map((s) => s.coverH))).toBe(0)
    expect(out.find((s) => s.at === 100)).toMatchObject({ coverH: 336, visibleH: 383 })
  })

  it('поле зникло разом з екраном: WebKit focusout не шле, закриття бачимо зі звіту', () => {
    const { out } = play({ h: FULL }, [...OPEN, { at: 5000, focus: false }, { at: 5000, tg: FULL }, { at: 5180, win: FULL }])
    expect(out.at(-1)).toMatchObject({ open: false, shellH: FULL, coverH: 0 })
  })
})

describe('Android: вебвʼю стискається одразу', () => {
  it('вікно раніше за звіт — та сама видима частина, без подвійного віднімання', () => {
    const { out } = play({ width: 412, h: 760 }, [
      { at: 0, focus: true }, { at: 200, win: 460 }, { at: 201, vv: 460 }, { at: 230, tg: 460 },
    ])
    for (const s of out.filter((x) => x.at >= 200)) expect(s).toMatchObject({ open: true, shellH: 460, visibleH: 460, coverH: 0 })
  })

  it('кнопка «Назад» ховає клавіатуру, а поле лишається у фокусі — екран повертається', () => {
    const { out } = play({ width: 412, h: 760 }, [
      { at: 0, focus: true }, { at: 200, win: 460 }, { at: 230, tg: 460 },
      { at: 4000, win: 760 }, { at: 4001, vv: 760 }, { at: 4030, tg: 760 },
      // Тап по тому самому полю: focusin не приходить, клавіатура — так.
      { at: 6000, win: 460 }, { at: 6030, tg: 460 },
    ])
    expect(out.find((s) => s.at === 4000), 'вікно виросло раніше за звіт').toMatchObject({ open: false, shellH: 760, coverH: 0 })
    expect(out.find((s) => s.at === 4030)).toMatchObject({ open: false, shellH: 760 })
    expect(out.at(-1)).toMatchObject({ open: true, shellH: 460, coverH: 0 })
  })

  it('висота їде кількома звітами (анімація клавіатури) — видима частина йде слідом', () => {
    const heights = [700, 610, 520, 460]
    const { out } = play({ width: 412, h: 760 }, [
      { at: 0, focus: true }, ...heights.flatMap((h, i): Step[] => [{ at: 100 + i * 20, win: h }, { at: 101 + i * 20, tg: h, stable: i === 3 ? h : 760 }]),
    ])
    expect(out.at(-1)).toMatchObject({ open: true, shellH: 460, visibleH: 460, coverH: 0, fullH: 760 })
    expect(Math.max(...out.map((s) => s.coverH)), 'стиснене вебвʼю не накрите нічим').toBe(0)
  })
})

describe('клієнт, що накриває сторінку й нічого не звітує', () => {
  it('висоту клавіатури дає visualViewport — і лише поки поле у фокусі', () => {
    const { out } = play({ h: 700, tg: 0 }, [
      { at: 0, focus: true }, { at: 300, vv: 380 }, { at: 3000, focus: false }, { at: 3500, vv: 700 },
    ])
    expect(out.find((s) => s.at === 300)).toMatchObject({ open: true, shellH: 700, visibleH: 380, coverH: 320 })
    expect(out.find((s) => s.at === 3000), 'visualViewport відстає — без поля у фокусі йому не віримо').toMatchObject({ open: false, coverH: 0 })
  })

  it('без поля у фокусі клавіатури немає, хоч що показують цифри', () => {
    const { out } = play({ h: 700, tg: 0 }, [{ at: 0, vv: 380 }, { at: 1, win: 700 }])
    for (const s of out) expect(s).toMatchObject({ open: false, coverH: 0 })
  })
})

describe('межі', () => {
  it('рядок підказок чи панель апаратної клавіатури — не клавіатура', () => {
    const { out } = play({ h: FULL }, [{ at: 0, focus: true }, { at: 100, tg: FULL - 69 }, { at: 500, win: FULL - 69 }])
    for (const s of out) expect(s).toMatchObject({ open: false, coverH: 0 })
    expect(69).toBeLessThan(KB_MIN)
  })

  it('клієнт НЕДОрапортовує висоту — оболонка не коротша за вікно', () => {
    expect(play({ h: 667, tg: 568 }, []).last).toMatchObject({ shellH: 667, fullH: 667, coverH: 0 })
  })

  it('поворот без нового звіту: стара портретна висота не тримає оболонку', () => {
    const { last } = play({ h: FULL }, [{ at: 1000, win: 340, width: 844 }])
    expect(last).toMatchObject({ shellH: 340, fullH: 340, open: false, coverH: 0 })
  })

  it('поворот посеред набору: клавіатура лишається відкритою, друга не віднімається', () => {
    const { out } = play({ h: FULL }, [...OPEN, { at: 3000, win: 180, width: 844 }, { at: 3001, vv: 180 }, { at: 3050, tg: 180 }])
    for (const s of out.filter((x) => x.at >= 3000)) expect(s).toMatchObject({ open: true, shellH: 180, coverH: 0 })
  })

  it('звіт про повну висоту не прийшов — після паузи віримо вікну', () => {
    const { model, signals } = play({ h: FULL }, [...OPEN, { at: 5000, focus: false }])
    signals.layoutH = 640; signals.visualH = 640
    expect(model.resolve(signals).shellH, 'ще чекаємо звіту').toBe(FULL)
    model.settle()
    expect(model.resolve(signals)).toMatchObject({ shellH: 640, fullH: 640, coverH: 0 })
  })
})
