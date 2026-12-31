import { describe, it, expect } from 'vitest'
import { ScrollHide } from '@/lib/scrollHide'

const page = (y: number, max = 1000) => ({ scrollTop: y, scrollHeight: max + 600, clientHeight: 600 })
const run = (ys: number[], max?: number) => {
  const s = new ScrollHide(page(0, max))
  return ys.map((y) => s.update(page(y, max)))
}

describe('ScrollHide — шапка й кнопка «створити»', () => {
  it('вниз — ховає лише після осмисленого руху, вгору — повертає майже одразу', () => {
    expect(run([30, 41, 300, 295, 289])).toEqual([false, true, true, true, false])
  })

  it('повільне гортання дрібними кроками теж набирає поріг', () => {
    expect(run([10, 20, 35, 50, 61])).toEqual([false, false, false, false, true])
  })

  it('пружина iOS внизу сторінки не читається як жест угору', () => {
    // Палець відпустили в самому низу: позиція вилітає за межу на 90px і вертається.
    expect(run([500, 1000, 1090, 1040, 1000], 1000)).toEqual([true, true, true, true, true])
  })

  it('пружина вгорі: відʼємна позиція — це верх', () => {
    expect(run([200, -60, 0])).toEqual([true, false, false])
  })

  it('екран, який майже не гортається, шапку не ховає', () => {
    expect(run([20, 35, 80], 35)).toEqual([false, false, false])
  })

  it('`keep`: під клавіатурою не ховає, але показати може', () => {
    const s = new ScrollHide(page(0))
    expect(s.update(page(300), true)).toBe(false)
    expect(s.update(page(600))).toBe(true)
    expect(s.update(page(560), true)).toBe(false)
  })
})
