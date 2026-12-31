import { test, expect, type Page } from '@playwright/test'
import { ALL_GROUPS } from './helpers/screens'

/**
 * ПОЛЕ ЕКРАНА: жодна пофарбована поверхня (картка, група рядків, поле) не стоїть
 * впритул до краю екрана. Блоки з модалок (`.fld-row`, `.sheet-group`, `.fold-mng`)
 * після переїзду на повноекранні маршрути лягли в `.body` без відступу — на
 * пристрої «майже виходять за екран» (знімок власника, «Здати в оренду», 12/2026).
 * Перевірки контейнерів і контролів цього не бачили: нічого не переповнювало, просто
 * зникло поле. Елементи всередині горизонтального скролера (чипи, плитки) законно
 * виходять за край — їх відкидає перевірка предків.
 * Друга половина — ТЕКСТ без поверхні: його перша версія не бачила за побудовою.
 */
const GUTTER_MIN = 8

async function edgeTouching(page: Page): Promise<{ checked: number; bad: string[] }> {
  return page.evaluate((min) => {
    const vw = document.documentElement.clientWidth
    const bad: string[] = []
    let checked = 0
    const body = document.querySelector('.body')
    if (!body) return { checked, bad }
    const inHScroller = (el: Element) => {
      for (let p = el.parentElement; p && p !== body; p = p.parentElement) {
        const ox = getComputedStyle(p).overflowX
        if (ox === 'auto' || ox === 'scroll') return true
      }
      return false
    }
    body.querySelectorAll<HTMLElement>('*').forEach((el) => {
      const cs = getComputedStyle(el)
      const painted = cs.backgroundColor !== 'rgba(0, 0, 0, 0)' || cs.backgroundImage !== 'none'
        || parseFloat(cs.borderTopWidth) > 0 || cs.boxShadow !== 'none'
      if (!painted || parseFloat(cs.borderTopLeftRadius) <= 0) return
      const r = el.getBoundingClientRect()
      if (r.width < 40 || r.height < 20 || cs.visibility === 'hidden') return
      if (inHScroller(el)) return
      checked++
      if (r.left < min || r.right > vw - min) {
        bad.push(`${(el.className || el.tagName).toString().trim().split(/\s+/).slice(0, 2).join('.')} ${Math.round(r.left)}..${Math.round(r.right)} з ${vw}`)
      }
    })
    // І сам ТЕКСТ: рядок без власного фону (підсумок «Разом на місяць») стояв за 4px від краю, а перевірка
    // поверхонь його не бачила — у нього немає поверхні. Міряємо рядки, як їх розклав рушій.
    const walker = document.createTreeWalker(body, NodeFilter.SHOW_TEXT)
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      const host = n.parentElement
      if (!host || !n.textContent?.trim()) continue
      const cs = getComputedStyle(host)
      if (cs.visibility === 'hidden' || parseFloat(cs.opacity) === 0 || inHScroller(host)) continue
      const range = document.createRange()
      range.selectNodeContents(n)
      for (const r of range.getClientRects()) {
        if (r.width < 4 || r.height < 6) continue
        checked++
        if (r.left < min || r.right > vw - min) bad.push(`текст «${n.textContent.trim().slice(0, 28)}» ${Math.round(r.left)}..${Math.round(r.right)} з ${vw}`)
      }
    }
    return { checked, bad: [...new Set(bad)] }
  }, GUTTER_MIN)
}

for (const group of ALL_GROUPS) {
  test(`поле екрана тримається: ${group.role}`, async ({ page }) => {
    test.setTimeout(240_000)
    await group.fixtures(page)
    const problems: string[] = []
    let checked = 0
    const visited: string[] = []
    for (const step of group.screens) {
      await step.go(page)
      visited.push(step.label)
      await page.waitForTimeout(350)
      const r = await edgeTouching(page)
      checked += r.checked
      for (const b of r.bad) problems.push(`${step.label}: ${b}`)
    }
    expect(visited).toEqual(group.screens.map((s) => s.label))
    // Антивакуум: перевірка справді бачить поверхні, а не порожнечу.
    expect(checked, `${group.role}: перевірено замало поверхонь`).toBeGreaterThan(group.screens.length)
    expect(problems, 'блок стоїть впритул до краю екрана — бракує поля --g3').toEqual([])
  })
}
