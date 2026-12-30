import { test, expect, type Page } from '@playwright/test'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { ALL_GROUPS } from './helpers/screens'
import { EXTRA_GROUPS } from './helpers/extraStates'
import { DEVICES, deviceContext } from './helpers/devices'
import { installIosKeyboard, IosKeyboard, keyboardState, KB_IOS26 } from './helpers/iosKeyboard'
import { settleToasts } from './helpers/contrast'

/**
 * ІНСТРУМЕНТ: КОЖНЕ поле КОЖНОГО екрана × цикл клавіатури iOS (стрічка — `helpers/iosKeyboard.ts`).
 *
 *   CI=1 PERF=1 SHOTS_DIR=<тека> npx playwright test _keyboard-sweep --workers=4 --trace off
 *   SIZES=375x540,390x719  ONLY=rent-property  — звузити
 *
 * Поле ставиться туди, де його побачить і торкнеться людина: якомога нижче на екрані (найгірший випадок —
 * саме там його накриває клавіатура). Далі: підйом → чи впорались ми до того, як Telegram прокрутить
 * вебвʼю сам → стиснення → чи видно поле → закриття → чи повернувся екран рівно туди, де був.
 */
const TEXT = 'input:not([type=checkbox]):not([type=radio]):not([type=file]):not([type=date]):not([type=range]):not([type=button]):not([type=submit]),textarea'
const SIZES = (process.env.SIZES ?? '375x540,390x719').split(',').map((s) => s.split('x').map(Number) as [number, number])
const ONLY = process.env.ONLY?.split(',')
const DIR = process.env.SHOTS_DIR

interface Row { step: string; field: string; numeric: boolean; native: number | null; problem: string[]; before: number }

async function fields(page: Page) {
  return page.evaluate((sel) => [...document.querySelectorAll<HTMLInputElement>(sel)]
    .map((el, i) => ({ i, name: el.getAttribute('aria-label') ?? el.placeholder, numeric: /numeric|decimal|tel/.test(el.inputMode || el.type), off: el.disabled || el.readOnly, vis: el.offsetParent !== null }))
    .filter((f) => !f.off && f.vis), TEXT)
}

// Шматками по 6 кроків: паралельні воркери ділять роботу, а не чекають на найдовшу роль.
const CHUNK = 6
const PARTS = [...ALL_GROUPS, ...EXTRA_GROUPS].flatMap((g) =>
  Array.from({ length: Math.ceil(g.screens.length / CHUNK) }, (_, i) => ({ ...g, part: i + 1, screens: g.screens.slice(i * CHUNK, (i + 1) * CHUNK) })))

for (const [w, h] of SIZES) {
  for (const group of PARTS) {
    if (ONLY && !group.screens.some((x) => ONLY.includes(x.label))) continue
    test(`${w}×${h} · ${group.role} ${group.part}`, async ({ browser }) => {
      test.setTimeout(1_200_000)
      const rows: Row[] = []
      let visited = 0
      const dev = { ...DEVICES[1], width: w, height: h, dsf: 1 }
      for (const step of group.screens) {
        if (ONLY && !ONLY.includes(step.label)) continue
        const ctx = await browser.newContext(deviceContext(dev))
        const page = await ctx.newPage()
        await group.fixtures(page, 'ios')
        await installIosKeyboard(page)
        // Один крок читає сховище ДО свого goto (в обході він не перший) — друга спроба вже на сторінці застосунку.
        try { await step.go(page).catch(async () => { await page.goto('/'); await step.go(page) }) } catch (e) { rows.push({ step: step.label, field: '—', numeric: false, native: null, before: 0, problem: [`екран не відкрився: ${String(e).slice(0, 80)}`] }); await ctx.close(); continue }
        await settleToasts(page)
        visited++
        const list = await fields(page)
        const kb = new IosKeyboard(page)
        await kb.ready()
        for (const f of list) {
          const loc = page.locator(TEXT).nth(f.i)
          // Під шитом дій лежить екран зі своїм пошуком — до нього людина не дотягнеться.
          const reachable = await loc.evaluate((el) => {
            el.scrollIntoView({ block: 'center' })
            const r = el.getBoundingClientRect()
            const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)
            return !!hit && (el === hit || el.contains(hit) || hit.contains(el))
          })
          if (!reachable) continue
          // Якомога нижче: прокручуємо так, щоб низ поля стояв над нижнім хромом.
          const before = await loc.evaluate((el) => {
            let box: HTMLElement | null = el.parentElement
            while (box && !/auto|scroll/.test(getComputedStyle(box).overflowY)) box = box.parentElement
            const chrome = [...document.querySelectorAll('.tabbar,.fbtn,.mbtn:not(.mbtn-flow)')].map((c) => c.getBoundingClientRect().top)
            const limit = Math.min(window.innerHeight, ...chrome) - 8
            if (box) box.scrollTop += el.getBoundingClientRect().bottom - limit
            const r = el.getBoundingClientRect()
            return { bottom: Math.round(r.bottom), scroll: box?.scrollTop ?? 0 }
          })
          await page.waitForTimeout(30)
          await loc.evaluate((el: HTMLElement) => el.focus({ preventScroll: true }))
          const px = f.numeric ? KB_IOS26.numeric : KB_IOS26.text
          const native = await kb.open(px)
          await page.waitForTimeout(60)
          const s = await keyboardState(page)
          const problem: string[] = []
          if (native !== null) problem.push(`Telegram прокрутив би сам (поле на ${native})`)
          if (!s.docked) problem.push('стан не kb-docked')
          if (s.cover !== 0) problem.push(`відступ ${s.cover} після стиснення`)
          if (s.shell !== kb.full - px) problem.push(`оболонка ${s.shell} замість ${kb.full - px}`)
          if (s.field && s.field.bottom > s.shell - 4) problem.push(`поле під клавіатурою: низ ${s.field.bottom} з ${s.shell}`)
          if (s.field && s.field.top < s.header) problem.push(`поле під шапкою: верх ${s.field.top}, шапка ${s.header}`)
          if (s.docScroll || s.rootScroll) problem.push(`прокручено документ ${s.docScroll}/${s.rootScroll}`)
          if (DIR && (problem.length || f.i === list[0].i)) {
            mkdirSync(DIR, { recursive: true })
            await page.screenshot({ path: join(DIR, `${w}-${step.label}-${f.i}.png`) })
          }
          await kb.close()
          const c = await keyboardState(page)
          if (c.cover !== 0) problem.push(`закриття: відступ ${c.cover}`)
          if (c.shell !== kb.full) problem.push(`закриття: оболонка ${c.shell}`)
          await kb.settled()
          rows.push({ step: step.label, field: f.name, numeric: f.numeric, native, problem, before: before.bottom })
        }
        await ctx.close()
      }
      const bad = rows.filter((r) => r.problem.length)
      console.log(`\n${w}×${h} ${group.role} ${group.part}: екранів ${visited}, полів ${rows.length}, з проблемою ${bad.length}`)
      for (const r of bad) console.log(`  ✗ ${r.step} · ${r.field} (до тапу низ ${r.before}): ${r.problem.join('; ')}`)
      if (DIR) { mkdirSync(DIR, { recursive: true }); writeFileSync(join(DIR, `${w}-${group.role}-${group.part}.json`), JSON.stringify(rows, null, 1)) }
      expect(visited, 'обхід порожній').toBeGreaterThan(ONLY ? -1 : 0)
    })
  }
}
