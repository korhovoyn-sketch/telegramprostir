import { test, type Browser } from '@playwright/test'
import { ALL_GROUPS, onboardingFixtures } from './helpers/screens'
import { setupApp, DEFAULT_USER } from './helpers/harness'
import { EXTRA_GROUPS } from './helpers/extraStates'
import { DEVICES, deviceContext, type Device } from './helpers/devices'
import { enPage, FIXTURE_DATA } from './helpers/en'
import { controlFit } from './helpers/controlFit'

/**
 * ІНСТРУМЕНТ (не гард): `CI=1 PERF=1 npx playwright test _fit-all --workers=2`
 *
 * КОЖЕН контрол (кнопка, поле, сегмент, перемикач, посилання) на КОЖНОМУ
 * кроці обходу і в станах, яких обхід не відкриває, на 360/375/390 укр. і
 * 360/375 англ. Друкує `FIT …` на кожну знахідку. Критерії — `controlFit`.
 */
test.skip(!process.env.PERF, 'інструмент: PERF=1')

const SE: Device = { name: 'iPhone SE (375)', width: 375, height: 667, dsf: 2, ua: DEVICES[1].ua, platform: 'ios' }
const RUNS: { dev: Device; lang: 'uk' | 'en' }[] = [
  { dev: DEVICES[0], lang: 'uk' }, { dev: SE, lang: 'uk' }, { dev: DEVICES[1], lang: 'uk' },
  { dev: DEVICES[0], lang: 'en' }, { dev: SE, lang: 'en' },
]

/** Дані фікстур поза `FIXTURE_DATA` — лишаються українськими за побудовою. */
const EXTRA_DATA = ['Офіс', 'Склад', 'Подолі', 'Торгов', 'Приміщення', 'Хрещатик', 'Ромашка', 'Перемоги', 'Київ',
  'Микола', 'Олена', 'Коваленко', 'Петренко', 'К.', 'МК', 'ОП', 'вул.', 'просп.', 'ТОВ', 'ФОП']

const ALL = process.env.ONLY_EXTRA ? EXTRA_GROUPS : [...ALL_GROUPS, ...EXTRA_GROUPS]
// ONLY_STEPS=profile,profile-guest — лише ці кроки (для фальсифікації на старому коді).
const only = process.env.ONLY_STEPS?.split(',')
const GROUPS = only ? ALL.map((g) => ({ ...g, screens: g.screens.filter((s) => only.includes(s.label)) })).filter((g) => g.screens.length) : ALL

for (const run of RUNS.filter((r) => !process.env.ONLY_LANG || r.lang === process.env.ONLY_LANG)) {
  test(`контроли: ${run.dev.name} · ${run.lang}`, async ({ browser }: { browser: Browser }) => {
    test.setTimeout(1_200_000)
    let checked = 0
    for (const group of GROUPS) {
      const ctx = await browser.newContext(deviceContext(run.dev))
      const raw = await ctx.newPage()
      raw.setDefaultTimeout(20_000)
      if (run.lang === 'en') await raw.addInitScript(() => localStorage.setItem('ps_lang', 'en'))
      const page = run.lang === 'en' ? enPage(raw) : raw
      try {
        // Новий користувач проходить ВХІД, а на вході мову вирішує профіль акаунта:
        // англомовний новачок — це `language_code: 'en'` у профілі, а не лише
        // `ps_lang` на пристрої (інакше онбординг лишався українським).
        if (run.lang === 'en' && group.fixtures === onboardingFixtures) {
          await setupApp(raw, { user: { ...DEFAULT_USER, role: null, language_code: 'en' }, platform: run.dev.platform })
        } else {
          await group.fixtures(raw, run.dev.platform)
        }
        for (const s of group.screens) {
          try { await s.go(page) } catch (e) { console.log(`FIT_SKIP ${run.dev.name}·${run.lang} ${s.label} :: ${(e as Error).message.split('\n')[0]}`); continue }
          await raw.waitForTimeout(500)
          const res = await controlFit(raw)
          checked += res.checked
          for (const f of res.problems) console.log(`FIT ${run.dev.name}·${run.lang} ${s.label} :: ${f}`)
          if (run.lang === 'en') {
            const cyr = await raw.evaluate((data) => {
              const out = new Set<string>()
              const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT)
              for (let n = walker.nextNode(); n; n = walker.nextNode()) {
                const t = (n.textContent ?? '').trim()
                if (!/[\u0400-\u04FF]/.test(t)) continue
                const el = n.parentElement
                if (!el || !el.getClientRects().length || getComputedStyle(el).visibility === 'hidden') continue
                if (data.some((d) => t.includes(d) || d.includes(t))) continue
                out.add(t.slice(0, 60))
              }
              document.querySelectorAll('[aria-label],[placeholder],[title]').forEach((el) => {
                for (const a of ['aria-label', 'placeholder', 'title']) {
                  const v = el.getAttribute(a) ?? ''
                  if (/[\u0400-\u04FF]/.test(v) && !data.some((d) => v.includes(d) || d.includes(v))) out.add(`@${a}: ${v.slice(0, 60)}`)
                }
              })
              return [...out]
            }, [...FIXTURE_DATA, ...EXTRA_DATA])
            for (const c of cyr) console.log(`FIT_CYR ${run.dev.name} ${s.label} :: ${c}`)
          }
          if (process.env.SHOTS_DIR) await raw.screenshot({ path: `${process.env.SHOTS_DIR}/${run.dev.width}-${run.lang}-${s.label}.png` })
        }
      } finally { await ctx.close() }
    }
    console.log(`FIT_TOTAL ${run.dev.name}·${run.lang} :: контролів ${checked}`)
  })
}
