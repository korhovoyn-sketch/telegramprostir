import { test, type Browser } from '@playwright/test'
import { ALL_GROUPS } from './helpers/screens'
import { EXTRA_GROUPS } from './helpers/extraStates'
import { DEVICES, deviceContext, type Device } from './helpers/devices'
import { enPage } from './helpers/en'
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

const ALL = process.env.ONLY_EXTRA ? EXTRA_GROUPS : [...ALL_GROUPS, ...EXTRA_GROUPS]
// ONLY_STEPS=profile,profile-guest — лише ці кроки (для фальсифікації на старому коді).
const only = process.env.ONLY_STEPS?.split(',')
const GROUPS = only ? ALL.map((g) => ({ ...g, screens: g.screens.filter((s) => only.includes(s.label)) })).filter((g) => g.screens.length) : ALL

for (const run of RUNS) {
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
        await group.fixtures(raw, run.dev.platform)
        for (const s of group.screens) {
          try { await s.go(page) } catch (e) { console.log(`FIT_SKIP ${run.dev.name}·${run.lang} ${s.label} :: ${(e as Error).message.split('\n')[0]}`); continue }
          await raw.waitForTimeout(500)
          const res = await controlFit(raw)
          checked += res.checked
          for (const f of res.problems) console.log(`FIT ${run.dev.name}·${run.lang} ${s.label} :: ${f}`)
          if (process.env.SHOTS_DIR) await raw.screenshot({ path: `${process.env.SHOTS_DIR}/${run.dev.width}-${run.lang}-${s.label}.png` })
        }
      } finally { await ctx.close() }
    }
    console.log(`FIT_TOTAL ${run.dev.name}·${run.lang} :: контролів ${checked}`)
  })
}
