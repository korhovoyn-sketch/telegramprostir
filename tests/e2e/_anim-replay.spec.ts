import { test, type Page } from '@playwright/test'
import { expect } from '@playwright/test'
import { ownerFixtures, prop } from './helpers/screens'

/**
 * ІНСТРУМЕНТ (не гард): `CI=1 PERF=1 npx playwright test _anim-replay --workers=1`
 *
 * Шукає анімації, які «програються» вдруге або стартують запізно:
 *  - один і той самий вузол двічі запускає ту саму вхідну анімацію;
 *  - вузол перемонтовується (нова анімація входу на тому самому місці) —
 *    це видно як блимання, коли кеш змінюється свіжими даними;
 *  - layout-shift під час переходів.
 * Мережа затримана на 600 мс, щоб кеш і свіжі дані приходили окремо.
 */
test.skip(!process.env.PERF, 'інструмент')

async function instrument(page: Page) {
  await page.addInitScript(() => {
    const w = window as unknown as { __anim: { t: number; name: string; who: string; id: number }[]; __ls: { t: number; v: number; src?: string }[] }
    w.__anim = []; w.__ls = []
    const ids = new WeakMap<Element, number>(); let seq = 0
    const who = (el: Element) => {
      const c = (el.className && typeof el.className === 'string') ? '.' + el.className.trim().split(/\s+/).slice(0, 2).join('.') : ''
      const txt = (el.textContent ?? '').trim().slice(0, 18)
      return `${el.tagName.toLowerCase()}${c}「${txt}」`
    }
    document.addEventListener('animationstart', (e) => {
      const el = e.target as Element
      if (!ids.has(el)) ids.set(el, ++seq)
      w.__anim.push({ t: Math.round(performance.now()), name: (e as AnimationEvent).animationName, who: who(el), id: ids.get(el)! })
    }, true)
    new PerformanceObserver((l) => { for (const en of l.getEntries() as (PerformanceEntry & { value: number; hadRecentInput: boolean; sources?: { node?: Node; previousRect: DOMRectReadOnly; currentRect: DOMRectReadOnly }[] })[]) if (!en.hadRecentInput) w.__ls.push({ t: Math.round(en.startTime), v: en.value, src: (en.sources ?? []).map((s) => `${s.node instanceof Element ? who(s.node) : s.node?.nodeName} y${Math.round(s.previousRect.y)}→${Math.round(s.currentRect.y)} h${Math.round(s.previousRect.height)}→${Math.round(s.currentRect.height)}`).join(' ; ') } as never) })
      .observe({ type: 'layout-shift', buffered: true })
  })
}

async function delayNetwork(page: Page) {
  await page.route('**/rest/v1/**', async (r) => { await new Promise((res) => setTimeout(res, 600)); return r.fallback() })
}

async function report(page: Page, label: string, since = 0) {
  const { anim, ls } = await page.evaluate(() => {
    const w = window as unknown as { __anim: { t: number; name: string; who: string; id: number }[]; __ls: { t: number; v: number }[] }
    return { anim: w.__anim, ls: w.__ls }
  })
  const a = anim.filter((x) => x.t >= since)
  const INFINITE = /spin|orb|shimmer|pulse|scanLine|ring|glow|wave|float|blink|breath|skel/i
  const byNode = new Map<string, number>()
  for (const x of a) if (!INFINITE.test(x.name)) byNode.set(`${x.id}|${x.name}`, (byNode.get(`${x.id}|${x.name}`) ?? 0) + 1)
  const twice = [...byNode.entries()].filter(([, n]) => n > 1)
  // Перемонтування: той самий підпис вузла (клас+текст) з ТІЄЮ САМОЮ анімацією, але різні id.
  const bySig = new Map<string, Set<number>>()
  for (const x of a) if (!INFINITE.test(x.name)) { const k = `${x.who}|${x.name}`; if (!bySig.has(k)) bySig.set(k, new Set()); bySig.get(k)!.add(x.id) }
  const remount = [...bySig.entries()].filter(([, s]) => s.size > 1).map(([k, s]) => `${k} ×${s.size}`)
  const lsSum = ls.filter((x) => x.t >= since).reduce((s, x) => s + x.v, 0)
  const names = [...new Set(a.map((x) => x.name))]
  const late = a.filter((x) => !INFINITE.test(x.name)).map((x) => x.t - (a[0]?.t ?? 0)).sort((p, q) => q - p)[0] ?? 0
  console.log(`ANIM ${label}: starts=${a.length} names=${names.join(',')} span=${late}ms CLS=${lsSum.toFixed(4)}`)
  for (const [k, n] of twice) console.log(`  ANIM_FLAG ${label} REPLAY ${k} ×${n}`)
  for (const r of remount.slice(0, 15)) console.log(`  ANIM_FLAG ${label} REMOUNT ${r}`)
  for (const x of ls.filter((y) => y.t >= since && y.v > 0.001)) console.log(`  ANIM_FLAG ${label} SHIFT t=${x.t} v=${x.v.toFixed(4)} :: ${(x as { src?: string }).src}`)
  return performance.now()
}

const mark = (page: Page) => page.evaluate(() => Math.round(performance.now()))

test('теплий старт → база → обʼєкт → назад: повтори й перемонтування анімацій', async ({ page }) => {
  test.setTimeout(120_000)
  await instrument(page)
  await ownerFixtures(page)
  await delayNetwork(page)
  await page.goto('/')
  await expect(page.getByText('Мої бази')).toBeVisible({ timeout: 20_000 })
  await page.waitForTimeout(1800)
  await report(page, 'cold db-list')

  // Другий візит: SWR-кеш є, мережа запізнюється — класичне «кеш → свіже».
  let t = await mark(page)
  await page.reload()
  await expect(page.getByText('Мої бази')).toBeVisible({ timeout: 20_000 })
  await page.waitForTimeout(1800)
  await report(page, 'warm db-list', 0)

  // Кешу немає (протух за добу), але підказка форми зведення лишилась.
  await page.evaluate(() => { for (const k of Object.keys(localStorage)) if (k.startsWith('snap_v')) localStorage.removeItem(k) })
  await page.reload()
  await expect(page.getByText('Мої бази')).toBeVisible({ timeout: 20_000 })
  await page.waitForTimeout(1800)
  await report(page, 'cold+hint db-list', 0)

  t = await mark(page)
  await page.locator('.dl-row, .row').first().click()
  await expect(page.locator('.obj-card').first()).toBeVisible({ timeout: 15_000 })
  await page.waitForTimeout(1800)
  await report(page, 'db-objects', t)

  t = await mark(page)
  await page.locator('.obj-card .obj-t').first().click()
  await expect(page.locator('.ps-card')).toBeVisible({ timeout: 15_000 })
  await page.waitForTimeout(1800)
  await report(page, 'property-detail', t)

  t = await mark(page)
  await page.getByRole('button', { name: /^Редагувати/ }).first().click()
  await expect(page.getByLabel('Опис обʼєкта')).toBeVisible({ timeout: 15_000 })
  await page.waitForTimeout(1800)
  await report(page, 'edit form', t)
  await page.locator('.hdr-back').click()
  await expect(page.locator('.ps-card')).toBeVisible({ timeout: 15_000 })
  await page.waitForTimeout(800)

  t = await mark(page)
  await page.locator('.hdr-back').click()
  await expect(page.locator('.obj-card').first()).toBeVisible({ timeout: 15_000 })
  await page.waitForTimeout(1800)
  await report(page, 'back db-objects', t)

  t = await mark(page)
  await page.locator('.seg-b', { hasText: 'Вільно' }).click()
  await page.waitForTimeout(900)
  await report(page, 'filter tab', t)

  t = await mark(page)
  await page.locator('.tabbar [aria-label="Профіль"]').click()
  await expect(page.getByText('Налаштування')).toBeVisible({ timeout: 15_000 })
  await page.waitForTimeout(1500)
  await report(page, 'profile', t)
  void prop
})
