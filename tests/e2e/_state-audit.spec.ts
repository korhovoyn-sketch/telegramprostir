import { test, expect, type Browser, type Page } from '@playwright/test'
import { ALL_GROUPS, ownerFixtures, atDbObjects, viaDbMenu, prop, type ScreenStep } from './helpers/screens'
import { jsonRoute } from './helpers/harness'
import { IOS } from './helpers/devices'

/**
 * Інструмент, не гард: ВСІ кроки обходу + стани, яких у ньому немає (режими,
 * шити, фільтри, варіанти картки), кадр кожного і автоматичний пошук залишків
 * старої мови дизайну. `PERF=1 SHOTS_DIR=… npx playwright test _state-audit`.
 */
const SHOTS = process.env.SHOTS_DIR ?? '/tmp'

const open = async (page: Page, menu: string) => {
  await atDbObjects(page)
  await page.getByLabel('Меню бази').click()
  await page.waitForTimeout(450)
  await page.getByText(menu, { exact: true }).click()
  await page.waitForTimeout(500)
}

const toDetail = async (page: Page, name: string) => {
  await atDbObjects(page)
  await page.locator('.obj-card').filter({ hasText: name }).first().locator('.obj-t').click()
  await page.waitForTimeout(700)
}

const EXTRA_OWNER: ScreenStep[] = [
  { label: 'x-db-menu', go: async (p) => { await atDbObjects(p); await p.getByLabel('Меню бази').click(); await p.waitForTimeout(500) } },
  { label: 'x-obj-actions', go: async (p) => { await atDbObjects(p); await p.locator('.obj-more').first().click(); await p.waitForTimeout(500) } },
  { label: 'x-select-one', go: async (p) => { await open(p, 'Виділити обʼєкти'); await p.locator('.obj-card').first().click(); await p.waitForTimeout(400) } },
  { label: 'x-select-all', go: async (p) => { await open(p, 'Виділити обʼєкти'); await p.getByText('Вибрати все').click(); await p.waitForTimeout(400) } },
  { label: 'x-reorder', go: async (p) => { await open(p, 'Змінити порядок') } },
  { label: 'x-tab-free', go: async (p) => { await atDbObjects(p); await p.getByText(/^Вільно \d/).click(); await p.waitForTimeout(400) } },
  { label: 'x-tab-sale', go: async (p) => { await atDbObjects(p); await p.getByText(/^Продаж \d/).click(); await p.waitForTimeout(400) } },
  { label: 'x-sort-rent', go: async (p) => { await atDbObjects(p); await p.getByText('За орендою').click(); await p.waitForTimeout(400) } },
  { label: 'x-search-hit', go: async (p) => { await atDbObjects(p); await p.getByPlaceholder(/Пошук/).first().fill('101'); await p.waitForTimeout(500) } },
  { label: 'x-search-miss', go: async (p) => { await atDbObjects(p); await p.getByPlaceholder(/Пошук/).first().fill('zzzz'); await p.waitForTimeout(500) } },
  { label: 'x-folders-view', go: async (p) => { await atDbObjects(p); await p.getByLabel(/Папки|Групувати/).first().click().catch(() => undefined); await p.waitForTimeout(500) } },
  { label: 'x-price-tip', go: async (p) => { await atDbObjects(p); await p.locator('button.obj-price').first().click(); await p.waitForTimeout(400) } },
  { label: 'x-detail-free', go: (p) => toDetail(p, 'Офіс 102') },
  { label: 'x-detail-sale', go: (p) => toDetail(p, 'Офіс 103') },
  { label: 'x-detail-share', go: async (p) => { await toDetail(p, 'Офіс 101'); await p.getByLabel('Поділитись обʼєктом').click(); await p.waitForTimeout(600) } },
  { label: 'x-vacate-confirm', go: async (p) => { await toDetail(p, 'Офіс 101'); await p.getByRole('button', { name: /Звільнити/ }).click(); await p.waitForTimeout(600) } },
  { label: 'x-form-duplicate', go: async (p) => { await atDbObjects(p); await p.locator('.obj-more').first().click(); await p.waitForTimeout(450); await p.getByText('Дублювати', { exact: true }).click(); await p.waitForTimeout(800) } },
  { label: 'x-detail-scrolled', go: async (p) => { await toDetail(p, 'Офіс 101'); await p.locator('.body').evaluate((b) => { b.scrollTop = 600 }); await p.waitForTimeout(400) } },
  { label: 'x-detail-bottom', go: async (p) => { await toDetail(p, 'Офіс 101'); await p.locator('.body').evaluate((b) => { b.scrollTop = 99999 }); await p.waitForTimeout(400) } },
  { label: 'x-analytics-share', go: async (p) => { await viaDbMenu(p, 'Аналітика і поширення', /Аналітика|Поширення|перегляд/i); await p.getByRole('button', { name: /Поділитись|Посилання/ }).first().click().catch(() => undefined); await p.waitForTimeout(600) } },
  { label: 'x-db-list-scrolled', go: async (p) => { await p.goto('/'); await expect(p.getByText('Мої бази')).toBeVisible({ timeout: 20_000 }); await p.locator('.body').evaluate((b) => { b.scrollTop = 99999 }); await p.waitForTimeout(400) } },
]

/** Залишки старої мови: залита кнопка з гострими кутами, інлайновий білий-з-альфою, переповнення. */
const smells = (page: Page) => page.evaluate(() => {
  const out: string[] = []
  const vis = (e: Element) => { const r = e.getBoundingClientRect(); const cs = getComputedStyle(e); return r.width > 0 && r.height > 0 && cs.visibility !== 'hidden' && +cs.opacity > 0 && r.bottom > 0 && r.top < innerHeight }
  document.querySelectorAll('button, [role=button], a, .chip, .pill').forEach((e) => {
    if (!vis(e)) return
    const cs = getComputedStyle(e); const r = e.getBoundingClientRect()
    const filled = cs.backgroundColor !== 'rgba(0, 0, 0, 0)' && cs.backgroundColor !== 'transparent' || cs.backgroundImage !== 'none'
    const rad = parseFloat(cs.borderTopLeftRadius)
    if (filled && rad < 2 && r.width >= 28 && r.height >= 24) out.push(`гострі кути на залитому контролі «${(e.textContent || e.getAttribute('aria-label') || '').trim().slice(0, 24)}» .${(e.className || '').toString().split(' ')[0]} ${Math.round(r.width)}×${Math.round(r.height)}`)
  })
  document.querySelectorAll('[style*="rgba(255,255,255"], [style*="rgba(255, 255, 255"]').forEach((e) => {
    if (vis(e)) out.push(`інлайновий білий-з-альфою .${(e.className || '').toString().split(' ')[0] || e.tagName}`)
  })
  for (const el of [document.documentElement, document.body, ...document.querySelectorAll('#app-root,.scr,.body')] as HTMLElement[]) {
    const cs = getComputedStyle(el)
    if (cs.overflowX !== 'auto' && cs.overflowX !== 'scroll' && el.scrollWidth > el.clientWidth + 1) out.push(`переповнення ${el.className || el.tagName}`)
  }
  const badges = document.querySelectorAll('.bdg').length
  if (badges) out.push(`старі бейджі .bdg: ${badges}`)
  return [...new Set(out)]
})

async function walk(browser: Browser, groupName: string, fixtures: (p: Page, platform?: string) => Promise<void>, steps: ScreenStep[]) {
  const report: string[] = []
  const ctx = await browser.newContext({ viewport: { width: 375, height: 667 }, deviceScaleFactor: 1, isMobile: true, hasTouch: true, userAgent: IOS, reducedMotion: 'reduce' })
  const page = await ctx.newPage()
  page.setDefaultTimeout(15_000)
  await page.clock.setFixedTime(new Date('2026-12-27T10:00:00Z'))
  await fixtures(page, 'ios')
  for (const s of steps) {
    try {
      await s.go(page)
      await page.waitForTimeout(350)
      await page.screenshot({ path: `${SHOTS}/${groupName}--${s.label}.png` })
      const sm = await smells(page)
      if (await page.getByText('Щось пішло не так').count()) sm.unshift('ErrorBoundary!')
      report.push(`${s.label}: ${sm.length ? sm.join(' | ') : 'ok'}`)
    } catch (e) {
      report.push(`${s.label}: КРОК НЕ ДІЙШОВ — ${(e as Error).message.split('\n')[0].slice(0, 140)}`)
    }
  }
  await ctx.close()
  console.log(`\n=== ${groupName}\n` + report.join('\n'))
}

for (const g of ALL_GROUPS) {
  test(`обхід ${g.role}`, async ({ browser }) => {
    test.setTimeout(900_000)
    await walk(browser, g.role, g.fixtures, g.screens)
  })
}

test('додаткові стани власника', async ({ browser }) => {
  test.setTimeout(900_000)
  await walk(browser, 'owner-x', async (page, platform) => {
    await ownerFixtures(page, platform)
    // Три статуси в списку: вільний, зайнятий, на продаж — щоб кожен варіант картки потрапив у кадр.
    await page.route('**/rest/v1/properties**', (r) => {
      const rows = [
        prop(1, { status: 'occupied', tenant_name: 'ТОВ «Ромашка»', lease_start_date: '2025-08-15', lease_end_date: '2026-08-31', utilities_rate: 2.5 }),
        prop(2, { status: 'free' }),
        prop(3, { status: 'for_sale', sale_price: 250_000 }),
      ]
      const accept = r.request().headers()['accept'] ?? ''
      if (accept.includes('object')) {
        const m = r.request().url().match(/id=eq\.([0-9a-f-]+)/)
        return jsonRoute(r, rows.find((x) => x.id === m?.[1]) ?? rows[0])
      }
      return jsonRoute(r, rows)
    })
  }, EXTRA_OWNER)
})
