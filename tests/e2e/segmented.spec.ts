import { test, expect, type Page } from '@playwright/test'
import { ALL_GROUPS, OWNER_SCREENS, atDbObjects, ownerFixtures } from './helpers/screens'
import { jsonRoute } from './helpers/harness'
import { EXTRA_GROUPS } from './helpers/extraStates'

/**
 * ПЕРЕМИКАЧ — ОДИН НА ЗАСТОСУНОК: низька пігулка завширшки з власні підписи (рішення власника 12/2026: «занадто
 * високі і широкі… мінімалістичні гарні перемикачі»). Доти їх було чотири розмітки — 38, 44 і 48px на всю ширину.
 */
const measure = (page: Page) => page.evaluate(() => [...document.querySelectorAll<HTMLElement>('.seg')].map((seg) => {
  const r = seg.getBoundingClientRect()
  const buttons = [...seg.querySelectorAll<HTMLElement>('.seg-b')]
  const on = seg.querySelector<HTMLElement>('.seg-b.on')
  const thumb = seg.querySelector<HTMLElement>('.seg-thumb')!
  const t = thumb.getBoundingClientRect()
  const inset = /inset\(0(?:px)? ([\d.]+)px 0(?:px)? ([\d.]+)px/.exec(thumb.style.clipPath) ?? /inset\(0px ([\d.]+)px 0px\s*([\d.]*)/.exec(thumb.style.clipPath)
  const b = on?.getBoundingClientRect()
  return {
    name: seg.getAttribute('aria-label') ?? '',
    height: Math.round(r.height),
    // Скільки порожнього місця в пігулці понад самі варіанти.
    slack: Math.round(r.width - buttons.reduce((w, x) => w + x.getBoundingClientRect().width, 0)),
    parentWidth: seg.parentElement!.clientWidth,
    cut: buttons.filter((x) => x.scrollWidth > x.clientWidth + 1).map((x) => x.textContent),
    unnamed: buttons.filter((x) => !(x.textContent || x.getAttribute('aria-label'))).length,
    state: buttons.every((x) => x.hasAttribute('aria-pressed') || x.hasAttribute('aria-checked')),
    off: b && inset ? Math.abs(t.left + Number(inset[2]) - b.left) + Math.abs(t.right - Number(inset[1]) - b.right) : b ? 999 : 0,
  }
}))

const GROUPS = [...ALL_GROUPS, ...EXTRA_GROUPS]
// Обхід тримається українських текстів; англійські підписи міряє `english-fit`.
for (const [i, group] of GROUPS.entries()) {
  test(`360px: кожен перемикач низький, за підписами, нічого не обрізано — ${group.role} ${i}`, async ({ page }) => {
    test.setTimeout(300_000)
    await page.setViewportSize({ width: 360, height: 740 })
    await group.fixtures(page)
    const bad: string[] = []
    let seen = 0
    for (const step of group.screens) {
      await step.go(page)
      await page.waitForTimeout(350)
      for (const m of await measure(page)) {
        seen++
        const at = `${step.label} «${m.name}»`
        if (m.height !== 32) bad.push(`${at}: висота ${m.height}`)
        if (m.slack > 6) bad.push(`${at}: ширший за підписи на ${m.slack}px`)
        if (m.cut.length) bad.push(`${at}: обрізано ${m.cut.join(', ')}`)
        if (!m.name || m.unnamed || !m.state) bad.push(`${at}: без назви чи стану для читалки`)
        if (m.off > 1.5) bad.push(`${at}: підсвітка не на вибраному (${m.off.toFixed(1)}px)`)
      }
    }
    if (group.role === 'owner' && i === 0) expect(seen, 'обхід не зустрів перемикачів').toBeGreaterThan(10)
    expect(bad).toEqual([])
  })
}

test('велика база на 360px: чотири фільтри з двозначними лічильниками цілі', async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 740 })
  await ownerFixtures(page)
  const row = (i: number) => ({
    id: `20000000-0000-0000-0000-0000000${String(10000 + i)}`, db_id: '10000000-0000-0000-0000-000000000001',
    owner_id: '00000000-0000-0000-0000-000000000001', name: `Склад ${i}`, status: (['free', 'occupied', 'for_sale'] as const)[i % 3],
    area_useful: 10, area_total: 10, area_basis: 'total', rent_type: 'per_m2', rent_rate: 1, floor: '1', folder_id: null,
    utilities: [], sort_order: i, created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z', photos: [],
  })
  const rows = Array.from({ length: 90 }, (_, i) => row(i))
  await page.route('**/rest/v1/properties**', (r) => jsonRoute(r, rows))
  await atDbObjects(page)
  await expect(page.getByText('Зайнято 30')).toBeVisible()
  const [seg] = await measure(page)
  expect(seg.cut).toEqual([])
  expect(seg.height).toBe(32)
})

test('підсвітка переїжджає на вибраний варіант, а не блимає', async ({ page }) => {
  await ownerFixtures(page)
  await OWNER_SCREENS.find((s) => s.label === 'db-objects')!.go(page)
  await page.waitForTimeout(400)
  const seg = page.locator('.seg').first()
  await seg.getByRole('button', { name: /Продаж/ }).click()
  await expect(seg.locator('.seg-thumb')).toHaveClass(/glide/)
  await expect(seg.getByRole('button', { name: /Продаж/ })).toHaveAttribute('aria-pressed', 'true')
  await page.waitForTimeout(400)
  expect((await measure(page))[0].off).toBeLessThan(1.5)
})
