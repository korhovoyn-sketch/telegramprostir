import { test, expect, type Page } from '@playwright/test'
import { ALL_GROUPS, OWNER_SCREENS, ownerFixtures } from './helpers/screens'

/**
 * Шапка ховається, коли гортаєш ВНИЗ, і повертається, щойно потягнув УГОРУ (рішення власника 12/2026) — на
 * КОЖНОМУ екрані, що гортається. Рушій один (`lib/scrollHide.ts`), тож перевірка — обхід, а не один екран.
 */
const state = (page: Page) => page.evaluate(() => {
  const hdr = document.querySelector('.scr .hdr')!
  const r = hdr.getBoundingClientRect()
  const btn = hdr.querySelector('button')
  const b = btn?.getBoundingClientRect()
  const hit = b ? document.elementFromPoint(b.left + b.width / 2, Math.max(1, b.top + b.height / 2)) : null
  return { bottom: r.bottom, top: r.top, opacity: Number(getComputedStyle(hdr).opacity),
    scrim: Number(getComputedStyle(hdr, '::before').opacity), tappable: !!hit && hdr.contains(hit) }
})
const scrollTo = (page: Page, y: number) => page.locator('.scr .hdr + .body').evaluate((el, y) => { el.scrollTop = y }, y)

// В онбордингу шапок немає — міряти нічого. Обхід власника — трьома частинами: разом це понад 3 хвилини.
const PARTS = ALL_GROUPS.filter((g) => g.role !== 'onboarding').flatMap((g) => {
  const n = Math.ceil(g.screens.length / 18)
  return Array.from({ length: n }, (_, i) => ({ ...g, name: n > 1 ? `${g.role} ${i + 1}/${n}` : g.role, screens: g.screens.filter((_, k) => k % n === i) }))
})
for (const group of PARTS) {
  test(`вниз — шапки немає, вгору — вона на місці: ${group.name}`, async ({ page }) => {
    test.setTimeout(300_000)
    await group.fixtures(page)
    const problems: string[] = []
    let scrolled = 0
    for (const step of group.screens) {
      await step.go(page)
      await page.waitForTimeout(400)
      const body = page.locator('.scr .hdr + .body')
      // Кроки з відкритим шитом чи режимом (`.hdr-pill`) — окремі тести нижче.
      if (await body.count() !== 1 || await page.locator('.modal, .scr .hdr .hdr-pill').count()) continue
      // Фікстури короткі: без додаткової висоти половина екранів не гортається, і обхід минав їх мовчки.
      const max = await body.evaluate((el) => {
        const tail = document.createElement('div')
        tail.style.cssText = 'height:900px;flex-shrink:0'
        el.append(tail)
        return el.scrollHeight - el.clientHeight
      })
      scrolled++
      await scrollTo(page, 0)
      await page.waitForTimeout(450)
      const home = await state(page)
      if (home.opacity !== 1 || Math.abs(home.top) > 1) problems.push(`${step.label}: угорі сторінки шапки немає`)
      if (home.scrim > 0.01) problems.push(`${step.label}: угорі сторінки зайве затемнення`)
      await scrollTo(page, Math.min(max, 400))
      await page.waitForTimeout(450)
      const down = await state(page)
      if (down.bottom > 1 || down.opacity > 0.01) problems.push(`${step.label}: гортаєш униз — шапка лишилась (${JSON.stringify(down)})`)
      if (down.tappable) problems.push(`${step.label}: схована шапка ловить тапи`)
      await scrollTo(page, Math.min(max, 400) - 20)
      await page.waitForTimeout(450)
      const up = await state(page)
      if (Math.abs(up.top - home.top) > 1 || up.opacity !== 1) problems.push(`${step.label}: потягнув угору — шапка не повернулась (${JSON.stringify(up)})`)
      if (up.scrim < 0.99) problems.push(`${step.label}: шапка над вмістом без затемнення`)
    }
    expect(scrolled, 'обхід не зустрів екранів, що гортаються').toBeGreaterThan(group.role === 'owner' ? 6 : 0)
    expect(problems).toEqual([])
  })
}

test('режим вибору: «Скасувати» не зникає, навіть якщо увійшли в нього зі схованою шапкою', async ({ page }) => {
  await ownerFixtures(page)
  await OWNER_SCREENS.find((s) => s.label === 'select-mode')!.go(page)
  await expect(page.locator('.hdr .hdr-pill')).toBeVisible()
  await page.locator('.scr .hdr').evaluate((el) => { el.setAttribute('data-off', ''); el.setAttribute('data-under', '') })
  await page.waitForTimeout(450)
  expect(await state(page)).toMatchObject({ opacity: 1, scrim: 1 })
  await page.locator('.hdr .hdr-pill').click()
  await expect(page.locator('.hdr .hdr-pill')).toHaveCount(0)
})

test('з клавіатури компʼютера «Назад» досяжна і в схованій шапці', async ({ page }) => {
  await ownerFixtures(page)
  await OWNER_SCREENS.find((s) => s.label === 'property-detail')!.go(page)
  await scrollTo(page, 200)
  await page.waitForTimeout(450)
  expect((await state(page)).opacity).toBeLessThan(0.01)
  await page.keyboard.press('Tab')
  await page.locator('.hdr-back').focus()
  await page.waitForTimeout(450)
  expect((await state(page)).opacity, 'фокус показує шапку').toBe(1)
})
