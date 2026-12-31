import { test, expect, type Page } from '@playwright/test'
import { ALL_GROUPS, OWNER_SCREENS, ownerFixtures } from './helpers/screens'

/**
 * ШАПКА І НИЖНЯ ДІЯ — ЛИШЕ КНОПКИ (рішення власника 12/2026: «прибери фон за ними, просто кнопки
 * залиш»). Фону як такого не було, але вміст обрізався по лінії під шапкою й над нижньою кнопкою —
 * і смуга градієнта над/під ним читалась як фон за кнопками. Тепер:
 *  1. угорі сторінки шапка без затемнення й без лінії відблиску (над прокрученим вмістом затемнення є —
 *     `header-autohide.spec.ts`);
 *  2. `.body`, що йде одразу після шапки, заходить ПІД неї (вміст прокручується під кнопками), а
 *     стартова позиція вмісту лишається під шапкою — нічого не сховано на вході;
 *  3. нижня контурна дія екрана обʼєкта — над вмістом, але в КІНЦІ прокрутки останній блок стоїть
 *     над нею, тобто дочитати можна все.
 */
async function headerState(page: Page) {
  return page.evaluate(() => {
    const hdr = document.querySelector('.scr .hdr') as HTMLElement | null
    if (!hdr) return null
    const pb = getComputedStyle(hdr, '::before')
    const pa = getComputedStyle(hdr, '::after')
    const paints = (cs: CSSStyleDeclaration) => cs.content !== 'none' && cs.display !== 'none' && Number(cs.opacity) > 0.01
      && (cs.backgroundImage !== 'none' || cs.backgroundColor !== 'rgba(0, 0, 0, 0)')
    const hs = getComputedStyle(hdr)
    const body = hdr.nextElementSibling as HTMLElement | null
    const isBody = !!body && body.classList.contains('body')
    let under = true
    let firstTop = Infinity
    if (isBody) {
      // Стартова позиція — на початку прокрутки (кроки обходу самі прокручують до свого блоку).
      body!.scrollTop = 0
      under = body!.getBoundingClientRect().top <= hdr.getBoundingClientRect().top + 1
      for (const c of Array.from(body!.children) as HTMLElement[]) {
        const r = c.getBoundingClientRect()
        if (r.height > 0 && getComputedStyle(c).position !== 'absolute') { firstTop = r.top; break }
      }
    }
    // Порожня частина шапки не перехоплює тап по вмісту під нею.
    const r = hdr.getBoundingClientRect()
    const mid = document.elementFromPoint(r.left + r.width / 2, r.top + r.height - 3)
    const steals = !!mid && hdr.contains(mid) && !mid.closest('button,a,[role],input')
    return {
      steals,
      scrim: paints(pb) || paints(pa),
      fill: hs.backgroundColor !== 'rgba(0, 0, 0, 0)' || hs.backgroundImage !== 'none',
      isBody, under, firstTop, hdrBottom: hdr.getBoundingClientRect().bottom,
    }
  })
}

for (const group of ALL_GROUPS) {
  test(`шапка — лише кнопки, вміст іде під неї: ${group.role}`, async ({ page }) => {
    test.setTimeout(240_000)
    await group.fixtures(page)
    const problems: string[] = []
    let withBody = 0
    for (const step of group.screens) {
      await step.go(page)
      await page.waitForTimeout(350)
      // Крок обходу міг прокрутити вниз — шапка тоді схована (`header-autohide.spec.ts`). Угорі вона мусить бути.
      await page.evaluate(() => { const b = document.querySelector('.scr .hdr + .body'); if (b) b.scrollTop = 0 })
      await expect(page.locator('.scr .hdr[data-off]')).toHaveCount(0)
      await page.waitForTimeout(450)
      const st = await headerState(page)
      if (!st) continue
      if (st.scrim) problems.push(`${step.label}: шапка має затемнення/лінію`)
      if (st.fill) problems.push(`${step.label}: шапка має заливку`)
      if (st.steals) problems.push(`${step.label}: порожня частина шапки перехоплює тапи`)
      if (!st.isBody) continue
      withBody++
      if (!st.under) problems.push(`${step.label}: вміст не заходить під шапку — обрізається по лінії`)
      if (st.firstTop < st.hdrBottom - 1) problems.push(`${step.label}: на вході вміст сховано під шапкою (${Math.round(st.firstTop)} < ${Math.round(st.hdrBottom)})`)
    }
    // Антивакуум: обхід мусить зустріти екрани з шапкою і `.body` одразу за нею.
    if (group.role === 'owner') expect(withBody, 'обхід не зустрів жодного екрана шапка+body').toBeGreaterThan(10)
    expect(problems).toEqual([])
  })
}

for (const label of ['property-detail', 'property-detail-free', 'property-detail-sale']) {
  test(`нижня дія — над вмістом, але кінець прокрутки над нею: ${label}`, async ({ page }) => {
    await ownerFixtures(page)
    await OWNER_SCREENS.find((s) => s.label === label)!.go(page)
    await expect(page.locator('.fbtn.fb-line')).toHaveCount(1)
    await page.locator('.scr .body').evaluate((el) => { el.scrollTop = el.scrollHeight })
    await page.waitForTimeout(250)
    const m = await page.evaluate(() => {
      const fab = document.querySelector('.fbtn.fb-line')!.getBoundingClientRect()
      const body = document.querySelector('.scr .body')!
      const blocks = (Array.from(body.children) as HTMLElement[]).filter((c) => c.getBoundingClientRect().height > 0 && c.textContent?.trim())
      const last = blocks.at(-1)!.getBoundingClientRect()
      const bodyR = body.getBoundingClientRect()
      return { fabTop: fab.top, lastBottom: last.bottom, bodyBottom: bodyR.bottom }
    })
    expect(m.lastBottom, 'останній блок лишається під кнопкою навіть у кінці прокрутки').toBeLessThanOrEqual(m.fabTop)
    // Прокрутка йде ПІД кнопку (без «стоянки» над нею — та й читалась як фон).
    expect(m.bodyBottom).toBeGreaterThan(m.fabTop)
  })
}
