import { test, expect } from '@playwright/test'
import { OWNER_SCREENS, ownerFixtures } from './helpers/screens'

/**
 * Лінза Liquid Glass (`lib/liquidLens.ts`): SVG-фільтр у `backdrop-filter` лише
 * в Chromium. Решта набору ганяє проєкт iphone-se, тобто UA iPhone — і саме
 * тому там лінзи бути НЕ повинно (WebKit фільтр ігнорує). Тут обидві гілки.
 */
const ANDROID = 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36'

async function atDetail(page: import('@playwright/test').Page) {
  await ownerFixtures(page)
  await OWNER_SCREENS.find((s) => s.label === 'property-detail')!.go(page)
  await expect(page.locator('.ps-act').first()).toBeVisible()
}
// Скляна первинна кнопка. На екрані обʼєкта плаваюча дія — КОНТУР без скла
// (`.fb-line`), тож рецепт лінзи перевіряється на формі оренди.
async function atRent(page: import('@playwright/test').Page) {
  await ownerFixtures(page)
  await OWNER_SCREENS.find((s) => s.label === 'rent-property')!.go(page)
  await expect(page.locator('.mbtn').first()).toBeVisible()
}

test.describe('Chromium', () => {
  test.use({ userAgent: ANDROID })
  test('кнопки отримують лінзу, і фільтр зберігає яскравість CSS-рецепта', async ({ page }) => {
    await atDetail(page)
    // Чипи дій (адреса, платежі, гості) свідомо БЕЗ лінзи: заломлення по краю
    // читалось як обідок, а власник просив чипи без жодної обводки. Контурна
    // плаваюча дія — теж: ні скла, ні backdrop.
    await page.waitForTimeout(300)
    expect(await page.locator('.ps-act[data-lens]').count()).toBe(0)
    const line = page.locator('.fbtn.fb-line').first()
    await expect(line).toBeVisible()
    expect(await line.getAttribute('data-lens')).toBeNull()
    expect(await line.evaluate((e) => getComputedStyle(e).backdropFilter)).toBe('none')

    await atRent(page)
    const cta = page.locator('.mbtn').first()
    await expect(cta).toHaveAttribute('data-lens', /lens-\d+/)
    const id = await cta.getAttribute('data-lens')
    // brightness(.52) первинної кнопки мусить дожити до фільтра: інакше лінза
    // освітлить ґрунт під білим підписом і контраст впаде нижче AA.
    const slope = await page.locator(`filter#${id} feFuncR`).getAttribute('slope')
    expect(Number(slope)).toBeCloseTo(0.52, 2)
    expect(await page.locator(`filter#${id} feDisplacementMap`).count()).toBe(1)
  })
})

test('WebKit-клієнт (iPhone) лишається на CSS-рецепті без лінзи', async ({ page }) => {
  await atRent(page)
  await page.waitForTimeout(300)
  expect(await page.locator('[data-lens]').count()).toBe(0)
  const bf = await page.locator('.mbtn').first().evaluate((e) => getComputedStyle(e).backdropFilter)
  expect(bf).toContain('blur(')
})
