import { test, expect } from '@playwright/test'
import { OWNER_SCREENS, ownerFixtures } from './helpers/screens'

/**
 * Контурна плаваюча дія екрана обʼєкта (`.fbtn.fb-line`) ПРОЗОРА — рішення власника: лише контур.
 * Отже вміст під нею читається крізь підпис: бейслайн показав «Додати фото» під «Звільнити обʼєкт».
 * Тому поки кнопка є, область прокрутки (`.body.fb-dock`) закінчується НАД нею — і на старті, і в
 * кінці прокрутки під кнопкою немає жодного рядка, лише фон екрана.
 */
const STEPS = ['property-detail', 'property-detail-free', 'property-detail-sale']

for (const label of STEPS) {
  test(`під контурною дією немає вмісту: ${label}`, async ({ page }) => {
    const step = OWNER_SCREENS.find((s) => s.label === label)
    expect(step, `крок ${label} зник з обходу`).toBeTruthy()
    await ownerFixtures(page)
    await step!.go(page)
    const fab = page.locator('.fbtn.fb-line')
    await expect(fab).toHaveCount(1)
    const measure = () => page.evaluate(() => {
      const f = document.querySelector('.fbtn.fb-line')!.getBoundingClientRect()
      const b = document.querySelector('.scr .body')!.getBoundingClientRect()
      return { fabTop: f.top, bodyBottom: b.bottom }
    })
    let m = await measure()
    expect(m.bodyBottom, 'прокрутка заходить під прозору кнопку').toBeLessThanOrEqual(m.fabTop)
    await page.locator('.scr .body').evaluate((el) => { el.scrollTop = el.scrollHeight })
    await page.waitForTimeout(200)
    m = await measure()
    expect(m.bodyBottom, 'у кінці прокрутки вміст під кнопкою').toBeLessThanOrEqual(m.fabTop)
  })
}
