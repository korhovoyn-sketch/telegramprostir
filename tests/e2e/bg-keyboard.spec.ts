import { test, expect, type Page } from '@playwright/test'
import { ownerFixtures, OWNER_SCREENS } from './helpers/screens'

/**
 * ФОН НЕ ПЕРЕМАЛЬОВУЄТЬСЯ, КОЛИ КЛАВІАТУРА СТИСКАЄ WEBVIEW.
 *
 * Запис власника (12/2026, «Підтвердити платіж»): ставиш курсор — і фон
 * «змінюється». Градієнти фону задані у відсотках від висоти шару, а шар — це
 * екран; клавіатура, що СТИСКАЄ webview, міняла висоту екрана, і весь фон
 * масштабувався заново — світла пляма знизу стрибала вгору. Тепер шар стоїть
 * на найбільшій висоті для цієї ширини (`--bg-h`), притиснутий до верху.
 *
 * Міряємо сам фон: вміст екрана ховаємо, знімаємо верхню смугу до і після
 * стискання — пікселі мусять збігтися байт у байт.
 */
const setStable = (page: Page, h: number) =>
  page.evaluate((v) => (window as unknown as { __tgViewportStable: (n: number) => void }).__tgViewportStable(v), h)
const setKeyboard = (page: Page, h: number) =>
  page.evaluate((k) => (window as unknown as { __tgKeyboard: (n: number) => void }).__tgKeyboard(k), h)

for (const label of ['payment-confirm', 'property-form-new', 'profile']) {
  test(`${label}: фон той самий із клавіатурою, що стискає екран`, async ({ page }) => {
    await ownerFixtures(page)
    const step = OWNER_SCREENS.find((s) => s.label === label)!
    await step.go(page)
    const size = page.viewportSize()!
    await setStable(page, size.height)
    await page.waitForTimeout(450)
    await page.addStyleTag({ content: '.scr > *{visibility:hidden!important}*{animation:none!important;transition:none!important}' })
    const clip = { x: 0, y: 0, width: size.width, height: 300 }
    const before = await page.screenshot({ clip })

    await page.setViewportSize({ width: size.width, height: size.height - 320 })
    await setKeyboard(page, 320)
    await page.waitForTimeout(300)
    // Антивакуум: екран справді став нижчим, інакше порівнювати нема чого.
    const scrH = await page.locator('.scr').first().evaluate((el) => el.getBoundingClientRect().height)
    expect(scrH, 'екран не стиснувся — тест нічого не перевіряє').toBeLessThan(size.height - 200)

    const after = await page.screenshot({ clip })
    expect(after.equals(before), 'фон перемалювався під клавіатуру').toBe(true)
  })
}
