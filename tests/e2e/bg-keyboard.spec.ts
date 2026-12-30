import { test, expect } from '@playwright/test'
import { ownerFixtures, OWNER_SCREENS } from './helpers/screens'
import { installKeyboardSim, IosKeyboard, keyboardState } from './helpers/keyboardSim'

/**
 * ФОН НЕ ПЕРЕМАЛЬОВУЄТЬСЯ, КОЛИ КЛАВІАТУРА СТИСКАЄ WEBVIEW.
 *
 * Запис власника (12/2026, «Підтвердити платіж»): ставиш курсор — і фон
 * «змінюється». Градієнти фону задані у відсотках від висоти шару, а шар — це
 * екран; клавіатура, що СТИСКАЄ webview, міняла висоту екрана, і весь фон
 * масштабувався заново — світла пляма знизу стрибала вгору. Тепер екран під
 * клавіатуру висоти не змінює взагалі (`lib/viewportModel.ts`).
 *
 * Міряємо сам фон: вміст екрана робимо прозорим, знімаємо верхню смугу до і після
 * стискання — пікселі мусять збігтися байт у байт.
 */
for (const label of ['payment-confirm', 'property-form-new', 'profile']) {
  test(`${label}: фон той самий із клавіатурою, що стискає екран`, async ({ page }) => {
    await ownerFixtures(page, 'ios')
    await installKeyboardSim(page)
    await OWNER_SCREENS.find((s) => s.label === label)!.go(page)
    const kb = new IosKeyboard(page)
    await kb.ready()
    await page.waitForTimeout(450)
    // `opacity`, а не `visibility`: сховане поле втрачає фокус, а без фокусу немає й клавіатури.
    await page.addStyleTag({ content: '.scr > *{opacity:0!important}*{animation:none!important;transition:none!important}' })
    const clip = { x: 0, y: 0, width: page.viewportSize()!.width, height: 300 }
    const before = await page.screenshot({ clip })

    await page.locator('.scr input:not([type=date]):not([type=file]):not([type=checkbox])').first()
      .evaluate((el: HTMLElement) => el.focus({ preventScroll: true }))
    await kb.open(320)
    await page.waitForTimeout(300)
    // Антивакуум: клавіатура справді відкрилась і вебвʼю стиснулось, інакше порівнювати нема чого.
    expect(await keyboardState(page), 'клавіатури немає — тест нічого не перевіряє').toMatchObject({ docked: true, cover: 320 })
    expect(await page.evaluate(() => window.innerHeight)).toBe(kb.full - 320)

    const after = await page.screenshot({ clip })
    expect(after.equals(before), 'фон перемалювався під клавіатуру').toBe(true)
  })
}
