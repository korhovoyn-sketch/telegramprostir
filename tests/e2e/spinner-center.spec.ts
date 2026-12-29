import { test, expect } from '@playwright/test'
import { ownerFixtures, OWNER_SCREENS } from './helpers/screens'

/**
 * СПІНЕР НА КНОПЦІ СТОЇТЬ ПО ЦЕНТРУ ВЕСЬ ОБЕРТ.
 *
 * Запис власника (12/2026): «анімація завантаження на кнопці пливе» — спінер
 * за оберт зсувався на ~8px. Центрувався `translate(-50%,-50%)`, а анімація
 * `spin` переписувала той самий `transform` на `rotate()`: браузер плавно
 * переходив від зсуву до його відсутності. Тепер центр — `inset:0;margin:auto`,
 * тож у матриці трансформації НЕ лишається переносу на жодному кадрі.
 */
test('спінер `.mbtn.is-loading` без переносу на всіх кадрах оберту', async ({ page }) => {
  await ownerFixtures(page)
  await OWNER_SCREENS.find((s) => s.label === 'payment-confirm')!.go(page)
  const btn = page.locator('.mbtn').first()
  await expect(btn).toBeVisible()
  await btn.evaluate((el) => el.classList.add('is-loading'))
  const samples = await btn.evaluate(async (el) => {
    const out: { tx: number; ty: number; rot: boolean }[] = []
    for (let i = 0; i < 12; i++) {
      await new Promise((r) => setTimeout(r, 70))
      const m = new DOMMatrix(getComputedStyle(el, '::after').transform)
      out.push({ tx: m.e, ty: m.f, rot: Math.abs(m.b) > 0.01 })
    }
    return out
  })
  // Антивакуум: спінер справді крутиться, інакше «без переносу» нічого не варте.
  expect(samples.some((s) => s.rot), 'спінер не обертається').toBe(true)
  for (const s of samples) {
    expect(Math.abs(s.tx) + Math.abs(s.ty), `перенос ${s.tx.toFixed(1)},${s.ty.toFixed(1)}px — спінер пливе`).toBeLessThan(0.5)
  }
})
