import { test, expect } from '@playwright/test'
import { OWNER_SCREENS, ownerFixtures } from './helpers/screens'
import { DEVICES, deviceContext, IOS, type Device } from './helpers/devices'
import { installKeyboardSim, IosKeyboard, AndroidKeyboard, keyboardState } from './helpers/keyboardSim'

/**
 * КЛАВІАТУРА НА РІЗНИХ ПРИСТРОЯХ — кожен зі СВОЇМ порядком подій (`helpers/keyboardSim.ts`).
 *
 * Дві різні системи, і плутати їх не можна: iOS повідомляє висоту наперед, а вебвʼю стискає через 0.4 с;
 * Android стискає одразу, а звіт іде слідом, і «Назад» ховає клавіатуру, не знімаючи фокусу.
 *
 * На кожному кроці одне й те саме питання: чи дорівнює видима частина тому, що справді видно. Помилка в
 * один бік — чорна смуга чи порожнеча, в інший — поле під клавіатурою.
 */
const LANDSCAPE: Device = { name: 'iPhone 14 альбом (844)', width: 844, height: 340, dsf: 3, ua: IOS, platform: 'ios' }
const SE: Device = { name: 'iPhone SE (375)', width: 375, height: 581, dsf: 2, ua: IOS, platform: 'ios' }

const form = OWNER_SCREENS.find((s) => s.label === 'property-form-new')!

for (const dev of [...DEVICES, SE, LANDSCAPE]) {
  test(`${dev.name}: відкрилась, змінилась, закрилась — видима частина завжди правдива`, async ({ browser }) => {
    const ctx = await browser.newContext(deviceContext(dev))
    const page = await ctx.newPage()
    await ownerFixtures(page, dev.platform)
    await installKeyboardSim(page)
    await form.go(page)

    const FULL = dev.height
    // Клавіатура пропорційна екрану: на планшеті вона фізично більша. Цифрова нижча за літерну.
    const TEXT = Math.round(FULL * 0.42)
    const NUM = Math.round(FULL * 0.38)
    /** `kb` — висота клавіатури зараз, 0 — її немає. Екран при цьому не міняє висоти НІКОЛИ. */
    const see = async (what: string, kb: number) => {
      const s = await keyboardState(page)
      expect({ shell: s.shell, cover: s.cover, open: s.open }, what).toEqual({ shell: FULL, cover: kb, open: kb > 0 })
      expect([s.docScroll, s.rootScroll], `${what}: зрушилась уся сторінка`).toEqual([0, 0])
      if (!kb || !s.field) return
      expect(s.field.bottom, `${what}: «${s.label}» під клавіатурою`).toBeLessThan(FULL - kb)
      expect(s.field.top, `${what}: «${s.label}» під шапкою`).toBeGreaterThanOrEqual(s.header)
    }
    const focus = (label: string) => page.getByLabel(label).evaluate((el: HTMLElement) => el.focus({ preventScroll: true }))
    const settle = () => page.waitForTimeout(330)

    if (dev.platform === 'ios') {
      const kb = new IosKeyboard(page)
      await kb.ready()
      await focus('Адреса')
      await kb.rise(TEXT); await settle()
      await see('клавіатура накрила сторінку', TEXT)
      await kb.dock()
      await see('вебвʼю стиснулось', TEXT)
      await focus('Корисна площа, м²')
      await kb.switchTo(NUM); await settle()
      await see('змінилась на цифрову', NUM)
      await focus('Орендодавець')
      await kb.switchTo(TEXT); await settle()
      await see('і назад на літерну', TEXT)
      await kb.close()
      await see('закрилась, visualViewport відстає', 0)
      await kb.settled()
      await see('усе осіло', 0)
    } else {
      const kb = new AndroidKeyboard(page)
      await kb.ready()
      await focus('Адреса')
      await kb.open(TEXT); await settle()
      await see('вебвʼю стиснулось одразу', TEXT)
      await kb.back()
      await see('«Назад» сховала клавіатуру, поле у фокусі', 0)
      expect((await keyboardState(page)).label, 'фокус мав лишитись — тест про інше').toBe('Адреса')
      await kb.open(TEXT); await settle()
      await see('тап по тому самому полю підняв її знову', TEXT)
      await focus('Корисна площа, м²')
      await kb.open(NUM); await settle()
      await see('цифрова', NUM)
      await kb.close()
      await see('закрилась', 0)
    }
    await ctx.close()
  })
}

test('поле-барабан (date) і вибір — не клавіатура: екран не чекає на неї', async ({ page }) => {
  await ownerFixtures(page, 'ios')
  await installKeyboardSim(page)
  await OWNER_SCREENS.find((s) => s.label === 'rent-property')!.go(page)
  const kb = new IosKeyboard(page)
  await kb.ready()
  // З текстового поля — просто в дату: клавіатура ховається, барабан відкривається.
  await page.getByLabel('Орендар').click()
  await kb.open(300)
  expect(await keyboardState(page), 'текстове поле мусить відкрити клавіатуру — інакше тест порожній').toMatchObject({ open: true })
  await page.locator('input[type=date]').first().focus()
  await page.waitForTimeout(60)
  expect(await keyboardState(page), 'дата вважається клавіатурою').toMatchObject({ open: false, cover: 0, shell: kb.full })
})

test('апаратна клавіатура: фокус є, екранної немає — нічого не рухається', async ({ page }) => {
  await ownerFixtures(page, 'ios')
  await installKeyboardSim(page)
  await form.go(page)
  const kb = new IosKeyboard(page)
  await kb.ready()
  await page.waitForTimeout(400)
  await page.getByLabel('Адреса').click()
  // iPad показує лише рядок підказок над апаратною клавіатурою.
  await kb.rise(69)
  await page.waitForTimeout(700)
  expect(await keyboardState(page)).toMatchObject({ open: false, cover: 0, shell: kb.full })
})
