import { test, expect, type Page } from '@playwright/test'
import { OWNER_SCREENS, ownerFixtures } from './helpers/screens'
import { ANDROID, DEVICES, IOS, deviceContext } from './helpers/devices'

/**
 * Поле вводу в iOS-клієнті Telegram (знімок власника, 12/2026) — `lib/keyboardAssist.ts`:
 *  1. цифрова клавіатура без «Готово», панелі над клавіатурою немає — тап повз поле мусить знімати
 *     фокус, інакше клавіатуру не сховати;
 *  2. клавіша вводу на літерній клавіатурі не робила нічого — тепер закриває її («Готово»);
 *  3. поле `.fr-i` має ~22px у рядку 48px — тап по підпису фокусує поле.
 * Висота, відступ і прокрутка до поля — `keyboard-ios.spec.ts`.
 */

async function atNewObject(page: Page, platform = 'ios') {
  await ownerFixtures(page, platform)
  await OWNER_SCREENS.find((s) => s.label === 'property-form-new')!.go(page)
}

const activeLabel = (page: Page) => page.evaluate(() => document.activeElement?.getAttribute('aria-label') ?? document.activeElement?.tagName)

test('тап по підпису рядка фокусує його поле', async ({ page }) => {
  await atNewObject(page)
  const field = page.getByLabel('Корисна площа, м²')
  await page.locator('.fr', { has: field }).locator('.fr-l').click()
  await expect.poll(() => activeLabel(page)).toBe('Корисна площа, м²')
  // Сусідній рядок фокусує СВОЄ поле, а не перше в картці.
  await page.locator('.fr', { has: page.getByLabel('Розрахункова площа, м²') }).locator('.fr-l').click()
  await expect.poll(() => activeLabel(page)).toBe('Розрахункова площа, м²')
})

test('тап повз поле знімає фокус — клавіатура ховається', async ({ page }) => {
  await atNewObject(page)
  const field = page.getByLabel('Корисна площа, м²')
  await field.click()
  await expect.poll(() => activeLabel(page)).toBe('Корисна площа, м²')
  // Chromium знімає фокус на mousedown сам, а WKWebView — ні: тап по порожньому
  // місцю лишає поле у фокусі. Голий `click` без mousedown відтворює саме iOS —
  // інакше тест проходив би й без обробника (фальсифіковано: так і було).
  await page.evaluate(() => {
    const w = window as unknown as { __hk: number, Telegram: { WebApp: Record<string, unknown> } }
    w.__hk = 0
    w.Telegram.WebApp.hideKeyboard = () => { w.__hk++ }
    w.Telegram.WebApp.isVersionAtLeast = (v: string) => parseFloat(v) <= 9.1
  })
  await page.locator('.over', { hasText: 'Площа' }).first().dispatchEvent('click')
  await expect.poll(() => activeLabel(page)).toBe('BODY')
  // Клієнт 9.1+ ховає клавіатуру ОФІЦІЙНИМ методом (нативне endEditing у Telegram iOS).
  expect(await page.evaluate(() => (window as unknown as { __hk: number }).__hk)).toBe(1)
  // Тап по самому полю фокус НЕ знімає (антивакуум: обробник не глушить усе підряд).
  await field.click()
  await page.waitForTimeout(150)
  await expect.poll(() => activeLabel(page)).toBe('Корисна площа, м²')
})

test('«Готово» на літерній клавіатурі закриває її', async ({ page }) => {
  await atNewObject(page)
  const field = page.getByLabel('Адреса')
  // Підпис мусить стояти вже В МИТЬ фокуса: WebKit iOS 18–26 зчитує його до `focusin`, і поставлений там
  // запізнювався — на симуляторі клавіша лишалась «↵» (30.12.2026), хоч атрибут у розмітці був.
  await page.evaluate(() => document.addEventListener('focus', (e) => {
    (window as unknown as { __hint: string }).__hint = (e.target as HTMLInputElement).enterKeyHint
  }, true))
  await field.click()
  expect(await page.evaluate(() => (window as unknown as { __hint: string }).__hint), 'клавіша підписана «Ввід», а не «Готово»').toBe('done')
  await field.pressSequentially('вул. Садова')
  await page.keyboard.press('Enter')
  await expect.poll(() => activeLabel(page)).toBe('BODY')
  await expect(field).toHaveValue('вул. Садова')
})

/**
 * Недописане слово. На iOS Enter із `isComposing` підтверджує варіант у японській чи китайській клавіатурі — фокус
 * лишається. На Android те саме натискання — це «✓» на клавіатурі, і людина чекає, що вона сховається.
 */
for (const [name, platform, ua, stays] of [['iOS', 'ios', IOS, true], ['Android', 'android', ANDROID, false]] as const) {
  test(`${name}: «готово» на недописаному слові ${stays ? 'лишає' : 'закриває'} клавіатуру`, async ({ browser }) => {
    const ctx = await browser.newContext({ ...deviceContext(DEVICES.find((d) => d.platform === platform)!), userAgent: ua })
    const page = await ctx.newPage()
    try {
      await atNewObject(page, platform)
      const field = page.getByLabel('Адреса')
      await field.click()
      await field.evaluate((el) => el.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', isComposing: true, bubbles: true, cancelable: true })))
      await page.waitForTimeout(150)
      expect(await field.evaluate((el) => el === document.activeElement)).toBe(stays)
    } finally { await ctx.close() }
  })
}

test('на компʼютері Enter фокуса не забирає — екранної клавіатури там немає', async ({ page }) => {
  await atNewObject(page, 'tdesktop')
  const field = page.getByLabel('Адреса')
  await field.click()
  await page.keyboard.press('Enter')
  await page.waitForTimeout(150)
  await expect(field).toBeFocused()
})

test('Enter у полі, де ввід — це дія, робить ДІЮ, а в описі — новий рядок', async ({ page }) => {
  await atNewObject(page)
  // Нова папка просто у формі: Enter створює її, а не лише ховає клавіатуру.
  const created: string[] = []
  await page.route('**/rest/v1/property_folders**', (r) => {
    if (r.request().method() !== 'POST') return r.fallback()
    created.push(r.request().postData() ?? '')
    return r.fulfill({ status: 201, contentType: 'application/json', body: JSON.stringify({ id: 'f0000000-0000-0000-0000-000000000009', name: 'Другий поверх', sort_order: 900 }) })
  })
  await page.locator('button.fr-tap', { hasText: 'Папка' }).click()
  await page.getByLabel('Назва нової папки').fill('Другий поверх')
  await page.getByLabel('Назва нової папки').press('Enter')
  await expect.poll(() => created.length, { message: 'Enter не створив папку' }).toBe(1)

  const text = page.getByLabel('Опис обʼєкта')
  await text.click()
  await text.pressSequentially('перший')
  await page.keyboard.press('Enter')
  await text.pressSequentially('другий')
  await expect(text).toHaveValue('перший\nдругий')
  await expect(text).toBeFocused()
})
