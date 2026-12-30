import { test, expect } from '@playwright/test'
import { setup } from './helpers/ownerFixtures'

/**
 * ЕКРАН, ЯКИЙ ЩЕ НЕ ЗАВАНТАЖЕНО, ВІДКРИТО БЕЗ МЕРЕЖІ.
 *
 * Екрани — ледачі чанки, і `property-detail` сплеш НЕ префетчить. Без мережі
 * чанк не приходить, і ErrorBoundary брав це за «застарілий чанк після деплою»
 * та перезавантажував сторінку. Перезавантаження без мережі відкривало сторінку
 * помилки БРАУЗЕРА замість застосунку (заміряно кадром: ERR_INTERNET_DISCONNECTED),
 * тобто все зникало, і вийти можна було лише перезапуском Mini App.
 * Тепер завантаження чекає на звʼязок (`whenOnline` у page.tsx).
 */
// Сусідні екрани тепер підвантажуються наперед (`lib/prefetch.ts`, на idle) — тож «ще не завантажений
// екран» буває лише там, де idle не настав (повільний пристрій, тап одразу після входу). Саме цей
// стан і відтворюємо: idle-колбеки не спрацьовують. Підміна — на живій сторінці, бо `page.clock`
// харнесу ставить власний `requestIdleCallback` пізніше за будь-який init-скрипт.
async function noIdle(page: import('@playwright/test').Page) {
  await page.evaluate(() => {
    (window as unknown as { requestIdleCallback: () => number }).requestIdleCallback = () => 0
  })
}

test('офлайн: тап по обʼєкту не перезавантажує застосунок, а з мережею екран відкривається сам', async ({ page, context }) => {
  await setup(page, null)
  await page.goto('/')
  await expect(page.getByText('Мої бази')).toBeVisible({ timeout: 20_000 })
  await noIdle(page)
  await page.getByText('БЦ Рубін').first().click()
  await expect(page.locator('.obj-card').first()).toBeVisible({ timeout: 10_000 })
  let reloaded = false
  page.on('framenavigated', (f) => { if (f === page.mainFrame()) reloaded = true })

  await context.setOffline(true)
  await expect(page.locator('.offline-banner')).toBeVisible({ timeout: 5000 })
  await page.locator('.obj-t', { hasText: 'Офіс 102' }).click()
  await page.waitForTimeout(2500)
  expect(reloaded, 'сторінка не перезавантажувалась').toBe(false)
  await expect(page.locator('#app-root')).toBeVisible()
  await expect(page.getByText('Щось пішло не так')).toHaveCount(0)
  await expect(page.getByText('Вийшла нова версія')).toHaveCount(0)

  await context.setOffline(false)
  await expect(page.getByRole('button', { name: 'Здати в оренду' })).toBeVisible({ timeout: 15_000 })
  expect(reloaded).toBe(false)
})

test('офлайн: Назад із заглушки недовантаженого екрана повертає до списку', async ({ page, context }) => {
  await setup(page, null)
  await page.goto('/')
  await expect(page.getByText('Мої бази')).toBeVisible({ timeout: 20_000 })
  await noIdle(page)
  await page.getByText('БЦ Рубін').first().click()
  await expect(page.locator('.obj-card').first()).toBeVisible({ timeout: 10_000 })
  await context.setOffline(true)
  await page.locator('.obj-t', { hasText: 'Офіс 102' }).click()
  await expect(page.locator('.scr-wait')).toBeVisible({ timeout: 5000 })
  await page.evaluate(() => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    for (const cb of (window as any).Telegram.WebApp.BackButton._cbs) cb()
  })
  await expect(page.locator('.obj-t', { hasText: 'Офіс 102' })).toBeVisible({ timeout: 5000 })
})
