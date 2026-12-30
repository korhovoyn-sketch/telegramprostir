import { test, expect } from '@playwright/test'
import { setup, openDb, OCCUPIED, FREE, DB_ID } from './helpers/ownerFixtures'
import { jsonRoute } from './helpers/harness'

/**
 * ЗВʼЯЗОК ПОВІЛЬНИЙ АБО ПОВЕРНУВСЯ.
 *  • «Повільне зʼєднання» (тип `info`) малювався як УСПІХ — зелена галочка;
 *  • список, що стояв на екрані, поки звʼязку не було, лишався старим і після
 *    тоста «Зʼєднання відновлено», доки людина не вийде й не зайде знову.
 */

test('«Повільне зʼєднання» — інформаційний тост, а не зелена галочка успіху', async ({ page }) => {
  await setup(page, null, async (p) => {
    await p.route('**/rest/v1/databases**', async (r) => {
      await new Promise((res) => setTimeout(res, 6000))
      return r.fallback()
    })
  })
  await page.goto('/')
  const toast = page.locator('.toast', { hasText: 'Повільне зʼєднання' })
  await expect(toast).toBeVisible({ timeout: 15_000 })
  await expect(toast).toHaveClass(/\binfo\b/)
  const bg = await toast.evaluate((el) => getComputedStyle(el).backgroundColor)
  expect(bg, 'фон — не зелений тост успіху').not.toContain('52, 199, 89')
})

test('звʼязок повернувся — відкритий список обʼєктів тихо доганяє сервер', async ({ page, context }) => {
  const NEW = { ...FREE, id: '20000000-0000-0000-0000-000000000003', name: 'Офіс 103', sort_order: 300 }
  const server = { rows: [OCCUPIED, FREE] }
  await setup(page, null, async (p) => {
    await p.route('**/rest/v1/properties**', (r) => {
      const rq = r.request()
      if (rq.method() !== 'GET' || (rq.headers()['accept'] ?? '').includes('object')) return r.fallback()
      if (!decodeURIComponent(rq.url()).includes(`db_id=eq.${DB_ID}`)) return r.fallback()
      return jsonRoute(r, server.rows)
    })
  })
  await openDb(page)
  await expect(page.getByText('Всі (2)')).toBeVisible()
  await context.setOffline(true)
  await expect(page.locator('.offline-banner')).toBeVisible({ timeout: 5000 })
  // Поки звʼязку не було, на сервері зʼявився обʼєкт (додав інший пристрій).
  server.rows = [OCCUPIED, FREE, NEW]
  await context.setOffline(false)
  await expect(page.getByText('Всі (3)')).toBeVisible({ timeout: 10_000 })
  await expect(page.locator('.obj-t', { hasText: 'Офіс 103' })).toBeVisible()
})
