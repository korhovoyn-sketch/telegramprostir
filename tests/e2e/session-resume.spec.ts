import { test, expect, type Page, type Route } from '@playwright/test'
import { setup, openDb, USER } from './helpers/ownerFixtures'
import { jsonRoute } from './helpers/harness'

/**
 * СЕСІЯ ПРОТУХЛА ПОСЕРЕД РОБОТИ.
 *
 * Telegram згорнули на годину; refresh-токен за цей час витратив інший пристрій
 * (CloudStorage спільна, повторне використання сервер відкликає). Доти:
 *  • SIGNED_OUT від GoTrue → `navigateRoot('welcome')` посеред форми, разом з
 *    усім введеним;
 *  • запит із простроченим JWT (401 PGRST301) падав «Спробуйте ще раз», і повтор
 *    не міг допомогти — токен лишався той самий.
 * Тепер — тихий вхід через initData (`silentReauth`) і повтор запиту.
 */

function jwt(expInSec: number): string {
  const enc = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url')
  return `${enc({ alg: 'HS256', typ: 'JWT' })}.${enc({
    sub: USER.id, email: `${USER.tg_id}@telegram.propspace.app`, aud: 'authenticated', role: 'authenticated',
    iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + expInSec,
  })}.sig`
}

// Тіло помилки — напряму, не через jsonRoute: той проєктує відповідь за `select=`
// запиту, і PATCH-у з `select=id` діставалось `{}` замість коду помилки.
const expired = (r: Route) => r.fulfill({
  status: 401, contentType: 'application/json',
  body: JSON.stringify({ code: 'PGRST301', details: null, hint: null, message: 'JWT expired' }),
})

async function openEdit(page: Page) {
  await openDb(page)
  await page.locator('.obj-card', { hasText: 'Офіс 102' }).locator('.obj-more').click()
  await page.getByText('Редагувати', { exact: true }).click()
  await expect(page.getByText('Редагування')).toBeVisible({ timeout: 15_000 })
}

/** Рахує ПОВТОРНІ входи — ті, що сталися після того, як застосунок уже працював. */
async function countLogins(page: Page, ok: boolean) {
  const w = { logins: 0 }
  await page.route('**/functions/v1/telegram-auth**', (r) => {
    if (r.request().method() !== 'POST') return r.fallback()
    w.logins++
    if (!ok) return jsonRoute(r, { error: 'down' }, 500)
    return jsonRoute(r, { access_token: jwt(4 * 3600), refresh_token: `refresh-new-${w.logins}`, user: USER, is_new: false })
  })
  return w
}

test('прострочений JWT на збереженні: тихий вхід і повтор — зміни збережено, екран не змінився', async ({ page }) => {
  await setup(page, null)
  await openEdit(page)
  const w = await countLogins(page, true)
  const patches: string[] = []
  await page.route('**/rest/v1/properties**', (r) => {
    if (r.request().method() !== 'PATCH') return r.fallback()
    patches.push(r.request().headers()['authorization'] ?? '')
    if (patches.length === 1) return expired(r)
    return r.fallback()
  })
  await page.getByLabel('Назва обʼєкта').fill('Офіс 102-Б')
  await page.getByRole('button', { name: 'Зберегти зміни' }).click()
  await expect(page.getByText('Редагування')).toHaveCount(0, { timeout: 15_000 })
  expect(w.logins, 'тихий вхід стався').toBe(1)
  expect(patches).toHaveLength(2)
  expect(patches[1], 'повтор іде з НОВИМ токеном').not.toBe(patches[0])
  await expect(page.getByText(/Увійти|Telegram/).filter({ hasText: 'Увійти' })).toHaveCount(0)
})

test('тихий вхід не вдався — форма лишається з введеним, без викидання на вхід', async ({ page }) => {
  await setup(page, null)
  await openEdit(page)
  await countLogins(page, false)
  await page.route('**/rest/v1/properties**', (r) => r.request().method() === 'PATCH'
    ? expired(r) : r.fallback())
  await page.getByLabel('Назва обʼєкта').fill('Офіс 102-В')
  await page.getByRole('button', { name: 'Зберегти зміни' }).click()
  await expect(page.locator('.toast')).toBeVisible({ timeout: 10_000 })
  await expect(page.getByText('Редагування')).toBeVisible()
  await expect(page.getByLabel('Назва обʼєкта')).toHaveValue('Офіс 102-В')
})

test('refresh-токен відкликано, поки застосунок спав: SIGNED_OUT не викидає з форми', async ({ page }) => {
  await setup(page, null)
  await openEdit(page)
  const w = await countLogins(page, true)
  let refreshes = 0
  await page.route('**/auth/v1/token**', (r) => { refreshes++; return jsonRoute(r, {
    code: 'refresh_token_already_used', error: 'invalid_grant', error_code: 'refresh_token_already_used',
    msg: 'Invalid Refresh Token: Already Used', error_description: 'Invalid Refresh Token: Already Used',
  }, 400) })
  await page.getByLabel('Назва обʼєкта').fill('Офіс 102-Г')
  // «Сон» на години: збережена сесія прострочена, вебвʼю знову видиме — GoTrue
  // відновлює її і пробує refresh, а той відкликано.
  await page.evaluate(() => {
    for (const k of Object.keys(localStorage)) {
      if (!/^sb-.*-auth-token$/.test(k)) continue
      const v = JSON.parse(localStorage.getItem(k) ?? '{}')
      v.expires_at = Math.floor(Date.now() / 1000) - 60
      localStorage.setItem(k, JSON.stringify(v))
    }
    document.dispatchEvent(new Event('visibilitychange'))
  })
  await expect.poll(() => refreshes, { timeout: 10_000 }).toBeGreaterThan(0)
  await expect.poll(() => w.logins, { timeout: 15_000 }).toBeGreaterThan(0)
  await expect(page.getByText('Редагування')).toBeVisible()
  await expect(page.getByLabel('Назва обʼєкта')).toHaveValue('Офіс 102-Г')
})
