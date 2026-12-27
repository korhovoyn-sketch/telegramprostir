import { test, expect, type Page } from '@playwright/test'
import { setupApp, DEFAULT_USER, jsonRoute } from './helpers/harness'

// «Написати нам» (083). Роками ця кнопка вела в чат бота, а бот на вільний
// текст відповідав довідкою — повідомлення не зберігалось НІДЕ. Тепер воно
// лягає в базу через `log_app_event`. Гард питає три речі: що саме летить на
// сервер, що порожнє не летить зовсім, і що відмова сервера не прикидається
// успіхом (інакше людина думала б, що її почули).

const USER = { ...DEFAULT_USER, role: 'owner' as const, first_name: 'Микола' }

type Call = { p_kind: string; p_name: string | null; p_message: string | null; p_version: string | null; p_context: Record<string, unknown> | null }

async function setup(page: Page, reply: boolean, calls: Call[]) {
  await setupApp(page, { user: USER })
  await page.route('**/rest/v1/rpc/log_app_event', async (r) => {
    const body = r.request().postDataJSON() as Call
    calls.push(body)
    return jsonRoute(r, body.p_kind === 'feedback' ? reply : false)
  })
  await page.addInitScript(() =>
    localStorage.setItem('ob_v1', JSON.stringify(['owner-fab', 'obj-fab', 'realtor-qr', 'col-fab'])))
  await page.goto('/')
  await expect(page.getByText('Мої бази')).toBeVisible({ timeout: 20_000 })
  await page.locator('.tabbar [aria-label="Профіль"]').click()
  await expect(page.getByText('Налаштування')).toBeVisible({ timeout: 15_000 })
  await page.getByRole('button', { name: 'Написати нам' }).click()
  await expect(page.getByLabel('Ваше повідомлення')).toBeVisible({ timeout: 15_000 })
}

const feedback = (calls: Call[]) => calls.filter((c) => c.p_kind === 'feedback')

test('повідомлення летить у базу з текстом і версією, після — подяка й повернення в Профіль', async ({ page }) => {
  const calls: Call[] = []
  await setup(page, true, calls)
  const send = page.getByRole('button', { name: 'Надіслати' })
  await expect(send).toBeDisabled()

  await page.getByLabel('Ваше повідомлення').fill('  Пошук не знаходить обʼєкт за адресою  ')
  await send.click()
  await expect(page.getByText('Дякуємо!')).toBeVisible({ timeout: 10_000 })
  await expect(page.getByText('Налаштування')).toBeVisible({ timeout: 10_000 })

  const sent = feedback(calls)
  expect(sent).toHaveLength(1)
  expect(sent[0].p_message).toBe('Пошук не знаходить обʼєкт за адресою')
  expect(sent[0].p_name).toBe('profile')
  expect(sent[0].p_version).toBeTruthy()
  expect(sent[0].p_context).toEqual({ lang: 'uk' })
})

test('лише пробіли — кнопка неактивна, запиту немає', async ({ page }) => {
  const calls: Call[] = []
  await setup(page, true, calls)
  await page.getByLabel('Ваше повідомлення').fill('    ')
  await expect(page.getByRole('button', { name: 'Надіслати' })).toBeDisabled()
  await page.waitForTimeout(300)
  expect(feedback(calls)).toHaveLength(0)
})

test('сервер відмовив — помилка, текст на місці, екран не закривається', async ({ page }) => {
  const calls: Call[] = []
  await setup(page, false, calls)
  await page.getByLabel('Ваше повідомлення').fill('Не відкривається база')
  await page.getByRole('button', { name: 'Надіслати' }).click()
  await expect(page.getByText('Не вдалося надіслати')).toBeVisible({ timeout: 10_000 })
  await expect(page.getByLabel('Ваше повідомлення')).toHaveValue('Не відкривається база')
  await expect(page.getByText('Дякуємо!')).toHaveCount(0)
  expect(feedback(calls)).toHaveLength(1)
})
