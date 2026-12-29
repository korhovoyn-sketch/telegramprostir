import { test, expect, type Page } from '@playwright/test'
import { setup, openDb } from './helpers/ownerFixtures'

/**
 * СИГНАЛ ПРОПАВ ПОСЕРЕД ЗАПИТУ.
 *
 * `deep-lifecycle` і `folders-audit` перевіряють стан «вже офлайн»: подія
 * `offline` прийшла, гард не пускає запит. Але найчастіше буває інакше —
 * людина тапнула «Зберегти», запит пішов, і саме тоді звʼязок зник. Два
 * варіанти, обидва тут:
 *  • запит ОБІРВАНО (мережа віддала помилку) — тост про звʼязок, усе введене
 *    на місці, кнопку можна тиснути знову;
 *  • запит ЗАВИС (TCP без відповіді) — без межі кнопка крутилась хвилину й
 *    довше, форма стояла заблокованою. Межа — `REST_TIMEOUT_MS` у supabase.ts.
 */

async function failNext(page: Page, method: string, path: string, mode: 'abort' | 'hang') {
  const hits: string[] = []
  await page.route('**/*', (r) => {
    const rq = r.request()
    if (rq.method() !== method || !decodeURIComponent(rq.url()).includes(path)) return r.fallback()
    hits.push(rq.url())
    if (mode === 'abort') return r.abort('internetdisconnected')
    return new Promise<void>(() => { /* відповіді не буде ніколи */ })
  })
  return hits
}

async function openEdit(page: Page, name: string) {
  await page.locator('.obj-card', { hasText: name }).locator('.obj-more').click()
  await page.getByText('Редагувати', { exact: true }).click()
  await expect(page.getByText('Редагування')).toBeVisible({ timeout: 15_000 })
}

test('редагування: обрив під час збереження — тост про звʼязок, введене ціле, кнопка жива', async ({ page }) => {
  await setup(page, null)
  await openDb(page)
  await openEdit(page, 'Офіс 102')
  await page.getByLabel('Назва обʼєкта').fill('Офіс 102-Б')
  const hits = await failNext(page, 'PATCH', '/rest/v1/properties', 'abort')
  const save = page.getByRole('button', { name: 'Зберегти зміни' })
  await save.click()
  await expect(page.getByText('Немає зʼєднання. Перевірте інтернет і спробуйте ще раз.')).toBeVisible({ timeout: 10_000 })
  expect(hits.length, 'запит справді пішов і обірвався').toBeGreaterThan(0)
  await expect(page.getByLabel('Назва обʼєкта')).toHaveValue('Офіс 102-Б')
  await expect(save).toBeEnabled()
  await expect(page.getByText('Редагування')).toBeVisible()
})

test('здати в оренду: обрив — орендар і ставка лишаються, екран не закривається', async ({ page }) => {
  await setup(page, null)
  await openDb(page)
  await page.locator('.obj-t', { hasText: 'Офіс 102' }).click()
  await page.getByRole('button', { name: 'Здати в оренду' }).click()
  await page.getByLabel('Орендар').fill('ФОП Іваненко')
  await page.getByLabel('Орендна ставка').fill('20')
  await failNext(page, 'PATCH', '/rest/v1/properties', 'abort')
  await page.locator('.mbtn').click()
  await expect(page.getByText('Не вдалося здати в оренду')).toBeVisible({ timeout: 10_000 })
  await expect(page.getByText('Немає зʼєднання. Перевірте інтернет і спробуйте ще раз.')).toBeVisible()
  await expect(page.getByLabel('Орендар')).toHaveValue('ФОП Іваненко')
  await expect(page.getByLabel('Орендна ставка')).toHaveValue('20')
})

test('запит ЗАВИС: за межею кнопка звільняється, тост про звʼязок, введене ціле', async ({ page }) => {
  test.setTimeout(90_000)
  await setup(page, null)
  await openDb(page)
  await openEdit(page, 'Офіс 102')
  await page.getByLabel('Назва обʼєкта').fill('Офіс 102-В')
  await failNext(page, 'PATCH', '/rest/v1/properties', 'hang')
  const save = page.locator('button.mbtn')
  await save.click()
  // Антивакуум: запит справді висить — кнопка зайнята, а не одразу вільна.
  await expect(save).toHaveClass(/is-loading/)
  await page.waitForTimeout(5000)
  await expect(save).toHaveClass(/is-loading/)
  await expect(page.getByText('Немає зʼєднання. Перевірте інтернет і спробуйте ще раз.')).toBeVisible({ timeout: 40_000 })
  await expect(save).not.toHaveClass(/is-loading/)
  await expect(save).toBeEnabled()
  await expect(page.getByLabel('Назва обʼєкта')).toHaveValue('Офіс 102-В')
})

test('повільний звʼязок: оновлення списку, що доїхало посеред створення, НЕ звільняє кнопку — другого insert немає', async ({ page }) => {
  await setup(page, null)
  await openDb(page)
  const posts: string[] = []
  // Після входу в базу звʼязок стає повільним: список — 3 с, запис — 6 с.
  await page.route('**/rest/v1/properties**', async (r) => {
    const rq = r.request()
    if (rq.method() === 'GET') { await new Promise((res) => setTimeout(res, 3000)); return r.fallback() }
    if (rq.method() === 'POST') { posts.push(rq.url()); await new Promise((res) => setTimeout(res, 6000)); return r.fallback() }
    return r.fallback()
  })
  await page.locator('.fbtn').click()
  await expect(page.getByText('Новий обʼєкт')).toBeVisible({ timeout: 15_000 })
  await page.getByLabel('Назва обʼєкта').fill('Офіс 303')
  const cta = page.locator('button.mbtn')
  await cta.click()
  await expect(cta).toHaveClass(/is-loading/)
  // Список (3 с) доїжджає, поки запис (6 с) ще летить.
  await page.waitForTimeout(3500)
  await expect(cta, 'кнопка лишається зайнятою, поки летить запис').toHaveClass(/is-loading/)
  await cta.click({ force: true })
  await page.waitForTimeout(500)
  expect(posts, 'рівно один insert').toHaveLength(1)
})
