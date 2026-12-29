import { test, expect, type Page } from '@playwright/test'
import { setup, openDb } from './helpers/ownerFixtures'

/**
 * «НАЗАД» ПОСЕРЕД ФОРМИ НЕ ГУБИТЬ ВВЕДЕНЕ МОВЧКИ.
 *
 * `closing-confirmation` тримає лише закриття ВСЬОГО Mini App. Кнопка «Назад»
 * (шапка і нативна Telegram) знімала екран без жодного питання: правлені поля
 * обʼєкта, орендар, текст відгуку зникали від одного випадкового дотику.
 * Тепер — `guardedLeave` (lib/leaveGuard.ts). Перевіряємо обидва боки:
 * питає, коли є зміни, і НЕ питає, коли їх немає, — інакше підтвердження
 * стало б шумом, який учаться проклацувати.
 */

const ASK = 'Вийти без збереження?'
const sheet = (page: Page) => page.locator('.modal', { hasText: ASK })
const tgBack = (page: Page) => page.evaluate(() => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const cbs = (window as any).Telegram.WebApp.BackButton._cbs as (() => void)[]
  if (!cbs.length) throw new Error('BackButton без обробника')
  for (const cb of cbs) cb()
})
const headerBack = (page: Page) => page.locator('.hdr-back').first().click()

async function openEdit(page: Page) {
  await page.locator('.obj-card', { hasText: 'Офіс 102' }).locator('.obj-more').click()
  await page.getByText('Редагувати', { exact: true }).click()
  await expect(page.getByText('Редагування')).toBeVisible({ timeout: 15_000 })
}

test('редагування: змінене поле — шапка питає; «Скасувати» лишає форму з введеним, «Вийти» виходить', async ({ page }) => {
  await setup(page, null)
  await openDb(page)
  await openEdit(page)
  await page.getByLabel('Назва обʼєкта').fill('Офіс 102-Б')
  await headerBack(page)
  await expect(sheet(page)).toBeVisible()
  await sheet(page).getByRole('button', { name: 'Скасувати' }).click()
  await expect(sheet(page)).toHaveCount(0, { timeout: 3000 })
  await expect(page.getByText('Редагування')).toBeVisible()
  await expect(page.getByLabel('Назва обʼєкта')).toHaveValue('Офіс 102-Б')

  await headerBack(page)
  await sheet(page).getByRole('button', { name: 'Вийти', exact: true }).click()
  await expect(page.getByText('Редагування')).toHaveCount(0, { timeout: 5000 })
})

test('нативна кнопка Telegram «Назад» теж питає', async ({ page }) => {
  await setup(page, null)
  await openDb(page)
  await openEdit(page)
  await page.getByLabel('Поверх').fill('7')
  await tgBack(page)
  await expect(sheet(page)).toBeVisible()
})

test('без змін — виходить одразу; змінене й повернене назад — теж', async ({ page }) => {
  await setup(page, null)
  await openDb(page)
  await openEdit(page)
  // Тап по полю — дія, але не зміна.
  await page.getByLabel('Назва обʼєкта').click()
  await headerBack(page)
  await expect(page.getByText('Редагування')).toHaveCount(0, { timeout: 5000 })
  await expect(sheet(page)).toHaveCount(0)

  await openEdit(page)
  const name = page.getByLabel('Назва обʼєкта')
  await name.fill('Тимчасово')
  await name.fill('Офіс 102')
  await tgBack(page)
  await expect(page.getByText('Редагування')).toHaveCount(0, { timeout: 5000 })
  await expect(sheet(page)).toHaveCount(0)
})

test('після успішного збереження вихід НЕ питає', async ({ page }) => {
  await setup(page, null)
  await openDb(page)
  await openEdit(page)
  await page.getByLabel('Назва обʼєкта').fill('Офіс 102-Б')
  await page.getByRole('button', { name: 'Зберегти зміни' }).click()
  await expect(page.getByText('Редагування')).toHaveCount(0, { timeout: 10_000 })
  await expect(sheet(page)).toHaveCount(0)
})

test('здати в оренду: набраний орендар — питає', async ({ page }) => {
  await setup(page, null)
  await openDb(page)
  await page.locator('.obj-t', { hasText: 'Офіс 102' }).click()
  await page.getByRole('button', { name: 'Здати в оренду' }).click()
  await page.getByLabel('Орендар').fill('ФОП Іваненко')
  await headerBack(page)
  await expect(sheet(page)).toBeVisible()
})

test('нова база: введена назва — питає; порожня форма — ні', async ({ page }) => {
  await setup(page, null)
  await page.goto('/')
  await expect(page.getByText('Мої бази')).toBeVisible({ timeout: 20_000 })
  await page.locator('.fbtn').click()
  await expect(page.getByLabel('Назва бази')).toBeVisible()
  await headerBack(page)
  await expect(page.getByLabel('Назва бази')).toHaveCount(0, { timeout: 5000 })

  await page.locator('.fbtn').click()
  await page.getByLabel('Назва бази').fill('Склад')
  await headerBack(page)
  await expect(sheet(page)).toBeVisible()
})

test('відгук: набраний текст — питає і шапка, і закриття Mini App', async ({ page }) => {
  await setup(page, null)
  await page.goto('/')
  await expect(page.getByText('Мої бази')).toBeVisible({ timeout: 20_000 })
  await page.locator('.tabbar [aria-label="Профіль"]').click()
  await page.getByText('Написати нам').click()
  const box = page.locator('textarea').first()
  await expect(box).toBeVisible({ timeout: 10_000 })
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const closing = () => page.evaluate(() => (window as any).__tgClosingConfirm === true)
  expect(await closing(), 'порожній відгук не питає').toBe(false)
  await box.fill('Не працює експорт')
  await expect.poll(closing).toBe(true)
  await headerBack(page)
  await expect(sheet(page)).toBeVisible()
})
