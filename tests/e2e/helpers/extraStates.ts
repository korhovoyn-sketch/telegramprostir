import { expect, type Page } from '@playwright/test'
import { OWNER, ownerFixtures, realtorFixtures, guestFixtures, atDbList, atDbObjects, viaDbMenu, type ScreenStep } from './screens'
import { jsonRoute } from './harness'

/**
 * Стани, яких ОБХІД (`ALL_GROUPS`) не відкриває: поля й контроли зʼявляються
 * лише ДІЄЮ на екрані або в іншої ролі. Спільні для інструментів `_field-fit`
 * і `_fit-all`. Профіль гостя/рієлтора і з доступом гостя — бо в обході є лише
 * профіль власника без гостьового доступу (два сегменти ролі замість трьох).
 */
type Group = { role: string; fixtures: (p: Page, platform?: string) => Promise<void>; screens: ScreenStep[] }

const toProfile = async (page: Page) => {
  await page.locator('.tabbar [aria-label="Профіль"]').click()
  await expect(page.locator('.fr-seg[role=radiogroup]')).toBeVisible({ timeout: 15_000 })
}
const newForm = async (page: Page) => {
  await atDbObjects(page)
  await page.getByLabel('Додати обʼєкт').click()
  await expect(page.getByText('Новий обʼєкт')).toBeVisible({ timeout: 15_000 })
}
const FORM_STATES: ScreenStep[] = [
  { label: 'form-sale', go: async (page) => { await newForm(page); await page.locator('.fr-seg-b', { hasText: 'Продаж' }).click() } },
  { label: 'form-occupied', go: async (page) => { await newForm(page); await page.locator('.fr-seg-b', { hasText: 'Зайнято' }).click() } },
  { label: 'form-bulk', go: async (page) => {
    await newForm(page)
    await page.getByLabel('Назва обʼєкта', { exact: true }).fill('Офіс 1')
    await page.getByLabel('Більше обʼєктів').click(); await page.getByLabel('Більше обʼєктів').click()
    await expect(page.getByLabel('Назва обʼєкта 2')).toBeVisible()
  } },
  { label: 'form-folder', go: async (page) => {
    await newForm(page)
    await page.locator('button.fr-tap', { hasText: 'Папка' }).click()
    await expect(page.getByLabel('Назва нової папки')).toBeVisible()
  } },
  { label: 'folder-rename', go: async (page) => {
    await viaDbMenu(page, 'Папки', /Групуйте|Додати папку/)
    await page.getByLabel('Перейменувати').first().click()
  } },
  { label: 'team-invite', go: async (page) => {
    await viaDbMenu(page, 'Команда', /Команда|Запросити/)
    await page.getByLabel('Запросити в команду').click()
    await expect(page.getByRole('button', { name: 'Створити' })).toBeVisible({ timeout: 15_000 })
  } },
  { label: 'parking-form', go: async (page) => {
    const db = { id: '10000000-0000-0000-0000-000000000001', owner_id: OWNER.id, name: 'БЦ Рубін', address: 'a',
      type: 'parking', color: 'purple', share_token: 'aabbccddeeff001122334455', share_expires_at: null,
      created_at: '2025-09-01T09:00:00.000Z', updated_at: '2025-09-01T09:00:00.000Z', properties: [] }
    await page.route('**/rest/v1/databases**', (r) =>
      jsonRoute(r, (r.request().headers()['accept'] ?? '').includes('object') ? db : [db]))
    await newForm(page)
  } },
]


export const EXTRA_GROUPS: Group[] = [
  { role: 'owner-extra', fixtures: ownerFixtures, screens: [
    ...FORM_STATES,
    { label: 'profile-with-guest-access', go: async (page) => {
      await page.route('**/rest/v1/guest_links**', (r) => jsonRoute(r, [{ id: '99000000-0000-0000-0000-000000000001' }]))
      await atDbList(page); await toProfile(page)
      await expect(page.locator('.fr-seg[role=radiogroup] .fr-seg-b')).toHaveCount(3)
    } },
  ] },
  { role: 'realtor-extra', fixtures: realtorFixtures, screens: [
    { label: 'profile-realtor', go: async (page) => {
      await page.goto('/'); await expect(page.locator('.tabbar')).toBeVisible({ timeout: 20_000 }); await toProfile(page)
    } },
  ] },
  { role: 'guest-extra', fixtures: guestFixtures, screens: [
    { label: 'profile-guest', go: async (page) => {
      await page.goto('/'); await expect(page.locator('.tabbar')).toBeVisible({ timeout: 20_000 }); await toProfile(page)
    } },
  ] },
]
