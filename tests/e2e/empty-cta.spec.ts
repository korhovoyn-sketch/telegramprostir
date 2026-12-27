import { test, expect, type Page, type Route } from '@playwright/test'
import { setupApp, DEFAULT_USER, jsonRoute, skipCoachmarks } from './helpers/harness'

/**
 * ПОРОЖНІЙ СТАН НЕ ДУБЛЮЄ ПЕРВИННУ ДІЮ.
 *
 * `CollectionsScreen` малював у порожньому стані `.mbtn` «Створити підбірку» і
 * ЗАРАЗ ЖЕ плаваючу `.fbtn` із ТИМ САМИМ підписом — дві однакові кнопки на
 * екрані, де прокручувати нема чого, тобто плаваюча не додає нічого, крім
 * сумніву «а це та сама дія?». На `db-list` те саме.
 *
 * ВИМОГА — РІВНО ОДНА дія, а не «немає однакових підписів». Слабше правило на
 * `db-list` проходило б і зі зламаним кодом: там підписи й так різні
 * («Створити першу базу» проти «Створити базу»), тобто гард був би зелений на
 * тому самому дефекті.
 */

const OWNER = { ...DEFAULT_USER, role: 'owner' as const, first_name: 'Микола' }
const REALTOR = { ...DEFAULT_USER, role: 'realtor' as const, first_name: 'Олена' }

async function emptyBackend(page: Page, user: typeof OWNER | typeof REALTOR) {
  await setupApp(page, { user })
  await skipCoachmarks(page)
  for (const t of ['databases', 'properties', 'collections', 'realtor_subscriptions',
                   'db_members', 'notifications', 'property_photos', 'property_views']) {
    await page.route(`**/rest/v1/${t}**`, (r: Route) => jsonRoute(r, []))
  }
}

/**
 * Підписи первинних дій, які РЕАЛЬНО на екрані.
 *
 * `opacity`/`pointer-events` перевіряються не заради повноти: FAB ховається
 * класом `fab-off`, тобто лишається в DOM із ненульовою висотою й
 * `visibility:visible` — перша версія зонда через це рахувала схований FAB як
 * видимий і завалила власний же фікс.
 */
async function ctaLabels(page: Page): Promise<string[]> {
  return page.evaluate(() =>
    [...document.querySelectorAll<HTMLElement>('.mbtn, .fbtn')]
      .filter((b) => {
        const cs = getComputedStyle(b)
        return b.getBoundingClientRect().height > 0 && cs.visibility !== 'hidden'
          && Number(cs.opacity) > 0.01 && cs.pointerEvents !== 'none'
      })
      .map((b) => (b.textContent ?? '').trim().replace(/^\+\s*/, '').toLowerCase()))
}

test('порожні бази: рівно одна первинна дія', async ({ page }) => {
  await emptyBackend(page, OWNER)
  await page.goto('/')
  await expect(page.getByText('Немає баз')).toBeVisible({ timeout: 20_000 })
  await page.waitForTimeout(600)

  const labels = await ctaLabels(page)
  expect(labels, `на порожньому екрані має бути РІВНО одна первинна дія: ${labels.join(' | ')}`)
    .toHaveLength(1)
})

// Третій екран того самого класу, знайдений проходом на живій базі: щойно
// створена база малювала зелену «Додати перший обʼєкт» і під нею плаваючу
// «Додати обʼєкт» — це ПЕРШИЙ екран нового власника після створення бази.
test('порожня база: рівно одна первинна дія', async ({ page }) => {
  await emptyBackend(page, OWNER)
  const DB = { id: '10000000-0000-0000-0000-000000000001', owner_id: OWNER.id, name: 'БЦ Порожній', address: null,
    type: 'business_center', color: 'blue', created_at: '2025-09-01T09:00:00.000Z', updated_at: '2025-09-01T09:00:00.000Z', properties: [] }
  await page.route('**/rest/v1/databases**', (r: Route) =>
    jsonRoute(r, (r.request().headers()['accept'] ?? '').includes('object') ? DB : [DB]))
  await page.goto('/')
  await page.getByText('БЦ Порожній').first().click()
  await expect(page.getByText('Немає обʼєктів')).toBeVisible({ timeout: 20_000 })
  await page.waitForTimeout(600)

  const labels = await ctaLabels(page)
  expect(labels, `на порожньому екрані має бути РІВНО одна первинна дія: ${labels.join(' | ')}`)
    .toHaveLength(1)
  // Підказка не сміє посилатись на кнопку, якої на екрані немає.
  await expect(page.locator('.empty-s')).not.toContainText('+')
})

test('порожні підбірки: рівно одна первинна дія', async ({ page }) => {
  await emptyBackend(page, REALTOR)
  await page.goto('/')
  await expect(page.getByText('Робочі бази')).toBeVisible({ timeout: 20_000 })
  await page.locator('.tabbar [aria-label="Підбірки"]').click()
  await expect(page.getByText('Немає підбірок')).toBeVisible({ timeout: 15_000 })
  await page.waitForTimeout(600)

  const labels = await ctaLabels(page)
  expect(labels, `на порожньому екрані має бути РІВНО одна первинна дія: ${labels.join(' | ')}`)
    .toHaveLength(1)
})

/**
 * Те саме для ЧИТАЛКИ й клавіатури. `pointer-events:none` ховає схований FAB
 * лише від пальця: він лишався в дереві доступності й у порядку Tab, тож
 * читалка озвучувала дві «Створити підбірку», а тест, що брав `.first()`,
 * інколи влучав саме в невидиму (флейк `server-failures`, «нова підбірка»).
 */
test('порожні підбірки: схований FAB недосяжний для читалки й Tab', async ({ page }) => {
  await emptyBackend(page, REALTOR)
  await page.goto('/')
  await expect(page.getByText('Робочі бази')).toBeVisible({ timeout: 20_000 })
  await page.locator('.tabbar [aria-label="Підбірки"]').click()
  await expect(page.getByText('Немає підбірок')).toBeVisible({ timeout: 15_000 })
  // Антивакуум: схований FAB справді є в DOM — інакше «одна» нічого не доводить.
  await expect(page.locator('.fbtn.fab-off')).toHaveCount(1)
  await expect(page.getByRole('button', { name: 'Створити підбірку' }),
    'схований FAB лишився в дереві доступності').toHaveCount(1)
  const focusable = await page.locator('.fbtn.fab-off').evaluate((b) => {
    b.focus()
    return document.activeElement === b
  })
  expect(focusable, 'схований FAB досяжний з клавіатури').toBe(false)
})

/**
 * Пульсація порожнього стану й спінер завантаження живуть в ОДНОМУ `::after`
 * однакової специфічності: правило пульсації, оголошене нижче у файлі,
 * перебивало спінер — під час створення крутилось не те кільце.
 */
test('порожні підбірки: під час створення CTA показує спінер, а не пульсацію', async ({ page }) => {
  await emptyBackend(page, REALTOR)
  // Створення «висить», щоб застати стан is-loading.
  await page.route('**/rest/v1/collections**', async (r) => {
    if (r.request().method() === 'POST') { await new Promise((res) => setTimeout(res, 4000)); return r.abort() }
    return r.fallback()
  })
  await page.goto('/')
  await expect(page.getByText('Робочі бази')).toBeVisible({ timeout: 20_000 })
  await page.locator('.tabbar [aria-label="Підбірки"]').click()
  await expect(page.getByText('Немає підбірок')).toBeVisible({ timeout: 15_000 })
  const cta = page.locator('.mbtn-flow.cta-pulse')
  // Антивакуум: до натиску пульсація справді є.
  expect(await cta.evaluate((b) => getComputedStyle(b, '::after').animationName)).toContain('ctaPulse')
  await cta.click()
  await expect(cta).toHaveClass(/is-loading/)
  const after = await cta.evaluate((b) => {
    const cs = getComputedStyle(b, '::after')
    return { name: cs.animationName, w: cs.width }
  })
  expect(after.name).toContain('spin')
  expect(after.w).toBe('20px')
})
