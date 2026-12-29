import { test, expect, type Page } from '@playwright/test'
import { ownerFixtures } from './helpers/screens'

/**
 * «Мої бази» не стрибають, поки доїжджають дані.
 *
 * Заміряно Layout Instability API з мережею, затриманою на 600 мс:
 *  - аватарки людей із доступом (окремий запит) вищі за колонку суми — 64 проти
 *    49px — і, зʼявляючись, штовхали факти, пошук і весь список на 15px. На
 *    теплому старті теж: кеш малював картку без них;
 *  - на холодному старті (кеш старший за добу) картка малювалась без рядка суми
 *    й з нулями, а потім сума розсувала її на 61px.
 * Лікує резерв місця під аватарки і запамʼятована ФОРМА зведення
 * (`ps_dl_shape`). CLS цей клас бачить, бо факти й пошук ПЕРЕЖИВАЮТЬ прихід даних
 * (на відміну від заміни скелетона карток — див. loading-states).
 */

// Лише зсуви ПІСЛЯ першого кадру «Моїх баз»: старт застосунку осідає сам один
// раз (#app-root бере висоту від Telegram замість вікна — див. loading-states), і
// цей зсув на сплеші залежить від таймінгу, а не від екрана, який тут міряють.
async function resetShifts(page: Page) {
  await page.evaluate(() => { (window as unknown as { __ls: number[] }).__ls.length = 0 })
}
async function shiftsAfterFirstPaint(page: Page) {
  return page.evaluate(() => (window as unknown as { __ls: number[] }).__ls.reduce((s, v) => s + v, 0))
}

async function setup(page: Page) {
  await page.addInitScript(() => {
    const w = window as unknown as { __ls: number[] }
    w.__ls = []
    new PerformanceObserver((l) => {
      for (const e of l.getEntries() as (PerformanceEntry & { value: number; hadRecentInput: boolean })[]) if (!e.hadRecentInput) w.__ls.push(e.value)
    }).observe({ type: 'layout-shift', buffered: true })
  })
  await ownerFixtures(page)
  await page.route('**/rest/v1/**', async (r) => { await new Promise((res) => setTimeout(res, 600)); return r.fallback() })
}

// Лейаутна позиція (offsetTop до тіла екрана), а НЕ getBoundingClientRect: перший
// кадр екрана йде під анімацією входу (`screenEnter`, transform), і бокс із
// трансформацією давав різницю там, де лейаут не зрушив ні на піксель.
async function facts(page: Page) {
  return page.locator('.dl-facts').evaluate((el) => {
    let y = 0
    for (let n: HTMLElement | null = el as HTMLElement; n && !n.classList.contains('body'); n = n.offsetParent as HTMLElement | null) y += n.offsetTop
    return Math.round(y)
  })
}

test('теплий старт: свіжі дані й аватарки команди не зсувають факти, пошук і список', async ({ page }) => {
  await setup(page)
  await page.goto('/')
  await expect(page.locator('.ap-btn')).toBeVisible({ timeout: 20_000 })
  await page.waitForTimeout(800)

  await page.reload()
  await expect(page.locator('.dl-facts')).toBeVisible({ timeout: 20_000 })
  const before = await facts(page)
  await resetShifts(page)
  // Антивакуум: замір «до» мусить бути ДО приходу аватарок, інакше before === after завжди.
  await expect(page.locator('.ap-btn')).toHaveCount(0)
  await expect(page.locator('.ap-btn')).toBeVisible({ timeout: 10_000 })
  await page.waitForTimeout(600)
  expect(await facts(page)).toBe(before)
  expect(await shiftsAfterFirstPaint(page)).toBeLessThan(0.001)
})

test('холодний старт із запамʼятованою формою: сума має місце заздалегідь, нулів немає', async ({ page }) => {
  await setup(page)
  await page.goto('/')
  await expect(page.locator('.ap-btn')).toBeVisible({ timeout: 20_000 })
  await page.waitForTimeout(800)
  // Кеш протух (TTL доба), підказка форми лишилась.
  await page.evaluate(() => { for (const k of Object.keys(localStorage)) if (k.startsWith('snap_v')) localStorage.removeItem(k) })

  await page.reload()
  await expect(page.locator('.dl-facts')).toBeVisible({ timeout: 20_000 })
  const before = await facts(page)
  await resetShifts(page)
  await expect(page.locator('.dl-price-skel').first(), 'заглушка суми на місці').toBeVisible()
  await expect(page.locator('.dl-facts b').first(), 'поки даних немає — не «0»').toHaveText('—')
  await expect(page.locator('.ps-price').first()).toContainText('$', { timeout: 10_000 })
  await expect(page.locator('.ap-btn')).toBeVisible({ timeout: 10_000 })
  await page.waitForTimeout(600)
  expect(await facts(page)).toBe(before)
  expect(await shiftsAfterFirstPaint(page)).toBeLessThan(0.001)
})

// Резерв місця під аватарки — лише коли люди з доступом Є. Перша версія фікса
// резервувала його кожному власнику, і в того, хто без команди й гостей, під
// сумою зʼявлялось 15px порожнечі (знайдено на перезнятому кадрі).
test('власник без команди й гостей: під сумою немає порожнього резерву', async ({ page }) => {
  await setup(page)
  await page.route('**/rest/v1/db_members**', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: '[]' }))
  await page.route('**/rest/v1/guest_links**', (r) => r.fulfill({ status: 200, contentType: 'application/json', body: '[]' }))
  await page.goto('/')
  await expect(page.locator('.ps-price').first()).toContainText('$', { timeout: 20_000 })
  await page.waitForTimeout(1500)
  for (const pass of ['перший вхід', 'повторний вхід']) {
    const m = await page.locator('.dl-top').first().evaluate((el) => ({
      top: el.getBoundingClientRect().height,
      left: (el.firstElementChild as HTMLElement).getBoundingClientRect().height,
    }))
    expect(m.top - m.left, `${pass}: рядок суми не вищий за саму суму`).toBeLessThan(1)
    await expect(page.locator('.ap-btn')).toHaveCount(0)
    if (pass === 'перший вхід') { await page.reload(); await expect(page.locator('.dl-top')).toBeVisible({ timeout: 20_000 }); await page.waitForTimeout(1500) }
  }
})
