import { test, expect } from '@playwright/test'
import { atDbObjects, ownerFixtures } from './helpers/screens'

/**
 * «Все трохи лагає» (запис власника 30.12.2026) — дві затримки, які видно на пристрої, а не в
 * цифрах мережі:
 *  1. екран обʼєкта щоразу стояв на спінері, доки не доїде запит одного рядка (після «Зберегти»
 *     ~2 с), хоча рядок уже лежав у кеші списку бази;
 *  2. перехід на ще не завантажений лінивий екран («Здати в оренду») показував порожній чорний
 *     кадр, поки вантажився його код.
 */

test('екран обʼєкта малюється з кешу одразу, не чекаючи запиту', async ({ page }) => {
  await ownerFixtures(page)
  await atDbObjects(page) // список бази лягає в кеш
  let singleHits = 0
  await page.route(/\/rest\/v1\/properties\?.*[?&]id=eq\./, async (route) => {
    singleHits++
    await new Promise((r) => setTimeout(r, 3000))
    await route.fallback()
  })
  const t0 = Date.now()
  await page.locator('.obj-card').filter({ hasText: 'Офіс 102' }).locator('.obj-t').click()
  await expect(page.getByRole('button', { name: /Здати в оренду/ })).toBeVisible({ timeout: 2500 })
  expect(Date.now() - t0, 'екран чекав на запит замість кешу').toBeLessThan(2500)
  await expect(page.locator('.loader-wrap')).toHaveCount(0)
  // Антивакуум: свіжий рядок усе одно запитано — кеш не підміняє сервер.
  await expect.poll(() => singleHits).toBeGreaterThan(0)
})

test('перехід на «Здати в оренду» без порожнього кадру — код екрана вже підвантажено', async ({ page }) => {
  await ownerFixtures(page)
  // Повільна мережа на чанки — так виглядає пристрій; локальний сервер віддає їх миттєво.
  await page.route('**/_next/static/chunks/**', async (route) => {
    await new Promise((r) => setTimeout(r, 500))
    await route.fallback()
  })
  await atDbObjects(page)
  await page.locator('.obj-card').filter({ hasText: 'Офіс 102' }).locator('.obj-t').click()
  await expect(page.getByRole('button', { name: /Здати в оренду/ })).toBeVisible({ timeout: 15_000 })
  await page.waitForTimeout(3000) // екран простоює — сусіди вантажаться
  await page.evaluate(() => {
    const w = window as unknown as { __waitMs: number }
    w.__waitMs = 0
    let since = 0
    const mo = new MutationObserver(() => {
      const on = !!document.querySelector('.scr-wait')
      if (on && !since) since = performance.now()
      if (!on && since) { w.__waitMs += performance.now() - since; since = 0 }
    })
    mo.observe(document.body, { childList: true, subtree: true })
  })
  await page.getByRole('button', { name: /Здати в оренду/ }).click()
  await expect(page.getByText('Орендар', { exact: false }).first()).toBeVisible({ timeout: 15_000 })
  await page.waitForTimeout(200)
  const waitMs = await page.evaluate(() => (window as unknown as { __waitMs: number }).__waitMs)
  expect(waitMs, 'порожня заглушка стояла, поки вантажився код екрана').toBeLessThan(150)
})
