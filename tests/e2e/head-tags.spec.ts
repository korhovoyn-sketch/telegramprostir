import { test, expect } from '@playwright/test'

/**
 * КОЖЕН ТЕГ <head> — РІВНО ОДИН.
 *
 * Поки кореневий layout був клієнтським, теги стояли в ньому розміткою, а Next дописував після них свої. Для
 * viewport діє останній: `user-scalable=no` не діяв ніколи, і щипок двома пальцями збільшував застосунок на
 * iPhone. Для title — перший: правові сторінки звались «prostir». Очима цього не видно, а в коді все «є».
 */
const ONE_OF_EACH = ['title', 'meta[name="viewport"]', 'meta[name="description"]', 'meta[name="robots"]',
  'meta[name="theme-color"]', 'meta[property="og:title"]', 'meta[property="og:description"]']

const PAGES = [
  { path: '/', title: 'prostir', app: true },
  { path: '/v/', title: 'prostir', app: false },
  { path: '/privacy/', title: 'Політика конфіденційності — prostir', app: false },
  { path: '/terms/', title: 'Умови використання — prostir', app: false },
]

for (const { path, title, app } of PAGES) {
  test(`${path}: теги не двояться, ${app ? 'масштаб двома пальцями вимкнено' : 'масштаб лишається — це звичайна сторінка'}`, async ({ page }) => {
    await page.route('**telegram.org/js/**', (r) => r.fulfill({ contentType: 'text/javascript', body: '' }))
    await page.goto(path)
    const count = await page.evaluate((sel) => Object.fromEntries(sel.map((s) => [s, document.head.querySelectorAll(s).length])), ONE_OF_EACH)
    expect(count).toEqual(Object.fromEntries(ONE_OF_EACH.map((s) => [s, 1])))
    expect(await page.title()).toBe(title)
    expect(await page.locator('meta[name="robots"]').getAttribute('content')).toContain('noindex')

    const raw = await page.locator('meta[name="viewport"]').getAttribute('content')
    const vp = Object.fromEntries(raw!.split(',').map((p) => p.trim().split('=')))
    expect(vp).toMatchObject({ width: 'device-width', 'initial-scale': '1' })
    // iOS 27 цей ключ уже читає й відняв би клавіатуру вдруге: висоту під неї віднімає сам Telegram.
    expect(vp).not.toHaveProperty('interactive-widget')
    if (app) expect(vp).toMatchObject({ 'maximum-scale': '1', 'user-scalable': 'no', 'viewport-fit': 'cover' })
    else {
      expect(vp['user-scalable']).not.toBe('no')
      expect(Number(vp['maximum-scale'] ?? 10), 'фото й дрібний текст мусять збільшуватись').toBeGreaterThanOrEqual(2)
    }
  })
}
