import { test, expect, type Page } from '@playwright/test'
import { ALL_GROUPS } from './helpers/screens'
import { EXTRA_GROUPS } from './helpers/extraStates'

// КОЖНА дія мусить бути досяжна з клавіатури (Telegram Desktop) і названа для
// читалки. Клас уже двічі латали поштучно — шити, тип і колір бази, фільтр,
// картка підбірки, — і втретє (12/2026) знайшлось ОДИНАДЦЯТЬ клікабельних <div>
// на головних шляхах: рядок бази, картка обʼєкта, картки «Власник/Рієлтор» на
// ПЕРШОМУ екрані, формати експорту, вкладки сповіщень. З компʼютера без миші не
// можна було ні вибрати роль, ні відкрити базу.
//
// Ознака клікабельності — `cursor:pointer` у РЕНДЕРІ (React-обробник у DOM не
// видно). Досяжний = сам фокусований або всередині фокусованого предка.

/** Затемнення поза діалогом: свідомо не фокус — закрити дає кнопка/Escape.
 *  `obj-hero` — ДУБЛЬ шляху: ту саму галерею відкривають кнопки «Фото N з M». */
const BACKDROPS = ['cmark-panel', 'modal-overlay', 'sheet-overlay', 'obj-hero']

async function unreachable(page: Page) {
  return page.evaluate((backdrops) => {
    const focusable = (el: Element) => {
      const h = el as HTMLElement
      if (h.matches('button:not([disabled]),a[href],input,select,textarea,summary,label')) return true
      // Неактивна кнопка — не дія; «рука» на ній — окремий дефект, теж ловимо нижче.
      const ti = h.getAttribute('tabindex')
      return ti !== null && Number(ti) >= 0
    }
    const out: string[] = []
    for (const el of Array.from(document.querySelectorAll<HTMLElement>('body *'))) {
      const cs = getComputedStyle(el)
      if (cs.cursor !== 'pointer' || cs.pointerEvents === 'none' || cs.visibility === 'hidden') continue
      const r = el.getBoundingClientRect()
      if (r.width < 2 || r.height < 2) continue
      if (backdrops.some((c) => el.classList.contains(c))) continue
      // Курсор успадковується: дитина кнопки теж «pointer», але досяжна через неї.
      let ok = false
      for (let n: Element | null = el; n && n !== document.body; n = n.parentElement) {
        if (focusable(n)) { ok = true; break }
      }
      if (ok) continue
      // Обгортка, яку цілком накриває фокусована дитина (плитка фото з кнопкою
      // на всю площу), — досяжна через неї.
      const area = r.width * r.height
      const covered = Array.from(el.querySelectorAll('*')).some((c) => {
        if (!focusable(c)) return false
        const cr = c.getBoundingClientRect()
        return cr.width * cr.height >= area * 0.9
      })
      if (covered) continue
      // Рахуємо лише ВЕРХНІЙ недосяжний вузол, а не всіх його нащадків.
      const parent = el.parentElement
      if (parent && getComputedStyle(parent).cursor === 'pointer') continue
      out.push(`${el.tagName.toLowerCase()}.${[...el.classList].join('.') || '—'} «${(el.textContent ?? '').trim().slice(0, 28)}»`)
    }
    return out
  }, BACKDROPS)
}

for (const group of [...ALL_GROUPS, ...EXTRA_GROUPS]) {
  test(`кожна дія досяжна з клавіатури: ${group.role}`, async ({ page }) => {
    test.setTimeout(300_000)
    page.setDefaultTimeout(25_000)
    await group.fixtures(page)
    const found: string[] = []
    let visited = 0
    for (const s of group.screens) {
      await s.go(page)
      await page.waitForTimeout(500)
      for (const u of await unreachable(page)) found.push(`${s.label}: ${u}`)
      visited++
    }
    // Антивакуум: маршрут не обірвався мовчки.
    expect(visited).toBe(group.screens.length)
    expect([...new Set(found)], 'клікабельне, але недосяжне з клавіатури — <button> або role + tabIndex + onActivateKey')
      .toEqual([])
  })
}

// Рядки сповіщень обхід не бачить (фікстури без сповіщень), а саме вони вели
// до обʼєкта клікабельним <div> — тож окремо: Tab доходить, Enter відкриває.
test('сповіщення з переходом до обʼєкта: фокус і Enter', async ({ page }) => {
  const { ownerFixtures, prop } = await import('./helpers/screens')
  const { jsonRoute } = await import('./helpers/harness')
  await ownerFixtures(page)
  await page.route('**/rest/v1/notifications**', (r) => jsonRoute(r, [{
    id: '90000000-0000-0000-0000-000000000001', user_id: '00000000-0000-0000-0000-000000000001',
    type: 'rent_reminder', title: 'Нагадування про оплату', body: 'Офіс 101 — 5 число',
    is_read: false, data: { property_id: prop(1).id }, created_at: '2025-09-01T09:00:00.000Z',
  }]))
  await page.goto('/')
  await page.locator('.tabbar [aria-label="Сповіщення"]').click()
  const row = page.locator('.notif-i[role="button"]').first()
  await expect(row).toBeVisible({ timeout: 15_000 })
  await row.focus()
  await page.keyboard.press('Enter')
  // Нагадування про оплату веде в календар платежів обʼєкта.
  await expect(page.locator('.hdr-t')).toHaveText(/Календар платежів|Платежі/, { timeout: 15_000 })
})
