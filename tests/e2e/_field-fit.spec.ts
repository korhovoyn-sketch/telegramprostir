import { test, type Page, type Browser } from '@playwright/test'
import { expect } from '@playwright/test'
import { ALL_GROUPS, OWNER, ownerFixtures, atDbObjects, viaDbMenu, type ScreenStep } from './helpers/screens'
import { jsonRoute } from './helpers/harness'
import { DEVICES, deviceContext, type Device } from './helpers/devices'
import { enPage } from './helpers/en'

/**
 * ІНСТРУМЕНТ (не гард): `CI=1 PERF=1 npx playwright test _field-fit --workers=2`
 *
 * Кожне видиме поле вводу на кожному кроці `helpers/screens.ts`, на ширинах
 * 360–744 і десктопі, українською, а на найвужчих — і англійською (підписи
 * довші). Міряє те, що залежить від ГЕОМЕТРІЇ, а не від механіки набору
 * (механіку тримає `_input-audit`):
 *   - шрифт < 16px (iOS зумить сторінку на фокусі);
 *   - поле за краєм екрана;
 *   - поле надто вузьке, щоб бачити, що набираєш;
 *   - плейсхолдер ширший за поле (підказку не видно);
 *   - підпис у рядку поля обрізано;
 *   - довге значення ламає рядок (рядок переповнюється).
 */
test.skip(!process.env.PERF, 'інструмент: PERF=1')

const DESKTOP: Device = { name: 'Desktop (1280)', width: 1280, height: 800, dsf: 1, ua: '', platform: 'ios' }
const SE: Device = { name: 'iPhone SE (375)', width: 375, height: 667, dsf: 2, ua: DEVICES[1].ua, platform: 'ios' }
const RUNS: { dev: Device; lang: 'uk' | 'en' }[] = [
  ...[DEVICES[0], SE, ...DEVICES.slice(1)].map((dev) => ({ dev, lang: 'uk' as const })),
  { dev: DESKTOP, lang: 'uk' },
  { dev: DEVICES[0], lang: 'en' },
  { dev: SE, lang: 'en' },
]

/** Стани, які обхід не відкриває: поля зʼявляються лише ДІЄЮ на екрані. */
const newForm = async (page: Page) => {
  await atDbObjects(page)
  await page.getByLabel('Додати обʼєкт').click()
  await expect(page.getByText('Новий обʼєкт')).toBeVisible({ timeout: 15_000 })
}
const EXTRA: ScreenStep[] = [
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

const GROUPS = process.env.ONLY_EXTRA
  ? [{ role: 'owner-extra', fixtures: ownerFixtures, screens: EXTRA }]
  : [...ALL_GROUPS, { role: 'owner-extra', fixtures: ownerFixtures, screens: EXTRA }]

const LONG = 'ТОВ «Будівельна компанія Олімп-Інвест» — корпус Б, офіс 1207'

async function probeFields(page: Page) {
  return page.evaluate(() => {
    const out: { id: string; flags: string[]; idx: number; textual: boolean; before: string; max: number }[] = []
    const ctx = document.createElement('canvas').getContext('2d')!
    const els = [...document.querySelectorAll('input, textarea')] as HTMLInputElement[]
    let idx = 0
    for (const el of els) {
      if (['file', 'checkbox', 'radio', 'hidden', 'range'].includes(el.type)) continue
      const r = el.getBoundingClientRect()
      const cs = getComputedStyle(el)
      if (r.width < 2 || r.height < 2 || cs.visibility === 'hidden' || cs.display === 'none') continue
      // Поле під відкритим шитом — не те, що бачить людина на цьому кроці.
      el.scrollIntoView({ block: 'center' })
      const rr = el.getBoundingClientRect()
      const hit = document.elementFromPoint(rr.left + rr.width / 2, rr.top + rr.height / 2)
      if (hit && hit !== el && !el.contains(hit) && hit.closest('.modal, .modal-overlay, .sheet')) continue
      el.setAttribute('data-ff', String(idx))
      const name = el.getAttribute('aria-label') || el.placeholder || el.type
      const flags: string[] = []
      const fs = parseFloat(cs.fontSize)
      if (fs < 16) flags.push(`шрифт ${fs}px`)
      if (rr.left < -0.5 || rr.right > window.innerWidth + 0.5) flags.push(`за краєм екрана (${Math.round(rr.left)}…${Math.round(rr.right)} при ${window.innerWidth})`)
      // `clientWidth` інпута в Chromium УЖЕ без падінгів (поле редагування — внутрішній
      // бокс), тож віднімати їх удруге — фальшиве «вузько». Беремо з offsetWidth.
      const inner = el.offsetWidth - parseFloat(cs.borderLeftWidth) - parseFloat(cs.borderRightWidth) - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight)
      if (el.type !== 'date' && inner < 56) flags.push(`вузьке поле: ${Math.round(inner)}px`)
      if (el.tagName === 'INPUT' && el.type !== 'date' && el.placeholder) {
        ctx.font = `${cs.fontStyle} ${cs.fontWeight} ${cs.fontSize} ${cs.fontFamily}`
        const w = ctx.measureText(el.placeholder).width + (parseFloat(cs.letterSpacing) || 0) * el.placeholder.length
        if (w > inner + 1) flags.push(`плейсхолдер обрізано «${el.placeholder}» (${Math.round(w)} > ${Math.round(inner)})`)
      }
      const row = el.closest('.fr, .fld, label, .row, .search-inline, .fold-mng-row') as HTMLElement | null
      if (row) {
        row.querySelectorAll<HTMLElement>('*').forEach((c) => {
          if (c === el || c.contains(el) || c.tagName === 'INPUT' || c.tagName === 'TEXTAREA') return
          const t = (c.textContent ?? '').trim()
          if (!t || c.children.length > 2) return
          const ccs = getComputedStyle(c)
          if (ccs.overflow === 'visible' && ccs.textOverflow !== 'ellipsis') return
          if (c.scrollWidth > c.clientWidth + 1) flags.push(`підпис обрізано «${t.slice(0, 40)}» (${c.scrollWidth} > ${c.clientWidth})`)
        })
      }
      const textual = el.tagName === 'TEXTAREA' || (['text', 'search', ''].includes(el.type) && !['decimal', 'numeric', 'tel', 'email'].includes(el.inputMode))
      out.push({ id: `#${idx} ${el.tagName.toLowerCase()}[${el.type}${el.inputMode ? '/' + el.inputMode : ''}] «${name}»`, flags, idx, textual, before: el.value, max: el.maxLength })
      idx++
    }
    return out
  })
}

async function longValueBreaksRow(page: Page, idx: number) {
  return page.evaluate((i) => {
    const el = document.querySelector(`[data-ff="${i}"]`) as HTMLElement | null
    if (!el) return null
    const r = el.getBoundingClientRect()
    const row = (el.closest('.fr, .fld, label, .row, .search-inline, .fold-mng-row') ?? el.parentElement) as HTMLElement
    const out: string[] = []
    if (r.right > window.innerWidth + 0.5) out.push(`з довгим значенням поле виїхало за екран (${Math.round(r.right)})`)
    if (row && row.scrollWidth > row.clientWidth + 1 && getComputedStyle(row).overflowX !== 'auto') out.push(`з довгим значенням рядок переповнено (${row.scrollWidth} > ${row.clientWidth})`)
    if (document.documentElement.scrollWidth > window.innerWidth + 1) out.push('з довгим значенням зʼявився горизонтальний скрол сторінки')
    return out
  }, idx)
}

for (const run of RUNS) {
  test(`поля: ${run.dev.name} · ${run.lang}`, async ({ browser }: { browser: Browser }) => {
    test.setTimeout(900_000)
    let fields = 0
    for (const group of GROUPS) {
      const ctxOpts = run.dev === DESKTOP
        ? { viewport: { width: 1280, height: 800 } }
        : deviceContext(run.dev)
      const ctx = await browser.newContext(ctxOpts)
      const raw = await ctx.newPage()
      raw.setDefaultTimeout(20_000)
      if (run.lang === 'en') await raw.addInitScript(() => localStorage.setItem('ps_lang', 'en'))
      const page = run.lang === 'en' ? enPage(raw) : raw
      try {
        await group.fixtures(raw, run.dev === DESKTOP ? undefined : run.dev.platform)
        for (const s of group.screens) {
          try { await s.go(page) } catch (e) { console.log(`FIT_SKIP ${run.dev.name}·${run.lang} ${s.label} :: ${(e as Error).message.split('\n')[0]}`); continue }
          await raw.waitForTimeout(450)
          const list = await probeFields(raw)
          fields += list.length
          for (const f of list) {
            if (f.textual) {
              const loc = raw.locator(`[data-ff="${f.idx}"]`)
              try {
                await loc.fill(f.max > 0 ? LONG.slice(0, f.max) : LONG)
                await raw.waitForTimeout(80)
                const more = await longValueBreaksRow(raw, f.idx)
                if (more) f.flags.push(...more)
                await loc.fill(f.before)
              } catch { /* поле зникло після введення — механіку тримає _input-audit */ }
            }
            if (f.flags.length) console.log(`FIT_FLAG ${run.dev.name}·${run.lang} ${s.label} ${f.id} :: ${f.flags.join('; ')}`)
          }
        }
      } finally { await ctx.close() }
    }
    console.log(`FIT_TOTAL ${run.dev.name}·${run.lang} :: полів ${fields}`)
  })
}
