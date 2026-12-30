import { test, expect, type Page } from '@playwright/test'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { ALL_GROUPS } from './helpers/screens'
import { EXTRA_GROUPS } from './helpers/extraStates'
import { DEVICES, deviceContext } from './helpers/devices'
import { installKeyboardSim, IosKeyboard, keyboardState, KB_IOS26 } from './helpers/keyboardSim'
import { settleToasts } from './helpers/contrast'

/**
 * КОЖНЕ ПОЛЕ КОЖНОГО ЕКРАНА × повний цикл клавіатури iOS (стрічка подій — `helpers/keyboardSim.ts`).
 *
 * Доти клавіатуру перевіряли на двох-трьох формах, а поле, якого гард не відкривав, лишалось під нею:
 * пошук на малому екрані, сканер QR, рядки масового створення (вкладена прокрутка), контакти в профілі —
 * усе це знайшов перший прогін цього обходу. На коді до 30.12.2026 падають усі 14 перевірених полів із 14.
 *
 * Поле ставиться якомога нижче — саме там його накриває клавіатура. Далі: підйом → чи не візьметься
 * Telegram прокручувати вебвʼю сам → стиснення → чи видно поле → закриття → чи все повернулось.
 *
 * Розмір навмисно найгірший: видимих 246px. Інші — інструментом, у прогін вони не входять:
 *   PERF=1 SIZES=390x719,430x807 SHOTS_DIR=<тека> npx playwright test keyboard-fields --workers=4 --trace off
 *   ONLY=rent-property,profile — лише ці кроки.
 */
const TEXT = 'input:not([type=checkbox]):not([type=radio]):not([type=file]):not([type=date]):not([type=range]):not([type=button]):not([type=submit]),textarea'
const SIZES = (process.env.SIZES ?? '375x581').split(',').map((s) => s.split('x').map(Number) as [number, number])
const ONLY = process.env.ONLY?.split(',')
const DIR = process.env.SHOTS_DIR

/** Антивакуум: скільки полів обхід мусить знайти на кожному кроці (30.12.2026). Менше — він перестав до них доходити. */
const FIELDS: Record<string, number> = {
  'create-db': 3, 'create-invite': 1, 'db-list': 1, 'db-list-other-access': 1, 'db-objects': 1,
  'db-objects-compact': 1, 'db-picker': 1, 'delete-account': 1, 'edit-db': 3, 'empty-state': 1, 'feedback': 1,
  'folder-manage': 1, 'folder-picker': 1, 'folder-rename': 2, 'form-bulk': 18, 'form-folder': 10,
  'form-occupied': 10, 'form-sale': 10, 'parking-form': 8, 'payment-confirm': 2, 'payment-confirm-due': 2,
  'payment-confirm-partial': 2, 'payment-due': 1, 'payment-schedule': 2, 'profile': 2, 'profile-guest': 2,
  'profile-realtor': 2, 'profile-setup': 2, 'profile-with-guest-access': 2, 'property-form-draft': 9,
  'property-form-edit': 10, 'property-form-new': 9, 'qr-scanner': 1, 'realtor-dashboard': 1, 'realtor-database': 1,
  'rent-property': 3, 'select-mode': 1, 'team-invite': 1, 'tenancy-archive': 1,
}

interface Row { step: string; field: string; problem: string[]; before: number }

async function fields(page: Page) {
  return page.evaluate((sel) => [...document.querySelectorAll<HTMLInputElement>(sel)]
    .map((el, i) => ({ i, name: el.getAttribute('aria-label') ?? el.placeholder, numeric: /numeric|decimal|tel/.test(el.inputMode || el.type), off: el.disabled || el.readOnly, vis: el.offsetParent !== null }))
    .filter((f) => !f.off && f.vis), TEXT)
}

// Шматками по 6 кроків: паралельні воркери ділять роботу, а не чекають на найдовшу роль.
const CHUNK = 6
const PARTS = [...ALL_GROUPS, ...EXTRA_GROUPS].flatMap((g) =>
  Array.from({ length: Math.ceil(g.screens.length / CHUNK) }, (_, i) => ({ ...g, part: i + 1, screens: g.screens.slice(i * CHUNK, (i + 1) * CHUNK) })))

async function walk(page: Page, kb: IosKeyboard, step: string, rows: Row[], shot: string) {
  const list = await fields(page)
  for (const f of list) {
    const loc = page.locator(TEXT).nth(f.i)
    // Під шитом дій лежить екран зі своїм пошуком — до нього людина не дотягнеться.
    const reachable = await loc.evaluate((el) => {
      el.scrollIntoView({ block: 'center' })
      const r = el.getBoundingClientRect()
      const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)
      return !!hit && (el === hit || el.contains(hit) || hit.contains(el))
    })
    if (!reachable) continue
    // Якомога нижче: низ поля — над нижнім хромом екрана.
    const before = await loc.evaluate((el) => {
      let box: HTMLElement | null = el.parentElement
      while (box && !/auto|scroll/.test(getComputedStyle(box).overflowY)) box = box.parentElement
      const chrome = [...document.querySelectorAll('.tabbar,.fbtn,.mbtn:not(.mbtn-flow)')].map((c) => c.getBoundingClientRect().top)
      if (box) box.scrollTop += el.getBoundingClientRect().bottom - (Math.min(window.innerHeight, ...chrome) - 8)
      return Math.round(el.getBoundingClientRect().bottom)
    })
    await page.waitForTimeout(30)
    await loc.evaluate((el: HTMLElement) => el.focus({ preventScroll: true }))
    const px = f.numeric ? KB_IOS26.numeric : KB_IOS26.text
    const problem: string[] = []
    await kb.rise(px)
    // Лише ПОЛОЖЕННЯ, коли прокрутка вляглась: скільки вона триває, міряє `keyboard-ios.spec` на одному полі, а
    // тут кілька потоків ділять ядра, і «за 400 мс» було б перевіркою раннера.
    await page.waitForFunction(() => {
      const w = window as unknown as { __still?: { y: number; at: number } }
      const y = document.activeElement!.getBoundingClientRect().top
      if (!w.__still || w.__still.y !== y) { w.__still = { y, at: performance.now() }; return false }
      return performance.now() - w.__still.at > 120
    }, undefined, { timeout: 4_000 })
    const native = await kb.nativeScroll()
    if (native !== null) problem.push(`Telegram прокрутив би вебвʼю сам: верх поля ${native}, видимих ${kb.full - px}`)
    await kb.dock()
    const s = await keyboardState(page)
    if (!s.docked) problem.push('стан не kb-docked')
    if (s.cover !== px) problem.push(`відступ ${s.cover} замість ${px}`)
    if (s.shell !== kb.full) problem.push(`екран змінив висоту: ${s.shell} замість ${kb.full}`)
    if (s.field && s.field.bottom > s.visible - 4) problem.push(`поле під клавіатурою: низ ${s.field.bottom} з ${s.visible}`)
    if (s.field && s.field.top < s.header) problem.push(`поле під шапкою: верх ${s.field.top}, шапка ${s.header}`)
    if (s.docScroll || s.rootScroll) problem.push(`прокручено документ ${s.docScroll}/${s.rootScroll}`)
    if (DIR && (problem.length || f.i === list[0].i)) {
      mkdirSync(DIR, { recursive: true })
      await page.screenshot({ path: join(DIR, `${shot}-${f.i}.png`) })
    }
    await kb.close()
    const c = await keyboardState(page)
    if (c.cover !== 0) problem.push(`закриття: під клавіатурою, якої немає, відступ ${c.cover}`)
    if (c.shell !== kb.full) problem.push(`закриття: екран ${c.shell} замість ${kb.full}`)
    await kb.settled()
    rows.push({ step, field: f.name, problem, before })
  }
}

for (const [w, h] of SIZES) {
  for (const group of PARTS) {
    const screens = group.screens.filter((x) => !ONLY || ONLY.includes(x.label))
    if (!screens.length) continue
    test(`${w}×${h} · ${group.role} ${group.part}: кожне поле видно над клавіатурою`, async ({ browser }) => {
      test.setTimeout(240_000)
      const rows: Row[] = []
      for (const step of screens) {
        const ctx = await browser.newContext(deviceContext({ ...DEVICES[1], width: w, height: h, dsf: 1 }))
        const page = await ctx.newPage()
        await group.fixtures(page, 'ios')
        await installKeyboardSim(page)
        // Один крок читає сховище ДО свого goto (в обході він не перший) — друга спроба вже на сторінці.
        await step.go(page).catch(async () => { await page.goto('/'); await step.go(page) })
        await settleToasts(page)
        const kb = new IosKeyboard(page)
        await kb.ready()
        await walk(page, kb, step.label, rows, `${w}-${step.label}`)
        await ctx.close()
      }
      const lost = screens.filter((x) => rows.filter((r) => r.step === x.label).length < (FIELDS[x.label] ?? 0)).map((x) => x.label)
      expect(lost, 'обхід не дійшов до полів цих кроків — решта перевірки порожня').toEqual([])
      if (DIR) { mkdirSync(DIR, { recursive: true }); writeFileSync(join(DIR, `${w}-${group.role}-${group.part}.json`), JSON.stringify(rows, null, 1)) }
      expect(rows.filter((r) => r.problem.length).map((r) => `${r.step} · ${r.field} (до тапу низ ${r.before}): ${r.problem.join('; ')}`)).toEqual([])
    })
  }
}
