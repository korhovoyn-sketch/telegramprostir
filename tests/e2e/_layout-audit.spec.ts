import { test, type Browser } from '@playwright/test'
import { writeFileSync, mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { ALL_GROUPS } from './helpers/screens'

/**
 * ІНСТРУМЕНТ, не гард (як `_perf`/`_contrast`, у прогін не входить):
 *   PERF=1 SHOTS_DIR=<тека> npx playwright test _layout-audit --workers=1
 *
 * Міряє КОМПОЗИЦІЮ кожного досяжного екрана на 375×667 — те, чого не бачить
 * жоден гард: скільки різних лівих ліній вирівнювання тексту, які горизонтальні
 * поля в блоків верхнього рівня, які вертикальні проміжки між ними і які
 * внутрішні відступи в карток. Пише `layout-audit.json` + кадр на екран.
 */
test.skip(!process.env.PERF, 'замірний інструмент — лише з PERF=1')

const OUT = process.env.SHOTS_DIR ?? 'layout-audit'

for (const group of ALL_GROUPS) {
  test(`композиція · ${group.role}`, async ({ browser }: { browser: Browser }) => {
    test.setTimeout(400_000)
    mkdirSync(OUT, { recursive: true })
    // Детермінізм — щоб прогін «до» і «після» правки можна було порівняти
    // ПОБАЙТОВО: без замороженого часу привітання міняється з «Добрий день» на
    // «Добрий вечір», а анімації потрапляють у кадр у різних фазах.
    const ctx = await browser.newContext({ viewport: { width: 375, height: 667 }, deviceScaleFactor: 1, hasTouch: true, reducedMotion: 'reduce' })
    const page = await ctx.newPage()
    await page.clock.setFixedTime(new Date('2025-09-01T09:00:00.000Z'))
    page.setDefaultTimeout(25_000)
    const report: Record<string, unknown> = {}
    try {
      await group.fixtures(page)
      for (const s of group.screens) {
        try { await s.go(page) } catch (e) { report[s.label] = { error: String(e).slice(0, 200) }; continue }
        await page.waitForTimeout(450)
        await page.screenshot({ path: join(OUT, `${group.role}-${s.label}.png`) })
        report[s.label] = await page.evaluate(() => {
          const vw = window.innerWidth, vh = window.innerHeight
          const visible = (r: DOMRect) => r.width > 0 && r.height > 0 && r.bottom > 0 && r.top < vh && r.right > 0 && r.left < vw
          const inSheet = (el: Element) => !!el.closest('.modal,.modal-overlay,.sheet,.toast')
          // 1) лінії вирівнювання: лівий край кожного текстового вузла
          const lefts = new Map<number, string[]>()
          const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT)
          let n: Node | null
          while ((n = walker.nextNode())) {
            const t = (n.textContent ?? '').trim()
            if (t.length < 2) continue
            const el = n.parentElement
            if (!el || inSheet(el)) continue
            const cs = getComputedStyle(el)
            if (cs.visibility === 'hidden' || cs.opacity === '0' || cs.textAlign === 'center' || cs.textAlign === 'right' || cs.textAlign === 'end') continue
            const range = document.createRange(); range.selectNodeContents(n)
            const r = range.getClientRects()[0]
            if (!r || !visible(r)) continue
            // правий стовпчик рядка (значення, бейджі) лівої лінії не утворює
            if (r.left > vw * 0.45) continue
            const x = Math.round(r.left)
            const arr = lefts.get(x) ?? []
            if (arr.length < 3) arr.push(t.slice(0, 18))
            lefts.set(x, arr)
          }
          // 2) блоки верхнього рівня: поля й вертикальні проміжки
          const body = document.querySelector('.body') ?? document.querySelector('.scr')
          const blocks: { cls: string; l: number; r: number; top: number; bottom: number; padL: number; radius: string }[] = []
          if (body) {
            for (const c of Array.from(body.children)) {
              const r = c.getBoundingClientRect()
              if (r.height < 4 || r.width < 40) continue
              const cs = getComputedStyle(c)
              if (cs.display === 'none' || cs.position === 'fixed' || cs.position === 'absolute') continue
              blocks.push({ cls: (c.className && typeof c.className === 'string' ? c.className : c.tagName).split(' ').slice(0, 2).join('.'),
                l: Math.round(r.left), r: Math.round(vw - r.right), top: Math.round(r.top), bottom: Math.round(r.bottom),
                padL: Math.round(parseFloat(cs.paddingLeft)), radius: cs.borderTopLeftRadius })
            }
          }
          const gaps: number[] = []
          for (let i = 1; i < blocks.length; i++) gaps.push(blocks[i].top - blocks[i - 1].bottom)
          // 3) внутрішні відступи карток
          const cards: Record<string, number[]> = {}
          document.querySelectorAll('.glass-s,.glass,.fg,.row,.obj-card,.card,.dash-card,.stat').forEach(el => {
            if (inSheet(el)) return
            const r = el.getBoundingClientRect(); if (!visible(r)) return
            const cs = getComputedStyle(el)
            const k = (el.className as string).split(' ')[0]
            const v = [Math.round(parseFloat(cs.paddingTop)), Math.round(parseFloat(cs.paddingLeft))]
            const key = `${k}`; cards[key] = cards[key] ?? v
          })
          const hdr = document.querySelector('.hdr')?.getBoundingClientRect()
          return {
            alignLines: Array.from(lefts.entries()).sort((a, b) => a[0] - b[0]).map(([x, s]) => ({ x, sample: s })),
            blocks, gaps, cards,
            header: hdr ? { h: Math.round(hdr.height), top: Math.round(hdr.top) } : null,
            docH: Math.round((document.querySelector('.body') as HTMLElement | null)?.scrollHeight ?? 0),
          }
        })
        // 4) чи останній вміст ВИЇЖДЖАЄ з-під плаваючої кнопки, коли список
        // докручено до кінця: інакше останню картку не прочитати й не тапнути.
        const clear = await page.evaluate(async () => {
          const body = document.querySelector('.body') as HTMLElement | null
          const fab = Array.from(document.querySelectorAll('.fbtn,.mbtn')).find(e => {
            const cs = getComputedStyle(e); return (cs.position === 'fixed' || cs.position === 'absolute') && e.getBoundingClientRect().height > 0
          })
          if (!body || !fab) return null
          body.scrollTop = body.scrollHeight
          await new Promise(r => setTimeout(r, 250))
          let lastBottom = 0
          body.querySelectorAll('*').forEach(el => {
            const cs = getComputedStyle(el)
            if (cs.position === 'fixed' || el.closest('.fbtn,.mbtn,.tabbar')) return
            const r = el.getBoundingClientRect()
            if (r.height > 0 && r.width > 0 && (el.textContent ?? '').trim()) lastBottom = Math.max(lastBottom, r.bottom)
          })
          const top = fab.getBoundingClientRect().top
          return { fabTop: Math.round(top), lastContentBottom: Math.round(lastBottom), overlap: Math.round(lastBottom - top) }
        })
        ;(report[s.label] as Record<string, unknown>).fabClearance = clear
      }
    } finally {
      writeFileSync(join(OUT, `layout-${group.role}.json`), JSON.stringify(report, null, 1))
      await ctx.close()
    }
  })
}
