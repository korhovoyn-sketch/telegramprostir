import { describe, it, expect } from 'vitest'
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'

/**
 * МОДИФІКАТОР ПЕРВИННОЇ КНОПКИ МУСИТЬ ІСНУВАТИ В CSS.
 *
 * «Видалити акаунт» мала `mbtn err`, а правила `.mbtn.err` не було ніколи —
 * незворотна дія рендерилась синьою, як звичайна первинна. Клас без правила не
 * дає жодної помилки: ні компілятор, ні лінт, ні рендер його не помічають.
 * Знайдено звіркою довідника `docs/design-system.md` з кодом (12/2026).
 */
const ROOT = process.cwd()
const css = readFileSync(join(ROOT, 'src/app/globals.css'), 'utf8')

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n)
    return statSync(p).isDirectory() ? files(p) : /\.tsx$/.test(n) ? [p] : []
  })
}

describe('тони первинної кнопки', () => {
  const uses: { file: string; mod: string }[] = []
  for (const f of files(join(ROOT, 'src'))) {
    const src = readFileSync(f, 'utf8')
    for (const m of src.matchAll(/className=(?:"([^"]*)"|\{`([^`]*)`\})/g)) {
      const raw = (m[1] ?? m[2]).replace(/\$\{[^}]*\}/g, ' ')
      const words = raw.split(/\s+/).filter(Boolean)
      if (!words.includes('mbtn')) continue
      for (const w of words) if (w !== 'mbtn' && w !== 'mbtn-flow') uses.push({ file: relative(ROOT, f), mod: w })
    }
    // Умовні модифікатори всередині шаблону: `${x ? ' is-loading' : ''}`.
    for (const m of src.matchAll(/className=\{`[^`]*\bmbtn\b[^`]*`\}/g))
      for (const q of m[0].matchAll(/'\s*([a-z-]+)\s*'/g)) uses.push({ file: relative(ROOT, f), mod: q[1] })
  }

  it('кожен модифікатор `.mbtn` має правило в globals.css', () => {
    const bad = uses.filter(({ mod }) => !new RegExp(`\\.mbtn(-flow)?\\.${mod}\\b`).test(css))
    expect(bad.map(({ file, mod }) => `${file}: .mbtn.${mod}`)).toEqual([])
  })

  it('вибірка не порожня — інакше гард вакуумний', () => {
    expect(uses.length).toBeGreaterThanOrEqual(15)
    expect(new Set(uses.map((u) => u.mod))).toContain('success')
  })
})
