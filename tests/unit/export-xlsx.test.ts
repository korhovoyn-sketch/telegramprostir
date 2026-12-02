import { describe, it, expect, afterEach, beforeAll } from 'vitest'
import * as XLSX from 'xlsx'
import { buildWorkbook } from '@/lib/export/xlsx'
import { loadLang, tr } from '@/lib/i18n'
import { photoUrl } from '@/lib/utils'
import type { Database, Property } from '@/types'
import { makeDb, makeProps, makeProp, makePhoto } from './helpers/exportFixtures'

/**
 * XLSX — книга збирається БЕЗ браузера: SheetJS приходить параметром
 * (`buildWorkbook(XLSX, …)`), тож усе, що раніше жило у 640-рядковому екрані й
 * перевірялось лише очима на готовому файлі, тепер читається з обʼєкта книги.
 *
 * Читаємо САМУ КНИГУ, а не розпаковуємо ZIP: `XLSX.read` у проєкті заборонений
 * (парсинг — це поверхня незакритого advisory, див. dependency-surface.test.ts),
 * і тест не має права відкривати її заради власної зручності.
 */

afterEach(async () => { await loadLang('uk') })

const CUR = '$'
const build = (db: Database, props: Property[], onlyFree = false) => buildWorkbook(XLSX, db, props, onlyFree, CUR)

interface Facts {
  widths: (number | undefined)[]
  links: { row: number; col: number; target: string }[]
  formulas: { row: number; col: number; f: string }[]
}

/** Усе, що НЕ залежить від мови інтерфейсу: ширини, гіперпосилання, формули. */
function facts(wb: XLSX.WorkBook): Facts {
  const ws = wb.Sheets[wb.SheetNames[0]]
  const links: Facts['links'] = []
  const formulas: Facts['formulas'] = []
  for (const addr of Object.keys(ws)) {
    if (addr.startsWith('!')) continue
    const cell = ws[addr] as XLSX.CellObject
    const { r, c } = XLSX.utils.decode_cell(addr)
    if (cell.l) links.push({ row: r, col: c, target: cell.l.Target })
    if (cell.f) formulas.push({ row: r, col: c, f: cell.f })
  }
  const byPos = (a: { row: number; col: number }, b: { row: number; col: number }) => a.row - b.row || a.col - b.col
  return {
    widths: (ws['!cols'] ?? []).map((c) => c.wch),
    links: links.sort(byPos),
    formulas: formulas.sort(byPos),
  }
}

function grid(wb: XLSX.WorkBook, sheet = 0): unknown[][] {
  return XLSX.utils.sheet_to_json<unknown[]>(wb.Sheets[wb.SheetNames[sheet]], { header: 1, blankrows: true })
}

/** Номер рядка з заголовками (0-based): його першою коміркою є «№». */
const headerRowOf = (g: unknown[][]) => g.findIndex((r) => r[0] === '№')

describe('XLSX: книга', () => {
  it('має два аркуші — «Обʼєкти» і «Зведена»', () => {
    const wb = build(makeDb(), makeProps())
    expect(wb.SheetNames).toEqual(['Обʼєкти', 'Зведена'])
  })

  it('серіалізується в справжній ZIP (xlsx — це контейнер, а не текст)', () => {
    // Саме «сирим текстом» користувач бачив нутрощі .xlsx у webview Telegram
    // (див. share.ts), тож перевіряємо, що з книги виходить саме контейнер.
    const out = XLSX.write(build(makeDb(), makeProps()), { bookType: 'xlsx', type: 'array' }) as ArrayBuffer
    const head = new Uint8Array(out).slice(0, 2)
    expect(String.fromCharCode(head[0], head[1])).toBe('PK')
  })

  it('титульний блок: база, тип, кількість обʼєктів', () => {
    const g = grid(build(makeDb({ name: 'БЦ Рубін' }), makeProps()))
    expect(g[0][0]).toBe('База: БЦ Рубін')
    expect(g[1][0]).toBe('Тип: Бізнес-центр')
    expect(g[3][0]).toBe('Обʼєктів: 3')
  })

  it('фільтр «лише вільні» скорочує перший аркуш, але НЕ зведення', () => {
    // Зведення — це «що в базі», а не «що ми зараз вивантажуємо»: якби фільтр
    // зачіпав і його, вільні «з 12» читались би як «з 1».
    const wb = build(makeDb(), makeProps(), true)
    const objects = grid(wb, 0)
    const h = headerRowOf(objects)
    const names = objects.slice(h + 1).map((r) => r[1]).filter((n) => n && n !== 'РАЗОМ')
    expect(names).toEqual(['Приміщення 2'])

    const summary = grid(wb, 1)
    const total = summary.find((r) => r[0] === 'ВСЬОГО')
    expect(total?.[1]).toBe(3)
  })

  it('зведення: кожна колонка сумує СВОЄ поле, а оренда — місячна, не ставка', () => {
    const summary = grid(build(makeDb(), makeProps()), 1)
    const occupied = summary.find((r) => r[0] === 'Зайнято')
    // Корисна 100, розрахункова 120; оренда = 100 м² × 18 = 1 800 (НЕ 18 і не 2 160).
    expect(occupied?.slice(1)).toEqual([1, 100, 120, 1800])
    const free = summary.find((r) => r[0] === 'Вільно')
    expect(free?.slice(1)).toEqual([1, 45, 52, 25000])
  })
})

describe('XLSX: гіперпосилання на фото', () => {
  it('один знімок — клікабельне посилання на точний URL', () => {
    const wb = build(makeDb(), makeProps())
    const { links } = facts(wb)
    expect(links).toHaveLength(1)
    expect(links[0].target).toBe(photoUrl(makeProps()[0].photos![0].storage_path))
  })

  it('кілька знімків — звичайний текст, а не посилання, що відкриває лише перший', () => {
    const only = [makeProp(2, { photos: [makePhoto(2, 0), makePhoto(2, 1)] })]
    const wb = build(makeDb(), only)
    expect(facts(wb).links).toEqual([])
    const g = grid(wb)
    const row = g[headerRowOf(g) + 1]
    expect(String(row.find((c) => typeof c === 'string' && c.includes(' ') && c.includes('.jpg')))).toContain(photoUrl(`${only[0].id}/1.jpg`))
  })

  it('порядок знімків — за sort_order, а не за порядком у відповіді', () => {
    const p = makeProp(1, { photos: [makePhoto(1, 7, 5), makePhoto(1, 3, 1)] })
    const g = grid(build(makeDb(), [p]))
    const row = g[headerRowOf(g) + 1]
    const cell = String(row.find((c) => typeof c === 'string' && c.includes('.jpg')))
    expect(cell.indexOf('/3.jpg')).toBeLessThan(cell.indexOf('/7.jpg'))
  })
})

describe('XLSX: підсумковий рядок', () => {
  it('SUM стоїть під ТІЄЮ колонкою, за заголовком якої підсумовує', () => {
    // Клас помилки — гроші в сусідньому стовпці: літери були константами, і
    // вставка колонки посеред таблиці мовчки зсувала суму. Тому звіряємо
    // кожну формулу із заголовком над нею, а не з очікуваною літерою.
    const wb = build(makeDb(), makeProps())
    const g = grid(wb)
    const h = headerRowOf(g)
    const headers = g[h] as string[]
    const { formulas } = facts(wb)
    expect(formulas.length).toBeGreaterThanOrEqual(6)
    const dataStart = h + 2 // 1-based номер першого рядка даних
    const dataEnd = h + 1 + makeProps().length
    for (const { col, f } of formulas) {
      const letter = XLSX.utils.encode_col(col)
      expect(f).toBe(`SUM(${letter}${dataStart}:${letter}${dataEnd})`)
      expect(headers[col]).toMatch(/Площа|Оренда|Експлуатаційні|Разом|Ціна/)
    }
  })

  it('без обʼєктів підсумкового рядка немає (SUM по порожньому діапазону — шум)', () => {
    expect(facts(build(makeDb(), [])).formulas).toEqual([])
  })
})

describe('XLSX: ширини колонок', () => {
  it('колонка «Фото» широка, «Назва» — середня, «№» — вузька', () => {
    const wb = build(makeDb(), makeProps())
    const headers = grid(wb)[headerRowOf(grid(wb))] as string[]
    const w = facts(wb).widths
    expect(w).toHaveLength(headers.length)
    expect(w[headers.indexOf('Фото')]).toBe(60)
    expect(w[headers.indexOf('Назва')]).toBe(30)
    expect(w[headers.indexOf('№')]).toBe(4)
  })
})

describe('XLSX: мова інтерфейсу не міняє структуру книги', () => {
  /**
   * Ширини й посилання знаходили колонку ЗА ТЕКСТОМ заголовка («Фото»,
   * «Назва»…). Заголовки перекладаються, тож в англійській версії рядок
   * `'Фото'` не знаходився: гіперпосилання зникало, а всі колонки ставали по 14.
   * Файл при цьому виглядав нормально — просто гірше, і жоден тест не питав.
   *
   * Інваріант паритету: усе, що не є ТЕКСТОМ, однакове в обох мовах.
   */
  // Дві книги збираються ОДИН раз на всі перевірки паритету; кожна — окремий
  // `it`, щоб падіння одного інваріанта не ховало решту (перший `expect`
  // зупиняє тест, а ширини й посилання ламались незалежно).
  let uk: Facts
  let en: Facts
  beforeAll(async () => {
    uk = facts(build(makeDb(), makeProps()))
    await loadLang('en')
    en = facts(build(makeDb(), makeProps()))
    await loadLang('uk')
  })

  it('антивакуум: українська книга справді має посилання, формули й різні ширини', () => {
    // Паритет двох порожніх структур нічого не доводить.
    expect(uk.links).toHaveLength(1)
    expect(uk.formulas.length).toBeGreaterThanOrEqual(6)
    expect(new Set(uk.widths).size).toBeGreaterThan(5)
  })

  it('ширини колонок однакові в uk та en', () => {
    expect(en.widths).toEqual(uk.widths)
  })

  it('гіперпосилання на фото однакове в uk та en', () => {
    expect(en.links).toEqual(uk.links)
  })

  it('формули підсумкового рядка однакові в uk та en', () => {
    expect(en.formulas).toEqual(uk.formulas)
  })

  it('англійською заголовок справді інший — тест порівнює не одне й те саме', async () => {
    // Захист самого паритету: якщо словник не підвантажився, обидві сторони
    // порівняння збіглися б за побудовою.
    await loadLang('en')
    const wb = build(makeDb(), makeProps())
    const headers = grid(wb)[headerRowOf(grid(wb))] as string[]
    expect(headers).toContain(tr('Фото'))
    expect(headers).not.toContain('Фото')
    expect(wb.SheetNames).not.toEqual(['Обʼєкти', 'Зведена'])
  })
})
