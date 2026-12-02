import { describe, it, expect, afterEach } from 'vitest'
import {
  tableColumns, propertyRow, columnLetter, exportRows, isFlat,
  objectsSheetData, summarySheetData, type ColumnId,
} from '@/lib/export/table'
import { loadLang } from '@/lib/i18n'
import type { Database, Property } from '@/types'
import { makeDb, makeProp, makeProps } from './helpers/exportFixtures'

/**
 * Таблиця експорту — ЧИСТІ перетворення «обʼєкти → рядки», без DOM і без
 * SheetJS. Саме тут живуть грошові рішення, які раніше сиділи у 640-рядковому
 * екрані й перевірялись лише очима на готовому файлі: нормалізований місяць,
 * база розрахунку, одиниця експлуатаційних.
 *
 * Числа в очікуваннях РАХУЮТЬСЯ РУКАМИ з умови (100 м² × 18 = 1 800), а не
 * списуються з виводу коду: тест, що повторює формулу коду, повторює і її
 * помилку.
 */

afterEach(async () => { await loadLang('uk') })

const CUR = '$'
type Rec = Record<ColumnId, string | number>

/** Рядок обʼєкта як запис «id колонки → значення»: тест не залежить від порядку колонок. */
function rec(p: Property, db: Database = makeDb(), idx = 0, cur = CUR): Rec {
  const columns = tableColumns(cur)
  const row = propertyRow(columns, p, idx, db)
  return Object.fromEntries(columns.map((c, i) => [c.id, row[i]])) as Rec
}

describe('колонки таблиці', () => {
  it('усі id унікальні, колонок не менше 24, перша — «№»', () => {
    const cols = tableColumns(CUR)
    const ids = cols.map((c) => c.id)
    expect(new Set(ids).size).toBe(ids.length)
    // Антивакуум: гард «нічого не втрачено» не має проходити на порожньому списку.
    expect(cols.length).toBeGreaterThanOrEqual(24)
    expect(cols[0]).toMatchObject({ id: 'n', header: '№' })
  })

  it('заголовки унікальні в обох мовах — імпорт зіставляє колонки за ними', async () => {
    const uk = tableColumns(CUR).map((c) => c.header)
    expect(new Set(uk).size).toBe(uk.length)
    await loadLang('en')
    const en = tableColumns(CUR).map((c) => c.header)
    expect(new Set(en).size).toBe(en.length)
    // …і англійські справді інші, інакше перевірка вище нічого не доводить.
    expect(en).not.toEqual(uk)
  })

  it('заголовки — ТОЧНИЙ список: імпорт зіставляє колонки за цими рядками', async () => {
    // Перейменування заголовка тихо ламає круговий рейс «вивантажив → завантажив
    // назад» (`ImportObjectsScreen.FIELDS[].aliases` знає саме ці слова). Тому
    // зміна тут — свідома: оновіть і цей список, і аліаси імпорту.
    expect(tableColumns(CUR).map((c) => c.header)).toEqual([
      '№', 'Назва', 'Поверх', 'Статус', 'Орендар', 'Орендодавець', 'Договір з', 'Договір до',
      'Площа корисна (м²)', 'Площа розрахункова (м²)', 'База розрахунку',
      'Ставка оренди', 'Тип ставки', 'Ставка експлуатаційних',
      'Оренда на місяць ($)', 'Експлуатаційні на місяць ($)', 'Разом на місяць ($)', 'Ціна продажу ($)',
      'Паркінг', 'Місць паркінгу', 'Адреса', 'Експлуатаційні послуги', 'Опис', 'Фото', 'Додано',
    ])
    await loadLang('en')
    expect(tableColumns(CUR).map((c) => c.header)).toEqual([
      '№', 'Name', 'Floor', 'Status', 'Tenant', 'Landlord', 'Lease from', 'Lease until',
      'Usable area (m²)', 'Rentable area (m²)', 'Calculation basis',
      'Rent rate', 'Rate type', 'Service charge rate',
      'Rent per month ($)', 'Service charges per month ($)', 'Total per month ($)', 'Sale price ($)',
      'Parking', 'Parking spaces', 'Address', 'Service charges', 'Description', 'Photo', 'Added',
    ])
  })

  it('підсумовуються рівно шість колонок: дві площі й чотири грошові', () => {
    const summed = tableColumns(CUR).filter((c) => c.summed).map((c) => c.id)
    expect(summed).toEqual(['areaUseful', 'areaTotal', 'rentMonth', 'utilsMonth', 'totalMonth', 'salePrice'])
  })

  it('кожна колонка має додатну ширину', () => {
    for (const c of tableColumns(CUR)) expect(c.width, c.id).toBeGreaterThan(0)
  })

  it('грошові заголовки несуть символ валюти', () => {
    const byId = Object.fromEntries(tableColumns('€').map((c) => [c.id, c.header]))
    expect(byId.rentMonth).toBe('Оренда на місяць (€)')
    expect(byId.salePrice).toBe('Ціна продажу (€)')
  })

  it('рядок має рівно стільки комірок, скільки колонок, і жодна не undefined/NaN', () => {
    // Мінімальний обʼєкт: жодного необовʼязкового поля. Нескінченне/NaN у
    // комірці — це «NaN» просто в таблиці, яку надсилають третім особам.
    const bare = makeProp(9, { rent_type: 'per_day' })
    const columns = tableColumns(CUR)
    const row = propertyRow(columns, bare, 0, makeDb())
    expect(row).toHaveLength(columns.length)
    for (const v of row) {
      expect(v).not.toBeUndefined()
      expect(v).not.toBeNull()
      expect(typeof v === 'number' ? Number.isFinite(v) : true).toBe(true)
    }
  })
})

describe('гроші в рядку обʼєкта', () => {
  it('$/м² за базою «корисна»: місяць = площа × ставка, а не сама ставка', () => {
    const r = rec(makeProps()[0])
    // 100 м² × 18 = 1 800; експлуатаційні 100 × 2.5 = 250; разом 2 050.
    expect(r.rentRate).toBe(18)
    expect(r.rentMonth).toBe(1800)
    expect(r.utilsMonth).toBe(250)
    expect(r.totalMonth).toBe(2050)
    expect(r.areaBasis).toBe('корисна')
    expect(r.rentType).toBe('$/м²/міс')
  })

  it('база «розрахункова» множить ставку на ІНШУ площу', () => {
    const p = makeProp(1, { area_useful: 100, area_total: 120, area_basis: 'total', rent_rate: 18 })
    const r = rec(p)
    // 120 × 18 = 2 160 — те саме число, що колись розійшлось із екраном ($1 800).
    expect(r.rentMonth).toBe(2160)
    expect(r.areaBasis).toBe('розрахункова')
  })

  it('без бази розрахунок іде за розрахунковою площею', () => {
    const p = makeProp(1, { area_useful: 100, area_total: 120, area_basis: null, rent_rate: 10 })
    const r = rec(p)
    expect(r.rentMonth).toBe(1200)
    expect(r.areaBasis).toBe('розрахункова')
  })

  it('добова ставка: колонка «на місяць» нормалізована, сира ставка лишається окремо', () => {
    const p = makeProp(1, { rent_type: 'per_day', rent_rate: 150, area_total: 15, utilities_rate: null })
    const r = rec(p)
    // 150/добу × 30 = 4 500 на місяць; добова ставка видна в «Ставка оренди».
    expect(r.rentRate).toBe(150)
    expect(r.rentType).toBe('$/добу')
    expect(r.rentMonth).toBe(4500)
    expect(r.totalMonth).toBe(4500)
    expect(r.rentMonth).not.toBe(150)
  })

  it('фіксована ставка не залежить від площі', () => {
    const p = makeProp(1, { rent_type: 'fixed', rent_rate: 25000, area_useful: null, area_total: null })
    const r = rec(p)
    expect(r.rentMonth).toBe(25000)
    expect(r.rentType).toBe('фіксована $/міс')
  })

  it('«Разом» = оренда + експлуатаційні (інваріант, а не окремий розрахунок)', () => {
    for (const p of makeProps()) {
      const r = rec(p)
      const rent = Number(r.rentMonth) || 0
      const utils = Number(r.utilsMonth) || 0
      expect(Number(r.totalMonth) || 0, p.name).toBe(rent + utils)
    }
  })

  it('паркінг: експлуатаційні — ПЛАСКА сума, а не ставка за м²', () => {
    const p = makeProp(1, { rent_type: 'fixed', rent_rate: 1000, area_total: 15, utilities_rate: 30 })
    // У базі паркінгу 30 — це 30 за місце; у звичайній 30 × 15 м² = 450.
    expect(rec(p, makeDb({ type: 'parking' })).utilsMonth).toBe(30)
    expect(rec(p, makeDb({ type: 'business_center' })).utilsMonth).toBe(450)
    expect(isFlat(makeDb({ type: 'parking' }))).toBe(true)
    expect(isFlat(makeDb({ type: 'retail' }))).toBe(false)
  })

  it('обʼєкт на продаж: ціна є, орендних цифр немає', () => {
    const r = rec(makeProps()[2])
    expect(r.salePrice).toBe(450000)
    expect(r.rentRate).toBe('')
    expect(r.rentMonth).toBe('')
    expect(r.totalMonth).toBe('')
  })

  it('невідома ставка — порожня комірка, а не NaN і не 0', () => {
    const r = rec(makeProp(1, { rent_type: 'per_day', rent_rate: null, area_total: 20 }))
    expect(r.rentRate).toBe('')
    expect(r.rentMonth).toBe('')
    expect(r.totalMonth).toBe('')
  })
})

describe('текстові поля рядка', () => {
  it('нумерація йде з одиниці й залежить від позиції, а не від id', () => {
    expect(rec(makeProp(1), makeDb(), 0).n).toBe(1)
    expect(rec(makeProp(1), makeDb(), 6).n).toBe(7)
  })

  it('орендодавець: свій перекриває базовий, порожній — успадковує', () => {
    const db = makeDb({ landlord_name: 'ФОП Базовий' })
    expect(rec(makeProp(1, { landlord_name: 'ТОВ Власний' }), db).landlord).toBe('ТОВ Власний')
    expect(rec(makeProp(1, { landlord_name: null }), db).landlord).toBe('ФОП Базовий')
    expect(rec(makeProp(1, { landlord_name: '   ' }), db).landlord).toBe('ФОП Базовий')
    expect(rec(makeProp(1), makeDb()).landlord).toBe('')
  })

  it('статус — підпис, а не службове значення', () => {
    expect(rec(makeProp(1, { status: 'free' })).status).toBe('Вільно')
    expect(rec(makeProp(1, { status: 'occupied' })).status).toBe('Зайнято')
    expect(rec(makeProp(1, { status: 'for_sale' })).status).toBe('Продаж')
  })

  it('дати договору: dd.mm.yyyy українською, ISO англійською', async () => {
    const p = makeProp(1, { lease_start_date: '2025-01-05', lease_end_date: '2026-06-30' })
    expect(rec(p).leaseFrom).toBe('05.01.2025')
    expect(rec(p).leaseTo).toBe('30.06.2026')
    // `03/04/2026` неможливо розрізнити за самим рядком, а `parseDate` імпорту
    // знає лише dd.mm.yyyy та ISO — англійський експорт мусить писати ISO.
    await loadLang('en')
    expect(rec(p).leaseFrom).toBe('2025-01-05')
    expect(rec(p).leaseTo).toBe('2026-06-30')
  })

  it('немає договору — порожні комірки, а не «—»', () => {
    const r = rec(makeProp(1))
    expect(r.leaseFrom).toBe('')
    expect(r.leaseTo).toBe('')
  })

  it('послуги — підписи через кому, невідомий id мовчки пропускається', () => {
    const r = rec(makeProp(1, { utilities: ['electricity', 'water', 'невідоме'] }))
    expect(r.utilities).toBe('Електропостачання, Водопостачання')
  })

  it('паркінг: «Так/Ні», кількість місць порожня при нулі', () => {
    expect(rec(makeProp(1, { has_parking: true, parking_spaces: 3 })).parking).toBe('Так')
    expect(rec(makeProp(1, { has_parking: true, parking_spaces: 3 })).parkingSpaces).toBe(3)
    expect(rec(makeProp(1)).parking).toBe('Ні')
    expect(rec(makeProp(1)).parkingSpaces).toBe('')
  })

  it('англійська: підписи бази й типу ставки перекладені, службові значення — ні', async () => {
    await loadLang('en')
    const r = rec(makeProps()[0])
    expect(r.areaBasis).toBe('usable')
    expect(r.rentType).toBe('$/m²/mo')
    expect(r.status).toBe('Occupied')
  })
})

describe('вибір обʼєктів для документа', () => {
  it('onlyFree залишає лише вільні, інакше — усе в тому ж порядку', () => {
    const props = makeProps()
    expect(exportRows(props, true).map((p) => p.name)).toEqual(['Приміщення 2'])
    expect(exportRows(props, false)).toEqual(props)
  })
})

describe('columnLetter', () => {
  it('A…Z, далі AA, AB… — без «[» після Z', () => {
    expect(columnLetter(0)).toBe('A')
    expect(columnLetter(25)).toBe('Z')
    expect(columnLetter(26)).toBe('AA')
    expect(columnLetter(27)).toBe('AB')
    expect(columnLetter(51)).toBe('AZ')
    expect(columnLetter(52)).toBe('BA')
    expect(columnLetter(701)).toBe('ZZ')
    expect(columnLetter(702)).toBe('AAA')
  })
})

describe('перший аркуш XLSX як масив', () => {
  it('титульний блок, заголовки, дані й підсумок стоять на очікуваних місцях', () => {
    const props = makeProps()
    const s = objectsSheetData(makeDb(), props, CUR)
    // 4 рядки титулу + порожній, далі заголовки → рядок 6 (1-based).
    expect(s.headerRowIndex).toBe(6)
    expect(s.dataStart).toBe(7)
    expect(s.dataEnd).toBe(6 + props.length)
    // рядки: 5 титульних + заголовки + 3 дані + підсумок
    expect(s.sheetData).toHaveLength(5 + 1 + props.length + 1)
    expect(s.sheetData[5]).toEqual(s.columns.map((c) => c.header))
  })

  it('SUM у підсумку стоїть у колонці, чий заголовок підсумовує, і лише там', () => {
    const props = makeProps()
    const s = objectsSheetData(makeDb(), props, CUR)
    const totals = s.sheetData[s.sheetData.length - 1] as unknown[]
    expect(totals).toHaveLength(s.columns.length)
    s.columns.forEach((c, i) => {
      const cell = totals[i] as { f?: string } | string
      if (c.summed) {
        const L = columnLetter(i)
        expect(cell, c.id).toEqual({ f: `SUM(${L}${s.dataStart}:${L}${s.dataEnd})` })
      } else if (c.id === 'name') {
        expect(cell).toBe('РАЗОМ')
      } else {
        expect(cell, c.id).toBe('')
      }
    })
  })

  it('без обʼєктів підсумкового рядка немає', () => {
    const s = objectsSheetData(makeDb(), [], CUR)
    expect(s.sheetData).toHaveLength(6)
  })

  it('кількість у титулі — це кількість рядків документа, а не бази', () => {
    const only = exportRows(makeProps(), true)
    expect(objectsSheetData(makeDb(), only, CUR).sheetData[3][0]).toBe('Обʼєктів: 1')
  })
})

describe('зведення по статусах', () => {
  const sums = (rows: (string | number)[][]) => rows.slice(3)

  it('три статуси й підсумок; кожна колонка сумує своє поле', () => {
    const rows = summarySheetData(makeDb(), makeProps(), CUR)
    expect(rows[0]).toEqual(['Зведена таблиця', 'БЦ Рубін'])
    expect(sums(rows).map((r) => r[0])).toEqual(['Вільно', 'Зайнято', 'Продаж', 'ВСЬОГО'])
    // [статус, кількість, корисна, розрахункова, оренда/міс]
    expect(rows[3]).toEqual(['Вільно', 1, 45, 52, 25000])
    expect(rows[4]).toEqual(['Зайнято', 1, 100, 120, 1800])
    expect(rows[5]).toEqual(['Продаж', 1, 300, 320, 0])
  })

  it('«ВСЬОГО» дорівнює сумі статусів у кожній числовій колонці', () => {
    const rows = sums(summarySheetData(makeDb(), makeProps(), CUR))
    const total = rows[rows.length - 1]
    for (let c = 1; c < total.length; c++) {
      const parts = rows.slice(0, -1).reduce((s, r) => s + Number(r[c]), 0)
      expect(total[c], `колонка ${c}`).toBe(parts)
    }
  })

  it('добова ставка входить у зведення як МІСЯЧНА, а не як $150/міс', () => {
    const p = makeProp(1, { status: 'occupied', rent_type: 'per_day', rent_rate: 150, area_total: 15 })
    const occupied = summarySheetData(makeDb(), [p], CUR).find((r) => r[0] === 'Зайнято')
    expect(occupied?.[4]).toBe(4500)
  })

  it('NaN у площі чи ставці не отруює суму всього зведення', () => {
    const bad = makeProp(2, { status: 'occupied', rent_type: 'per_day', rent_rate: NaN, area_total: NaN })
    const rows = summarySheetData(makeDb(), [...makeProps(), bad], CUR)
    for (const r of rows.slice(3)) for (const v of r.slice(1)) expect(Number.isFinite(Number(v))).toBe(true)
  })
})
