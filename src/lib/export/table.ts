import { toCsv, CSV_BOM } from '@/lib/csv'
import { effectiveLandlord, withSortedPhotos, calcRentUtils, hasArea, DB_TYPE_LABELS, STATUS_LABELS, formatLeaseDate, photoUrl } from '@/lib/utils'
import { UTILITY_META } from '@/lib/utilityMeta'
import { locale, tr } from '@/lib/i18n'
import type { Property, Database } from '@/types'

/**
 * Чисті перетворення «обʼєкти бази → таблиця» для XLSX і CSV: без DOM, без SheetJS,
 * без мережі. Саме тут живуть грошові рішення експорту (нормалізований місяць, база
 * розрахунку, тип ставки), тож саме це й покрито unit-тестами (`tests/unit/export-*.test.ts`).
 */

/** Паркінг тримає `utilities_rate` як ПЛАСКУ СУМУ, решта — як ставку $/м².
 *  Рядок обʼєкта цього не розрізняє, тож одиницю задає тип бази. */
export const isFlat = (db: Database) => db.type === 'parking'

/** Обʼєкти, що потрапляють у документ: усі або лише вільні. */
export const exportRows = (properties: Property[], onlyFree: boolean): Property[] =>
  onlyFree ? properties.filter((p) => p.status === 'free') : properties

export type ColumnId =
  | 'n' | 'name' | 'floor' | 'status' | 'tenant' | 'landlord' | 'leaseFrom' | 'leaseTo'
  | 'areaUseful' | 'areaTotal' | 'areaBasis' | 'rentRate' | 'rentType' | 'utilsRate'
  | 'rentMonth' | 'utilsMonth' | 'totalMonth' | 'salePrice'
  | 'parking' | 'parkingSpaces' | 'address' | 'utilities' | 'description' | 'photos' | 'created'

/** Усе, що потрібно колонці, щоб порахувати комірку одного обʼєкта. */
export interface RowCtx {
  p: Property
  /** Порядковий номер рядка, з нуля. */
  idx: number
  db: Database
  /** Експлуатаційні за місяць. */
  utils: number
  /** Оренда + експлуатаційні, НОРМАЛІЗОВАНІ до місяця (див. `calcRentUtils`). */
  total: number
}

export interface Column {
  /** Стабільне імʼя: за ним колонку знаходять код і тести. Заголовок — лише
   *  підпис, і він перекладається. */
  id: ColumnId
  header: string
  /** Ширина в символах (`wch`). */
  width: number
  /** Під цією колонкою підсумковий рядок ставить `SUM(...)`. */
  summed?: true
  value: (c: RowCtx) => string | number
}

/**
 * Колонки таблиці — ОДНЕ джерело для XLSX і CSV: заголовок, ширина, ознака
 * «підсумовується» і те, як рахується комірка, лежать в одному записі.
 *
 * Розділяти їх не можна. Імпорт (`ImportObjectsScreen`) зіставляє колонки
 * саме за цими заголовками, тож розбіжність між двома експортами тихо зламала
 * б круговий рейс «вивантажив → завантажив назад».
 *
 * І колонку шукають за `id`, а не за ТЕКСТОМ заголовка. Раніше гіперпосилання на
 * фото і ширини знаходили колонку рядком `'Фото'`/`'Назва'`, а заголовки
 * перекладаються: в англійській версії рядок не збігався, посилання зникало, а
 * кожна колонка ставала по 14. Файл виглядав нормально — просто гірше, і
 * жоден тест цього не питав (тепер питає `export-xlsx.test.ts`).
 *
 * Порядок записів і є порядком колонок: окремого списку значень, який міг би
 * розійтись із заголовками на одну позицію, більше немає.
 */
export function tableColumns(cur: string): Column[] {
  return [
    { id: 'n', header: '№', width: 4, value: (c) => c.idx + 1 },
    { id: 'name', header: tr('Назва'), width: 30, value: ({ p }) => p.name },
    { id: 'floor', header: tr('Поверх'), width: 8, value: ({ p }) => p.floor ?? '' },
    { id: 'status', header: tr('Статус'), width: 12, value: ({ p }) => STATUS_LABELS()[p.status] ?? p.status },
    // Орендар і договір були відсутні: на картці обʼєкта в застосунку вони є,
    // а в таблиці — ні, тож зведення «хто де сидить і до якого числа» з
    // експорту зробити було неможливо.
    { id: 'tenant', header: tr('Орендар'), width: 24, value: ({ p }) => p.tenant_name ?? '' },
    { id: 'landlord', header: tr('Орендодавець'), width: 24, value: ({ p, db }) => effectiveLandlord(p.landlord_name, db.landlord_name) ?? '' },
    { id: 'leaseFrom', header: tr('Договір з'), width: 13, value: ({ p }) => (p.lease_start_date ? formatLeaseDate(p.lease_start_date) : '') },
    { id: 'leaseTo', header: tr('Договір до'), width: 13, value: ({ p }) => (p.lease_end_date ? formatLeaseDate(p.lease_end_date) : '') },
    { id: 'areaUseful', header: tr('Площа корисна (м²)'), width: 18, summed: true, value: ({ p }) => p.area_useful ?? '' },
    { id: 'areaTotal', header: tr('Площа розрахункова (м²)'), width: 20, summed: true, value: ({ p }) => p.area_total ?? '' },
    { id: 'areaBasis', header: tr('База розрахунку'), width: 16, value: ({ p }) => ((p.area_basis ?? 'total') === 'useful' ? tr('корисна') : tr('розрахункова')) },
    { id: 'rentRate', header: tr('Ставка оренди'), width: 14, value: ({ p }) => p.rent_rate ?? '' },
    {
      id: 'rentType', header: tr('Тип ставки'), width: 18,
      value: ({ p }) => (p.rent_type === 'per_m2' ? tr('{0}/м²/міс', cur) : p.rent_type === 'per_day' ? tr('{0}/добу', cur) : tr('фіксована {0}/міс', cur)),
    },
    // Ставка експлуатаційних — СИРЕ введене значення, поруч зі ставкою оренди.
    // Її бракувало, і асиметрія була грошова: ставка оренди круговий рейс
    // переживала, а ця — ні, бо у файл ішла лише ПОРАХОВАНА місячна сума, з
    // якої ставку не відновити (для $/м² вона залежить від базової площі).
    { id: 'utilsRate', header: tr('Ставка експлуатаційних'), width: 14, value: ({ p }) => p.utilities_rate ?? '' },
    // «Оренда на місяць» — заголовок каже «на місяць», тож потрібен
    // нормалізований еквівалент (total - utils), НЕ сире rent (для per_day
    // це добова ставка — вона вже показана в «Ставка оренди»/«Тип ставки»).
    { id: 'rentMonth', header: tr('Оренда на місяць ({0})', cur), width: 18, summed: true, value: ({ utils, total }) => (total - utils) || '' },
    { id: 'utilsMonth', header: tr('Експлуатаційні на місяць ({0})', cur), width: 22, summed: true, value: ({ utils }) => utils || '' },
    // total — нормалізований до місяця в calcRentUtils; rent+utils тут
    // самостійно знову змішав би добову ставку per_day з місячними
    // експлуатаційними в колонці, підписаній «Разом на місяць».
    { id: 'totalMonth', header: tr('Разом на місяць ({0})', cur), width: 18, summed: true, value: ({ total }) => total || '' },
    // Ціна продажу не потрапляла нікуди — обʼєкт на продаж їхав у файл із
    // порожніми орендними колонками і без жодної цифри.
    { id: 'salePrice', header: tr('Ціна продажу ({0})', cur), width: 18, summed: true, value: ({ p }) => p.sale_price || '' },
    { id: 'parking', header: tr('Паркінг'), width: 10, value: ({ p }) => (p.has_parking ? tr('Так') : tr('Ні')) },
    { id: 'parkingSpaces', header: tr('Місць паркінгу'), width: 12, value: ({ p }) => p.parking_spaces || '' },
    { id: 'address', header: tr('Адреса'), width: 30, value: ({ p }) => p.address ?? '' },
    {
      id: 'utilities', header: tr('Експлуатаційні послуги'), width: 32,
      value: ({ p }) => (p.utilities ?? [])
        .map((uid) => UTILITY_META().find((m) => m.id === uid)?.label)
        .filter(Boolean).join(', '),
    },
    { id: 'description', header: tr('Опис'), width: 35, value: ({ p }) => p.description ?? '' },
    // Фото в таблицю вбудувати неможливо: `xlsx` у клієнтській редакції не має
    // ЖОДНОГО API для зображень (перевірено на самому пакеті, а не з памʼяті).
    // Тому колонка несе ПОСИЛАННЯ — бакет `photos` публічний, той самий URL,
    // яким малює застосунок і публічна /v.
    //
    // Порядок той самий, що в картці й у PDF: вбудоване відношення приходить
    // несортованим, тож без `withSortedPhotos` першим був би довільний знімок,
    // а не обкладинка.
    { id: 'photos', header: tr('Фото'), width: 60, value: ({ p }) => (withSortedPhotos(p).photos ?? []).map((ph) => photoUrl(ph.storage_path)).join(' ') },
    { id: 'created', header: tr('Додано'), width: 12, value: ({ p }) => formatLeaseDate(p.created_at) },
  ]
}

/**
 * Один рядок таблиці — спільний для обох форматів і не копіюється: тут живуть
 * три грошові рішення (нормалізований місяць, база розрахунку, тип ставки), і
 * друга копія розійшлася б із першою за один раунд.
 */
export function propertyRow(columns: Column[], p: Property, idx: number, db: Database): (string | number)[] {
  const { utils, total } = calcRentUtils(p.area_useful, p.area_total, p.rent_rate, p.rent_type, p.utilities_rate, p.area_basis, isFlat(db))
  const ctx: RowCtx = { p, idx, db, utils, total }
  return columns.map((c) => c.value(ctx))
}

/**
 * Літера колонки за номером: 0 → A, 25 → Z, 26 → AA.
 *
 * Було `String.fromCharCode(65 + i)` — валідне лише до 26 колонок, а їх уже 24.
 * Двадцять сьома дала б «[» замість «AA», тобто НЕВАЛІДНУ формулу SUM у грошовому
 * підсумку. Нижче 26 результат ідентичний попередньому.
 */
export function columnLetter(index: number): string {
  let i = index
  let s = ''
  while (i >= 0) { s = String.fromCharCode(65 + (i % 26)) + s; i = Math.floor(i / 26) - 1 }
  return s
}

export interface ObjectsSheet {
  sheetData: (string | number)[][]
  columns: Column[]
  /** 1-based номер рядка із заголовками (так нумерує xlsx). */
  headerRowIndex: number
  /** 1-based межі рядків даних — на них спираються SUM і гіперпосилання. */
  dataStart: number
  dataEnd: number
}

/**
 * Перший аркуш XLSX як масив рядків: титульний блок, заголовки, обʼєкти і
 * підсумковий рядок із формулами. Чиста функція — без SheetJS, тож її можна
 * перевіряти без браузера й без xlsx.
 */
export function objectsSheetData(db: Database, rows: Property[], cur: string): ObjectsSheet {
  const sheetData: (string | number)[][] = []

  // Title block
  sheetData.push([tr('База: {0}', db.name)])
  sheetData.push([tr('Тип: {0}', DB_TYPE_LABELS()[db.type] ?? db.type)])
  sheetData.push([tr('Дата: {0}', new Date().toLocaleDateString(locale()))])
  sheetData.push([tr('Обʼєктів: {0}', rows.length)])
  sheetData.push([]) // blank

  const columns = tableColumns(cur)
  sheetData.push(columns.map((c) => c.header))

  const headerRowIndex = sheetData.length // 1-based for xlsx (row 6)

  // Data rows
  rows.forEach((p, idx) => {
    sheetData.push(propertyRow(columns, p, idx, db))
  })

  // Totals row
  const dataStart = headerRowIndex + 1
  const dataEnd   = sheetData.length
  if (rows.length > 0) {
    /**
     * Літера колонки — за її ПОЗИЦІЄЮ в `columns`, а не жорстким «E»/«I».
     *
     * Підсумковий рядок унизу підбиває SUM по колонках, і поки літери стояли в
     * коді константами, будь-яка вставка колонки посеред таблиці мовчки
     * зсувала суму на сусідній стовпець — помилка в ГРОШАХ, яку в готовому
     * файлі видно тільки якщо перерахувати вручну. Рядок будується по тих самих
     * записах, що й заголовки, тож «РАЗОМ» і суми не можуть опинитись не під
     * своїм стовпцем.
     */
    const totalsRow: (string | number)[] = columns.map((c, i) => {
      if (c.id === 'name') return tr('РАЗОМ')
      if (!c.summed) return ''
      const L = columnLetter(i)
      return { f: `SUM(${L}${dataStart}:${L}${dataEnd})` } as unknown as number
    })
    sheetData.push(totalsRow)
  }

  return { sheetData, columns, headerRowIndex, dataStart, dataEnd }
}

/**
 * Другий аркуш XLSX — зведення по статусах. Рахується по ВСІХ обʼєктах бази, а
 * не лише по відфільтрованих `onlyFree`: це зведення «що в базі», і фільтр
 * списку його не стосується.
 */
export function summarySheetData(db: Database, properties: Property[], cur: string): (string | number)[][] {
  const isFlatUtils = isFlat(db)
  const summaryData: (string | number)[][] = [
    [tr('Зведена таблиця'), `${db.name}`],
    [],
    [tr('Статус'), tr('Кількість'), tr('Корисна площа (м²)'), tr('Розрахункова площа (м²)'), tr('Сума оренди ({0}/міс)', cur)],
  ]
  const statuses: Array<{ key: string; label: string }> = [
    { key: 'free',     label: tr('Вільно')  },
    { key: 'occupied', label: tr('Зайнято') },
    { key: 'for_sale', label: tr('Продаж')  },
  ]
  // Місячна ставка БЕЗ експлуатаційних: total (нормалізований до місяця в
  // calcRentUtils) мінус utils, а не сире .rent — для per_day .rent лишається
  // ДОБОВОЮ ставкою (навмисно, для показу поряд із «/добу»), і підсумовування
  // її напряму в колонку «Сума оренди ($/міс)» рахувало б $150/добу як $150/міс.
  const monthlyRentOnly = (p: Property) => {
    const { total, utils } = calcRentUtils(p.area_useful, p.area_total, p.rent_rate, p.rent_type, p.utilities_rate, p.area_basis, isFlatUtils)
    return total - utils
  }
  statuses.forEach(({ key, label }) => {
    const group = properties.filter(p => p.status === key)
    // Кожна колонка сумує СВОЄ поле. Колись тут було одне число під підписом
    // «Розрахункова площа», зібране з `area_useful`: 45 м² під чужою назвою.
    const usefulArea = group.reduce((s, p) => s + (hasArea(p.area_useful) ? p.area_useful : 0), 0)
    const billableArea = group.reduce((s, p) => s + (hasArea(p.area_total) ? p.area_total : 0), 0)
    const totalRent = group.reduce((s, p) => s + monthlyRentOnly(p), 0)
    summaryData.push([label, group.length, usefulArea, billableArea, totalRent])
  })
  summaryData.push([
    tr('ВСЬОГО'),
    properties.length,
    properties.reduce((s, p) => s + (hasArea(p.area_useful) ? p.area_useful : 0), 0),
    properties.reduce((s, p) => s + (hasArea(p.area_total) ? p.area_total : 0), 0),
    properties.reduce((s, p) => {
      const r = monthlyRentOnly(p)
      return s + r
    }, 0),
  ])
  return summaryData
}

/**
 * CSV — той самий набір колонок, але БЕЗ титульного блоку XLSX.
 *
 * Це не спрощення, а вимога круговості: імпорт читає ПЕРШИЙ рядок як
 * заголовки, тож чотири рядки «База / Тип / Дата / Обʼєктів» зверху зробили б
 * власний експорт незавантажуваним. Підсумкового рядка теж немає — у XLSX це
 * формула SUM, у плоскому тексті вона стала б числом, яке імпорт спробував би
 * прочитати як обʼєкт.
 */
export function buildCsvText(db: Database, properties: Property[], onlyFree: boolean, cur: string): string {
  const columns = tableColumns(cur)
  const rows = exportRows(properties, onlyFree)
  return CSV_BOM + toCsv([
    columns.map((c) => c.header),
    ...rows.map((p, i) => propertyRow(columns, p, i, db)),
  ])
}
