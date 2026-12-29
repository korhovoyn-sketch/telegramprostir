import type { jsPDF as JsPdf } from 'jspdf'
import {
  calcRentUtils, effectiveLandlord, formatLeaseDate, objectsWord, withSortedPhotos,
  DB_TYPE_LABELS, STATUS_LABELS, safeFileName,
} from '@/lib/utils'
import { UTILITY_META } from '@/lib/utilityMeta'
import { locale, tr } from '@/lib/i18n'
import type { Property, Database } from '@/types'
import { TEMPLATES, type PdfTheme, type Rgb } from './theme'
import { shareFile } from './share'
import { loadPhotos, HERO_ASPECT, THUMB_ASPECT, type LoadedPhoto } from './photos'
import { exportRows, isFlat } from './table'

type GStateCtor = typeof import('jspdf').GState

export interface PdfOptions {
  db: Database
  properties: Property[]
  template: string
  onlyFree: boolean
  showContacts: boolean
  ownerName: string
  ownerPhone: string
  ownerEmail: string
  // Символ валюти ВЛАСНИКА. Раніше тут скрізь стояв literal '$', тож власник,
  // який веде ціни в ₴/€, завантажував звіт із чужою валютою — той самий клас,
  // що вже ловили на публічній /v (правило проєкту: ніколи literal '$').
  cur: string
}

/**
 * Усе, що потрібне секціям документа: сам `doc`, палітра теми й форматери.
 * Збирається ОДИН раз у `makeContext` — секції лишаються звичайними функціями
 * над контекстом, тож їх можна викликати окремо (і перевіряти в тесті на
 * справжньому jsPDF, без браузера й мережі).
 */
export interface PdfCtx {
  doc: JsPdf
  GState: GStateCtor
  db: Database
  rows: Property[]
  tpl: PdfTheme
  isFlatUtils: boolean
  showContacts: boolean
  ownerName: string
  ownerPhone: string
  ownerEmail: string
  cur: string
  BG: Rgb
  CARD: Rgb
  BORDER: Rgb
  TXPRI: Rgb
  TXSEC: Rgb
  TXMUT: Rgb
  isDark: boolean
  ACC: Rgb
  ACD: Rgb
  STATUS_STYLE: Record<string, { bg: Rgb; fg: Rgb }>
  W: number
  H: number
  M: number
  money: (n: number) => string
  rateOf: (n: number, type: string) => string
  fillBg: () => void
}

export function makeContext(doc: JsPdf, GState: GStateCtor, o: PdfOptions): PdfCtx {
  const { db, cur, showContacts, ownerName, ownerPhone, ownerEmail } = o
  const isFlatUtils = isFlat(db)
  const rows = exportRows(o.properties, o.onlyFree)
  const tpl  = TEMPLATES().find(t => t.id === o.template) ?? TEMPLATES()[1]

  // ── Design tokens — з ТЕМИ, а не захардкоджені ────────────────────────────
  const BG     = tpl.bg
  const CARD   = tpl.card
  const BORDER = tpl.border
  const TXPRI  = tpl.tx1
  const TXSEC  = tpl.tx2
  const TXMUT  = tpl.tx3
  const isDark = tpl.id === 'dark'

  const hexRgb = (hex: string): Rgb => {
    const n = parseInt(hex.slice(1), 16)
    return [(n >> 16) & 255, (n >> 8) & 255, n & 255]
  }
  const ACC = hexRgb(tpl.accent)      // accent bright
  const ACD = hexRgb(tpl.accentDark)  // accent dark (for fills)

  // Статусна пігулка мусить читатись на СВОЄМУ тлі: на темній сторінці це
  // глухий колір + яскравий текст, на світлій — навпаки, світла плашка й
  // насичений текст. Одна пара на обидві теми давала або невидимий текст,
  // або чорний прямокутник посеред білого аркуша.
  const STATUS_STYLE: Record<string, { bg: Rgb; fg: Rgb }> = isDark
    ? {
        free:     { bg: [20, 60, 30], fg: [52, 199, 89] },
        occupied: { bg: [60, 35,  8], fg: [255, 149, 0] },
        for_sale: { bg: [10, 40, 70], fg: [90, 200, 250] },
      }
    : {
        free:     { bg: [223, 246, 229], fg: [22, 122, 60] },
        occupied: { bg: [255, 238, 214], fg: [166, 90, 0] },
        for_sale: { bg: [222, 240, 253], fg: [17, 94, 145] },
      }

  const W = doc.internal.pageSize.getWidth()
  const H = doc.internal.pageSize.getHeight()
  const M = 14  // margin

  // Один форматер на весь документ. Плитка «Оренда» на обкладинці розділяла
  // тисячі, а ті самі гроші в таблиці й на сторінці обʼєкта — ні: «$26 800»
  // проти «$25000» в одному файлі читалось як два різні документи.
  const money = (n: number) => `${cur}${n.toLocaleString(locale())}`
  // Ставка несе ОДИНИЦЮ, а не речення: підпис поля вже сказав «Ставка
  // оренди», тож «25000 $ / міс (фіксована)» повторював сам себе, а пробіли
  // навколо скісних рвали число й одиницю на три окремі слова.
  // Той самий вигляд, що й кожна сума документа (`money`): «$18/м²», а не «18 $/м²».
  // Доти ставка була ЄДИНИМ числом із валютою ПІСЛЯ, а в таблиці — без валюти
  // взагалі («18/м²», «25 000»): англійською «18 $/m²» ще й неідіоматично.
  const rateOf = (n: number, type: string) =>
    `${money(n)}/${type === 'per_m2' ? tr('м²') : type === 'per_day' ? tr('добу') : tr('міс')}`

  // Fill every new page with dark background via hook
  const fillBg = () => {
    doc.setFillColor(...BG)
    doc.rect(0, 0, W, H, 'F')
  }

  return {
    doc, GState, db, rows, tpl, isFlatUtils, showContacts, ownerName, ownerPhone, ownerEmail, cur,
    BG, CARD, BORDER, TXPRI, TXSEC, TXMUT, isDark, ACC, ACD, STATUS_STYLE, W, H, M, money, rateOf, fillBg,
  }
}

// ── Шрифти ────────────────────────────────────────────────────────────────────

const toBase64 = (buf: ArrayBuffer): string => {
  const bytes = new Uint8Array(buf)
  const chunks: string[] = []
  const SZ = 8192
  for (let i = 0; i < bytes.length; i += SZ) {
    chunks.push(String.fromCharCode(...Array.from(bytes.subarray(i, i + SZ))))
  }
  return btoa(chunks.join(''))
}

/** Кладе Roboto (кирилиця) у VFS jsPDF і робить його шрифтом за замовчуванням. */
export function registerFonts(doc: JsPdf, regBuf: ArrayBuffer, boldBuf: ArrayBuffer): void {
  doc.addFileToVFS('Roboto-Regular.ttf', toBase64(regBuf))
  doc.addFont('Roboto-Regular.ttf', 'Roboto', 'normal')
  doc.addFileToVFS('Roboto-Bold.ttf', toBase64(boldBuf))
  doc.addFont('Roboto-Bold.ttf', 'Roboto', 'bold')
  doc.setFont('Roboto', 'normal')
}

async function fetchFonts(): Promise<[ArrayBuffer, ArrayBuffer]> {
  // `fetch` НЕ кидає на 404 — він віддає `ok:false` і тіло сторінки помилки.
  // Саме через це відсутність шрифтів була невидимою: замість файлу в VFS
  // лягала HTML-сторінка 404, jsPDF падав уже десь усередині, і користувач не
  // отримував ані PDF, ані зрозумілої причини. Шрифти обовʼязкові — весь
  // інтерфейс українською, а вбудовані шрифти jsPDF кирилиці не мають.
  const [regRes, boldRes] = await Promise.all([
    fetch('/fonts/Roboto-Regular.ttf'),
    fetch('/fonts/Roboto-Bold.ttf'),
  ])
  if (!regRes.ok || !boldRes.ok) {
    throw new Error(tr('Не вдалося завантажити шрифт для PDF'))
  }
  return Promise.all([regRes.arrayBuffer(), boldRes.arrayBuffer()])
}

// ── Секції документа ──────────────────────────────────────────────────────────

/** Шапка першої сторінки. Повертає висоту смуги — від неї рахується решта сторінки. */
export function drawCover(c: PdfCtx): number {
  const { doc, GState, db, rows, tpl, ACC, ACD, W, M, fillBg } = c

  // ── PAGE 1: cover + summary table ────────────────────────────────────────
  fillBg()
  // Смуга росте під адресу: тримати адресу ПІД смугою означало лишити її
  // самотнім рядком на білому між шапкою і плитками — вона читалась як
  // відірваний підпис, а не як частина шапки.
  // Орендодавець бази — рядок шапки поруч із адресою: смуга росте під КОЖЕН
  // такий рядок, інакше другий ліг би на плитки статистики під нею.
  const bandMeta = [db.address, db.landlord_name?.trim() ? tr('Орендодавець: {0}', db.landlord_name.trim()) : null]
    .filter(Boolean) as string[]
  const bandH = 44 + bandMeta.length * 8

  // Header gradient band
  doc.setFillColor(...ACD)
  doc.rect(0, 0, W, bandH, 'F')
  // Diagonal accent stripe inside header
  doc.setFillColor(...ACC)
  doc.setGState(new GState({ opacity: 0.12 }))
  doc.triangle(W - 60, 0, W, 0, W, bandH, 'F')
  doc.setGState(new GState({ opacity: 1 }))

  // "prostir" wordmark
  doc.setFont('Roboto', 'bold')
  doc.setFontSize(8)
  // Текст НА кольоровій смузі бере власний колір теми: `TXMUT`/`TXSEC` — це
  // сірі теми СТОРІНКИ, і на синій заливці вони майже зникали.
  doc.setTextColor(...tpl.onAccent)
  doc.setGState(new GState({ opacity: 0.62 }))
  doc.text('PROSTIR', M, 11)
  doc.setGState(new GState({ opacity: 1 }))

  // DB name
  doc.setFontSize(20)
  // `TXPRI` — колір тексту СТОРІНКИ (#111827), а назва лежить на кольоровій
  // смузі: заміряно 1.63:1, тобто заголовок усього документа був фактично
  // нечитабельний. На смузі колір може бути лише `onAccent` — те саме
  // правило, що вже застосоване до вордмарка й підзаголовка нижче.
  doc.setTextColor(...tpl.onAccent)
  const dbNameLines = doc.splitTextToSize(db.name, W - M * 2 - 20)
  doc.text(dbNameLines[0] as string, M, 26)

  // Subtitle
  doc.setFontSize(8.5)
  doc.setFont('Roboto', 'normal')
  doc.setTextColor(...tpl.onAccent)
  doc.setGState(new GState({ opacity: 0.78 }))
  const typeLabel = DB_TYPE_LABELS()[db.type] ?? db.type
  const dateStr   = new Date().toLocaleDateString(locale(), { day: 'numeric', month: 'long', year: 'numeric' })
  doc.text(`${typeLabel}  ·  ${rows.length} ${objectsWord(rows.length)}  ·  ${dateStr}`, M, 38)
  doc.setGState(new GState({ opacity: 1 }))

  // Address / орендодавець — без емодзі: у вбудованому Roboto гліфа «📍» немає,
  // тож він друкувався порожнечею, і рядок починався з видимого відступу.
  bandMeta.forEach((line, i) => {
    doc.setFontSize(7.5)
    doc.setTextColor(...tpl.onAccent)
    doc.setGState(new GState({ opacity: 0.62 }))
    doc.text(doc.splitTextToSize(line, W - M * 2)[0] as string, M, 47 + i * 7.5)
    doc.setGState(new GState({ opacity: 1 }))
  })
  return bandH
}

/** Чотири плитки статистики під шапкою. Повертає їхній верхній край. */
export function drawStats(c: PdfCtx, bandH: number): number {
  const { doc, rows, isFlatUtils, CARD, BORDER, TXSEC, ACC, STATUS_STYLE, W, M, money } = c
  const freeCount     = rows.filter(p => p.status === 'free').length
  const occupiedCount = rows.filter(p => p.status === 'occupied').length
  const saleCount     = rows.filter(p => p.status === 'for_sale').length
  // total (нормалізований до місяця) мінус utils, НЕ сире .rent — інакше
  // per_day-обʼєкт додав би сюди добову ставку, а не місячний еквівалент.
  const totalRent     = rows.reduce((s, p) => {
    const { total, utils } = calcRentUtils(p.area_useful, p.area_total, p.rent_rate, p.rent_type, p.utilities_rate, p.area_basis, isFlatUtils)
    return s + (total - utils)
  }, 0)

  const cardY = bandH + 12
  const cards: [string, string, [number,number,number]][] = [
    [tr('Вільно'),  String(freeCount),     STATUS_STYLE.free.fg],
    [tr('Зайнято'), String(occupiedCount), STATUS_STYLE.occupied.fg],
    [tr('Продаж'),  String(saleCount),     STATUS_STYLE.for_sale.fg],
    [tr('Оренда'),  money(totalRent), ACC],
  ]
  const cardW = (W - M * 2 - 9) / 4
  cards.forEach(([label, val, color], i) => {
    const cx = M + i * (cardW + 3)
    doc.setFillColor(...CARD)
    doc.roundedRect(cx, cardY, cardW, 18, 2, 2, 'F')
    doc.setDrawColor(...BORDER)
    doc.setLineWidth(0.3)
    doc.roundedRect(cx, cardY, cardW, 18, 2, 2, 'S')
    doc.setFont('Roboto', 'bold')
    doc.setFontSize(14)
    doc.setTextColor(...color)
    doc.text(val, cx + cardW / 2, cardY + 11, { align: 'center' })
    doc.setFont('Roboto', 'normal')
    doc.setFontSize(7)
    doc.setTextColor(...TXSEC)
    doc.text(label, cx + cardW / 2, cardY + 16, { align: 'center' })
  })
  return cardY
}

/** Зведена таблиця обʼєктів на першій сторінці. */
export function drawSummaryTable(c: PdfCtx, cardY: number): void {
  const { doc, rows, isFlatUtils, BG, CARD, BORDER, TXPRI, ACC, ACD, STATUS_STYLE, money, rateOf } = c
  // ── Summary table ─────────────────────────────────────────────────────
  const tableY = cardY + 24

  const tableRows = rows.map(p => {
    const { utils, total } = calcRentUtils(p.area_useful, p.area_total, p.rent_rate, p.rent_type, p.utilities_rate, p.area_basis, isFlatUtils)
    return [
      p.name,
      p.floor ?? '—',
      STATUS_LABELS()[p.status] ?? p.status,
      p.area_useful ? `${p.area_useful}` : '—',
      p.area_total  ? `${p.area_total}`  : '—',
      p.rent_rate   ? rateOf(p.rent_rate, p.rent_type) : '—',
      utils ? money(utils) : '—',
      // total — з calcRentUtils, УЖЕ нормалізований до місяця (per_day
      // множиться на 30 всередині) — рахувати rent+utils тут САМОСТІЙНО
      // означало б знову змішати добову ставку з місячними експлуатаційними.
      total ? money(total) : '—',
    ]
  })

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  ;(doc as unknown as any).autoTable({
    startY: tableY,
    head: [[tr('Назва'), tr('Пов.'), tr('Статус'), tr('Корисна'), tr('Розрах.'), tr('Ставка'), tr('Експл.'), tr('Разом/міс')]],
    body: tableRows,
    styles: {
      font: 'Roboto',
      fontSize: 8,
      cellPadding: 2.8,
      textColor: TXPRI,
      lineColor: BORDER,
      lineWidth: 0.2,
      fillColor: BG,
    },
    headStyles: {
      fillColor: ACD,
      textColor: [255, 255, 255],
      fontStyle: 'bold',
      fontSize: 7.5,
      halign: 'center',
    },
    alternateRowStyles: { fillColor: CARD },
    columnStyles: {
      0: { cellWidth: 40 },
      2: { halign: 'center' },
      3: { halign: 'right' },
      4: { halign: 'right' },
      5: { halign: 'right' },
      6: { halign: 'right' },
      7: { halign: 'right', fontStyle: 'bold' },
    },
    didParseCell: (data: {
      section: string; column: { index: number }; row: { index: number }
      cell: { styles: { fillColor: [number,number,number]; textColor: [number,number,number]; fontStyle: string } }
    }) => {
      if (data.section === 'body' && data.column.index === 2) {
        const s  = rows[data.row.index]?.status
        const st = STATUS_STYLE[s] ?? STATUS_STYLE.free
        data.cell.styles.fillColor = st.bg
        data.cell.styles.textColor = st.fg
        data.cell.styles.fontStyle = 'bold'
      }
      if (data.section === 'body' && data.column.index === 7) {
        data.cell.styles.textColor = ACC
      }
    },
  })
}

/** Сторінка одного обʼєкта. */
export function drawDetailPage(c: PdfCtx, p: Property, idx: number, shots: LoadedPhoto[]): void {
  const { doc, GState, db, rows, tpl, isFlatUtils, showContacts, ownerName, ownerPhone, ownerEmail, CARD, BORDER, TXPRI, TXSEC, TXMUT, isDark, ACC, ACD, STATUS_STYLE, W, H, M, money, rateOf, fillBg } = c
  doc.addPage()
  fillBg()

  const { utils, total } = calcRentUtils(p.area_useful, p.area_total, p.rent_rate, p.rent_type, p.utilities_rate, p.area_basis, isFlatUtils)
  const st    = STATUS_STYLE[p.status] ?? STATUS_STYLE.free

  // Slim top bar
  doc.setFillColor(...ACD)
  doc.rect(0, 0, W, 12, 'F')
  doc.setFont('Roboto', 'bold')
  doc.setFontSize(7.5)
  doc.setTextColor(255, 255, 255)
  doc.text('PROSTIR  ·  ' + db.name.toUpperCase(), M, 8)
  doc.setFont('Roboto', 'normal')
  doc.setTextColor(...tpl.onAccent)
  doc.setGState(new GState({ opacity: 0.7 }))
  doc.text(tr('Обʼєкт {0} з {1}', idx + 1, rows.length), W - M, 8, { align: 'right' })
  doc.setGState(new GState({ opacity: 1 }))

  let y = 20

  // ── Object title card ────────────────────────────────────────────────
  doc.setFillColor(...CARD)
  doc.roundedRect(M, y, W - M * 2, 22, 3, 3, 'F')
  doc.setDrawColor(...BORDER)
  doc.setLineWidth(0.3)
  doc.roundedRect(M, y, W - M * 2, 22, 3, 3, 'S')

  // Status pill
  doc.setFillColor(...st.bg)
  doc.roundedRect(M + 4, y + 6, 24, 10, 2, 2, 'F')
  doc.setFont('Roboto', 'bold')
  doc.setFontSize(7)
  doc.setTextColor(...st.fg)
  doc.text(STATUS_LABELS()[p.status] ?? p.status, M + 16, y + 12.5, { align: 'center' })

  // Object name
  doc.setFont('Roboto', 'bold')
  doc.setFontSize(14)
  doc.setTextColor(...TXPRI)
  const objNameLines = doc.splitTextToSize(p.name, W - M * 2 - 40)
  doc.text((objNameLines[0] as string), M + 32, y + 13)

  // Updated date
  doc.setFont('Roboto', 'normal')
  doc.setFontSize(7.5)
  doc.setTextColor(...TXMUT)
  // Без підпису дата нічого не означала (оновлено? створено? договір?), а
  // англійською `toLocaleDateString` давав «9/1/2025» — неоднозначно і в іншому
  // форматі, ніж дати договору нижче. Тепер той самий `formatLeaseDate`.
  doc.text(tr('Оновлено {0}', formatLeaseDate(p.updated_at)), W - M - 4, y + 8, { align: 'right' })

  y += 28

  // helper: draw a labelled field in a two-column grid
  // `suffix` малюється ПІСЛЯ значення приглушеним і тонким — саме тому це
  // не частина рядка значення: маркер бази розрахунку в тій самій жирній
  // подачі читався як друге значення поля, а не як позначка на першому.
  const drawField = (label: string, value: string, x: number, fy: number, w: number, suffix?: string): number => {
    doc.setFont('Roboto', 'normal')
    doc.setFontSize(7)
    doc.setTextColor(...TXMUT)
    doc.text(label.toUpperCase(), x, fy)
    doc.setFont('Roboto', 'bold')
    doc.setFontSize(9.5)
    doc.setTextColor(...TXPRI)
    const lines = doc.splitTextToSize(value || '—', w - 2)
    doc.text(lines.slice(0, 2) as string[], x, fy + 5.5)
    if (suffix && lines.length === 1) {
      // Ширину значення міряємо ПОКИ активний його власний шрифт:
      // `getTextWidth` рахує за поточним кеглем, тож замір після переходу на
      // 7pt дав би ширину чужого рядка й підпис поїхав би на значення.
      const vw = doc.getTextWidth(lines[0] as string)
      doc.setFont('Roboto', 'normal')
      doc.setFontSize(7)
      doc.setTextColor(...TXMUT)
      doc.text(suffix, x + vw + 5, fy + 5.5)
    }
    return fy + 5.5 + (lines.length > 1 ? 5 : 0)
  }

  // helper: section label with accent line
  const drawSection = (label: string, sy: number) => {
    doc.setFont('Roboto', 'bold')
    doc.setFontSize(7.5)
    doc.setTextColor(...ACC)
    doc.text(label, M, sy)
    doc.setDrawColor(...ACC)
    doc.setGState(new GState({ opacity: 0.35 }))
    doc.setLineWidth(0.3)
    doc.line(M + doc.getTextWidth(label) + 3, sy - 1, W - M, sy - 1)
    doc.setGState(new GState({ opacity: 1 }))
  }

  const CL = M           // left col x
  const CR = W / 2 + 2   // right col x
  const CW = W / 2 - M - 2
  // Ритм рядків. Було 3мм між парами, тобто підпис наступного поля стояв
  // упритул під значенням попереднього і читався як його продовження
  // («100 м²  /  ПОВЕРХ»). Секційний відступ мусить бути помітно більшим
  // за внутрішній, інакше межі секцій зникають.
  const ROW = 6.5
  const SEC = 9

  // ── ПЛОЩА І РОЗТАШУВАННЯ ──────────────────────────────────────────
  drawSection(tr('ПЛОЩА І РОЗТАШУВАННЯ'), y)
  y += 5
  // Позначка бази розрахунку — не декор: саме вона каже, на яку з двох площ
  // множиться ставка $/м². Без неї читач бачить дві площі й суму, і не може
  // звести їх між собою.
  // Маркер бази йде до ЗНАЧЕННЯ, а не в підпис: у підписі він читався як
  // друга назва поля («КОРИСНА ПЛОЩА  БАЗА РОЗРАХУНКУ») і плутав.
  const basis = p.area_basis ?? 'total'
  const areaVal = (v: number | null | undefined) => (v ? tr('{0} м²', v) : '—')
  const basisMark = (which: 'useful' | 'total') => (basis === which ? tr('база розрахунку') : undefined)
  const yL1 = drawField(tr('Корисна площа'), areaVal(p.area_useful), CL, y, CW, basisMark('useful'))
  const yR1 = drawField(tr('Розрахункова площа'), areaVal(p.area_total), CR, y, CW, basisMark('total'))
  y = Math.max(yL1, yR1) + ROW
  // Підпис уже каже «Поверх»: «5 поверх» повторював його, англійською виходило
  // «FLOOR · floor 5», а значення на кшталт «МП» давали «МП поверх».
  const yL2 = drawField(tr('Поверх'), p.floor || '—', CL, y, CW)
  const yR2 = p.address ? drawField(tr('Адреса'), p.address, CR, y, CW) : y
  y = Math.max(yL2, yR2)
  // Орендодавець — властивість ПРОСТОРУ, а не орендних відносин, тож рядок
  // стоїть тут, а не в секції «ОРЕНДАР»: у обʼєкта на продаж тієї секції
  // немає взагалі, а хто здає — питання, що лишається.
  const landlord = effectiveLandlord(p.landlord_name, db.landlord_name)
  if (landlord) y = drawField(tr('Орендодавець'), landlord, CL, y + ROW, CW)
  y += SEC

  // ── ОРЕНДАР І ДОГОВІР ─────────────────────────────────────────────
  // Обʼєкт із орендарем без ІМЕНІ орендаря — це half-документ: у застосунку
  // ця інформація на картці є, а в PDF її не було взагалі, як і дат
  // договору. Секція йде ПЕРЕД грошима, бо це перше, що питають.
  if (p.tenant_name || p.lease_start_date || p.lease_end_date) {
    drawSection(tr('ОРЕНДАР'), y)
    y += 5
    const leaseStr = p.lease_start_date || p.lease_end_date
      ? `${p.lease_start_date ? formatLeaseDate(p.lease_start_date) : '—'} – ${p.lease_end_date ? formatLeaseDate(p.lease_end_date) : '—'}`
      : '—'
    const yT1 = drawField(tr('Орендар'), p.tenant_name || '—', CL, y, CW)
    const yT2 = leaseStr === '—' ? y : drawField(tr('Договір'), leaseStr, CR, y, CW)
    y = Math.max(yT1, yT2) + SEC
  }

  // ── ПРОДАЖ ────────────────────────────────────────────────────────
  // Обʼєкт на продаж раніше діставав секцію «Оренда» з суцільними «—» і
  // великий блок «Разом на місяць: —», а ЦІНИ не показував ніде. Тобто
  // сторінка продажу була порожньою — найгірший випадок усього документа.
  if (p.status === 'for_sale' || p.sale_price) {
    drawSection(tr('ПРОДАЖ'), y)
    y += 5
    doc.setFillColor(...ACD)
    doc.setGState(new GState({ opacity: isDark ? 0.22 : 0.10 }))
    doc.roundedRect(M, y - 1, W - M * 2, 16, 3, 3, 'F')
    doc.setGState(new GState({ opacity: 1 }))
    doc.setFont('Roboto', 'normal')
    doc.setFontSize(8.5)
    doc.setTextColor(...TXSEC)
    doc.text(tr('Ціна продажу'), M + 5, y + 9)
    doc.setFont('Roboto', 'bold')
    doc.setFontSize(16)
    doc.setTextColor(...ACC)
    doc.text(p.sale_price ? money(p.sale_price) : '—', W - M - 4, y + 10, { align: 'right' })
    y += 22
  }

  // ── ОРЕНДА ────────────────────────────────────────────────────────
  // Тільки якщо є ЩО показати. Обʼєкт на продаж не має ані ставки, ані
  // експлуатаційних, тож раніше діставав секцію з чотирьох «—» і великий
  // блок «Разом на місяць: —» — половину сторінки порожнечі під цінником,
  // який щойно домалювали вище.
  const hasRent = !!(p.rent_rate || p.utilities_rate)
  if (hasRent) {
    drawSection(tr('ОРЕНДА'), y)
    y += 5
    const rentRateStr = p.rent_rate ? rateOf(p.rent_rate, p.rent_type) : '—'
    const yL3 = drawField(tr('Ставка оренди'),    rentRateStr,            CL, y, CW)
    // «на місяць» у підписі — для per_day сире `rent` лишається ДОБОВОЮ
    // ставкою (Ставка оренди рядком вище її й показує), тут потрібен
    // нормалізований еквівалент: total мінус utils.
    const monthlyRentOnly = total - utils
    const yR3 = drawField(tr('Оренда на місяць'), monthlyRentOnly ? money(monthlyRentOnly) : '—', CR, y, CW)
    y = Math.max(yL3, yR3)
    // Рядок експлуатаційних малюється, ЛИШЕ якщо в ньому є що читати. Обʼєкт
    // із фіксованою орендою без комуналки інакше діставав пару полів із двома
    // «—» — тобто підпис стверджував, що дані мали б бути, а їх нема.
    if (p.utilities_rate || utils) {
      y += ROW
      const yL4 = drawField(tr('Ставка експлуатаційних'),
        // Паркінг тримає експлуатаційні ПЛАСКОЮ сумою (`isFlat`), тож «/м²» там
        // брехав би про одиницю: $30 на місце читалось як $30 за метр.
        p.utilities_rate ? rateOf(p.utilities_rate, isFlatUtils ? 'fixed' : 'per_m2') : '—', CL, y, CW)
      const yR4 = drawField(tr('Експлуатаційні на місяць'), utils ? money(utils) : '—', CR, y, CW)
      y = Math.max(yL4, yR4)
  }
  y += 5

  // Підсумок — ЛИШЕ коли є що підсумовувати. Без експлуатаційних «Разом
  // (оренда + експлуатаційні)» повторював «Оренда на місяць» рядком вище тією
  // самою сумою, а підпис обіцяв доданок, якого немає (правило екрана обʼєкта:
  // кожна цифра один раз).
  if (utils) {
  doc.setFillColor(...ACD)
  doc.setGState(new GState({ opacity: 0.22 }))
  doc.roundedRect(M, y, W - M * 2, 16, 3, 3, 'F')
  doc.setGState(new GState({ opacity: 1 }))
  doc.setDrawColor(...ACC)
  doc.setGState(new GState({ opacity: 0.4 }))
  doc.setLineWidth(0.3)
  doc.roundedRect(M, y, W - M * 2, 16, 3, 3, 'S')
  doc.setGState(new GState({ opacity: 1 }))

  doc.setFont('Roboto', 'normal')
  doc.setFontSize(8.5)
  doc.setTextColor(...TXSEC)
  doc.text(tr('Разом на місяць (оренда + експлуатаційні)'), M + 5, y + 10)
  doc.setFont('Roboto', 'bold')
  doc.setFontSize(16)
  doc.setTextColor(...ACC)
  doc.text(total ? money(total) : '—', W - M - 4, y + 11, { align: 'right' })
  y += 22
  } else {
    // Без підсумку відступ до наступної секції дає не блок, а звичайний SEC —
    // інакше «ПАРКІНГ» прилипав до рядка оренди.
    y += SEC - 5
  }
  }

  // ── ПАРКІНГ ───────────────────────────────────────────────────────
  drawSection(tr('ПАРКІНГ'), y)
  y += 5
  // «Так/Ні», як у таблицях експорту: «Так/Немає» англійською ставало «Yes/None».
  const yL5 = drawField(tr('Наявність'),      p.has_parking ? tr('Так') : tr('Ні'), CL, y, CW)
  const yR5 = p.has_parking
    ? drawField(tr('Кількість місць'), String(p.parking_spaces || 0),    CR, y, CW)
    : y
  y = Math.max(yL5, yR5) + SEC

  // ── ЕКСПЛУАТАЦІЙНІ ПОСЛУГИ ────────────────────────────────────────
  // Список послуг є на картці обʼєкта в застосунку, але в документ не
  // потрапляв — а це саме те, про що питає орендар («світло є? газ є?»).
  const utilList = (p.utilities ?? [])
    .map((uid) => UTILITY_META().find((m) => m.id === uid)?.label)
    .filter((l): l is string => !!l)
  if (utilList.length > 0) {
    drawSection(tr('ЕКСПЛУАТАЦІЙНІ ПОСЛУГИ'), y)
    y += 5
    let px = M
    doc.setFont('Roboto', 'normal')
    doc.setFontSize(8)
    for (const label of utilList) {
      const wLbl = doc.getTextWidth(label) + 8
      if (px + wLbl > W - M) { px = M; y += 8 }
      doc.setFillColor(...CARD)
      doc.roundedRect(px, y - 4, wLbl, 7, 2, 2, 'F')
      doc.setDrawColor(...BORDER)
      doc.setLineWidth(0.2)
      doc.roundedRect(px, y - 4, wLbl, 7, 2, 2, 'S')
      doc.setTextColor(...TXSEC)
      doc.text(label, px + 4, y + 0.8)
      px += wLbl + 3
    }
    y += 10
  }

  // ── ОПИС ──────────────────────────────────────────────────────────
  if (p.description) {
    drawSection(tr('ОПИС'), y)
    y += 5
    doc.setFont('Roboto', 'normal')
    doc.setFontSize(9)
    doc.setTextColor(...TXSEC)
    const descLines = doc.splitTextToSize(p.description, W - M * 2)
    doc.text(descLines.slice(0, 10) as string[], M, y)
    y += descLines.slice(0, 10).length * 5 + 6
  }

  // ── ФОТО ──────────────────────────────────────────────────────────
  // Фото тягнулись із БД разом з обʼєктом і мовчки викидались — документ
  // про нерухомість без жодного знімка. Головне велике + до трьох у смужці:
  // більше на А4 під рештою секцій просто не лишається місця.
  if (shots.length > 0) {
    drawSection(tr('ФОТО'), y)
    y += 5
    const gap = 3
    const fullW = W - M * 2
    const rest = shots.slice(1, 4)
    // Місце під контакти й колонтитул лишається за ними — інакше фото
    // налазить на підпис власника внизу сторінки.
    const room = H - 30 - y

    // Блок фото МАСШТАБУЄТЬСЯ під залишок сторінки, а не зникає по частинах.
    // Жорсткі висоти давали найгірший з можливих результатів: на щільній
    // сторінці смужка не влазила на кілька міліметрів і мовчки не малювалась
    // узагалі — тобто обʼєкт із трьома фото показував одне, і причину цього
    // не було видно ніде. Пропорції беруться з попереднього кропу, тож
    // однаковий множник на ширину й висоту їх зберігає.
    const wantH = fullW / HERO_ASPECT
      + (rest.length > 0 ? gap + (fullW - gap * 2) / 3 / THUMB_ASPECT : 0)
    const k = Math.min(1, room / wantH)

    // Нижче 0.55 знімок перестає щось показувати — краще чесно не малювати
    // блок, ніж лишити смужку висотою в рядок тексту.
    if (k >= 0.55) {
      const heroW = fullW * k
      const heroH = heroW / HERO_ASPECT
      // Зменшений блок ЦЕНТРУЄТЬСЯ: притиснутий до лівого поля, він читався
      // не як менше фото, а як зʼїхала верстка — решта сторінки йде від
      // краю до краю, і вужчий блок при лівому вирівнюванні лишає вирву
      // саме праворуч, куди око йде за наступним рядком.
      const hx = M + (fullW - heroW) / 2
      doc.addImage(shots[0].hero, shots[0].fmt, hx, y, heroW, heroH)
      doc.setDrawColor(...BORDER)
      doc.setLineWidth(0.3)
      doc.roundedRect(hx, y, heroW, heroH, 3, 3, 'S')
      y += heroH + gap

      if (rest.length > 0) {
        // Смужка ЗАВЖДИ на три колонки, скільки б фото не було: при діленні
        // на фактичну кількість одна мініатюра розтягувалась на всю ширину
        // і ставала вищою за головне фото.
        const tw = (heroW - gap * 2) / 3
        const th = tw / THUMB_ASPECT
        rest.forEach((sh, i) => {
          const x = hx + i * (tw + gap)
          doc.addImage(sh.thumb, sh.fmt, x, y, tw, th)
          doc.setDrawColor(...BORDER)
          doc.setLineWidth(0.3)
          doc.roundedRect(x, y, tw, th, 2, 2, 'S')
        })
        y += th + 4
      }
    }
  }

  // ── Contacts ──────────────────────────────────────────────────────
  if (showContacts && (ownerPhone || ownerEmail)) {
    const fY = Math.max(y + 4, H - 26)
    doc.setDrawColor(...BORDER)
    doc.setLineWidth(0.3)
    doc.line(M, fY, W - M, fY)
    doc.setFont('Roboto', 'bold')
    doc.setFontSize(7.5)
    doc.setTextColor(...ACC)
    doc.text(tr('Контакти власника:'), M, fY + 7)
    doc.setFont('Roboto', 'normal')
    doc.setTextColor(...TXSEC)
    const parts = [ownerName, ownerPhone, ownerEmail].filter(Boolean)
    doc.text(parts.join('  ·  '), M + 42, fY + 7)
  }
}

/** Нумерація сторінок і підпис — ПІСЛЯ того, як відома їх кількість. */
export function drawPageNumbers(c: PdfCtx): void {
  const { doc, TXMUT, W, H, M } = c
  const pageCount = doc.getNumberOfPages()
  for (let i = 1; i <= pageCount; i++) {
    doc.setPage(i)
    doc.setFont('Roboto', 'normal')
    doc.setFontSize(7)
    doc.setTextColor(...TXMUT)
    doc.text(`${i} / ${pageCount}`, W - M, H - 5, { align: 'right' })
    doc.text('prostir', M, H - 5)
  }
}

/**
 * Малює весь документ у вже створений `doc` (шрифти зареєстровані). Без DOM,
 * мережі й `Blob`: на вході — готові фото (`shots[i]` для `rows[i]`), на виході —
 * заповнений `doc`.
 */
export function renderPdf(doc: JsPdf, GState: GStateCtor, o: PdfOptions, shots: LoadedPhoto[][]): PdfCtx {
  const c = makeContext(doc, GState, o)
  const bandH = drawCover(c)
  const cardY = drawStats(c, bandH)
  drawSummaryTable(c, cardY)
  c.rows.forEach((p, idx) => drawDetailPage(c, p, idx, shots[idx] ?? []))
  drawPageNumbers(c)
  return c
}

export async function generatePDF(o: PdfOptions): Promise<void> {
  const { jsPDF, GState } = await import('jspdf')
  const { applyPlugin } = await import('jspdf-autotable')
  applyPlugin(jsPDF)

  const rows = exportRows(o.properties, o.onlyFree)
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' })

  const [regBuf, boldBuf] = await fetchFonts()
  registerFonts(doc, regBuf, boldBuf)

  // Фото тягнуться ПАРАЛЕЛЬНО для всіх обʼєктів, а не по одному на сторінку:
  // послідовно 30 обʼєктів × 4 фото = 120 запитів у чергу, тобто десятки
  // секунд очікування з нерухомою кнопкою.
  const shotsByProperty = await Promise.all(
    // Порядок фото в документі мусить збігатись із застосунком і з /v:
    // вбудоване відношення приходить несортованим, тож перше фото — довільне.
    rows.map((p) => loadPhotos((withSortedPhotos(p).photos ?? []).map((ph) => ph.storage_path)))
  )

  renderPdf(doc, GState, o, shotsByProperty)

  // ── Save: use Web Share API on mobile, fallback to download ───────────────
  const fileName = safeFileName(o.db.name, 'pdf')
  const blob = new Blob([doc.output('arraybuffer')], { type: 'application/pdf' })
  await shareFile(blob, fileName, 'application/pdf')
}
