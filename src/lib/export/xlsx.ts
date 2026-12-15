import { tr } from '@/lib/i18n'
import { safeFileName } from '@/lib/utils'
import type { Property, Database } from '@/types'
import { shareFile, XLSX_MIME } from './share'
import { exportRows, objectsSheetData, summarySheetData } from './table'

type XlsxModule = typeof import('xlsx')

/**
 * Книга XLSX з двох аркушів. SheetJS приходить ПАРАМЕТРОМ: у застосунку він
 * вантажиться динамічно в момент натискання (136 кБ gz не мають бути на
 * критичному шляху — це тримає `critical-path.spec.ts`), а тест передає свій.
 */
export function buildWorkbook(
  XLSX: XlsxModule,
  db: Database,
  properties: Property[],
  onlyFree: boolean,
  cur: string,
) {
  const rows = exportRows(properties, onlyFree)
  const { sheetData, columns, headerRowIndex, dataStart, dataEnd } = objectsSheetData(db, rows, cur)

  const ws = XLSX.utils.aoa_to_sheet(sheetData)

  /**
   * Клікабельне посилання — ЛИШЕ коли знімок один.
   *
   * Комірка може нести рівно одне гіперпосилання, а обʼєкт — кілька фото. Клік
   * по комірці з трьома URL, що мовчки відкриває перший, — це та сама фальшива
   * афорданс, через яку в цьому проєкті рядок дій став `<button>`, а не `<div>`:
   * контрол обіцяє одне, робить інше. Тому лінк ставиться там, де він
   * однозначний, а список лишається текстом, який копіюється.
   */
  const photoCol = columns.findIndex((c) => c.id === 'photos')
  if (photoCol >= 0) {
    for (let r = dataStart; r <= dataEnd; r++) {
      const addr = XLSX.utils.encode_cell({ r: r - 1, c: photoCol })
      const cell = ws[addr] as { v?: unknown; l?: { Target: string } } | undefined
      const val = typeof cell?.v === 'string' ? cell.v : ''
      if (val && !val.includes(' ')) cell!.l = { Target: val }
    }
  }

  // Ширини — з запису колонки, а не за текстом заголовка: заголовок перекладається.
  ws['!cols'] = columns.map((c) => ({ wch: c.width }))

  // Freeze header row so columns stay visible while scrolling
  ws['!freeze'] = { xSplit: 0, ySplit: headerRowIndex, topLeftCell: `A${headerRowIndex + 1}` }

  // Sheet 2 — summary by status
  const wsSummary = XLSX.utils.aoa_to_sheet(summarySheetData(db, properties, cur))
  wsSummary['!cols'] = [{ wch: 14 }, { wch: 12 }, { wch: 22 }, { wch: 24 }, { wch: 22 }]

  const wb = XLSX.utils.book_new()
  XLSX.utils.book_append_sheet(wb, ws, tr('Обʼєкти'))
  XLSX.utils.book_append_sheet(wb, wsSummary, tr('Зведена'))
  return wb
}

export async function generateExcel(
  db: Database,
  properties: Property[],
  onlyFree: boolean,
  cur: string,
) {
  const XLSX = await import('xlsx')
  const wb = buildWorkbook(XLSX, db, properties, onlyFree, cur)

  // НЕ `XLSX.writeFile()`: він усередині клацає `<a download>`, а webview
  // Telegram цей атрибут ігнорує — замість збереження відкривався blob-URL, і
  // користувач бачив ZIP-нутрощі .xlsx сирим текстом. Той самий шлях, що в PDF.
  const out = XLSX.write(wb, { bookType: 'xlsx', type: 'array' }) as ArrayBuffer
  await shareFile(new Blob([out], { type: XLSX_MIME }), safeFileName(db.name, 'xlsx'), XLSX_MIME)
}
