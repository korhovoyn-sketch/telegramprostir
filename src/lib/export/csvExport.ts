import { safeFileName } from '@/lib/utils'
import type { Property, Database } from '@/types'
import { shareFile, CSV_MIME } from './share'
import { buildCsvText } from './table'

export async function generateCsv(
  db: Database,
  properties: Property[],
  onlyFree: boolean,
  cur: string,
) {
  const text = buildCsvText(db, properties, onlyFree, cur)
  await shareFile(new Blob([text], { type: CSV_MIME }), safeFileName(db.name, 'csv'), CSV_MIME)
}
