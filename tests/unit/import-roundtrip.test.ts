import { describe, it, expect, afterEach } from 'vitest'
import { loadLang } from '@/lib/i18n'
import { tableColumns, propertyRow } from '@/lib/export/table'
import { autoMap, BASIS_ALIAS, STATUS_ALIAS, parseUtilities } from '@/screens/ImportObjectsScreen'
import { STATUS_LABELS } from '@/lib/utils'
import { makeDb, makeProp } from './helpers/exportFixtures'

/**
 * КРУГОВИЙ РЕЙС ЕКСПОРТ → ІМПОРТ, ОБИДВІ МОВИ.
 *
 * Заголовки експорту — контракт з імпортом (`ImportObjectsScreen.FIELDS[].aliases`).
 * Контракт тримав лише список заголовків (`export-table`), але не те, що імпорт їх
 * РОЗПІЗНАЄ. Так англійська «Rentable area (m²)» не зіставлялась ні з чим: словник
 * перейшов з «billable» на «rentable», а аліаси лишились старі — розрахункова
 * площа з англійського файлу тихо пропадала. А колонку зі списком послуг імпорт
 * ігнорував узагалі (`utilities: null`) в обох мовах.
 */
afterEach(async () => { await loadLang('uk') })

const EXPECTED: Record<string, string | null> = {
  name: 'name', floor: 'floor', status: 'status', tenant: 'tenant_name', landlord: 'landlord_name',
  leaseFrom: 'lease_start_date', leaseTo: 'lease_end_date', areaUseful: 'area_useful', areaTotal: 'area_total',
  areaBasis: 'area_basis', rentRate: 'rent_rate', rentType: 'rent_type', utilsRate: 'utilities_rate',
  salePrice: 'sale_price', parkingSpaces: 'parking_spaces', address: 'address', description: 'description',
  utilities: 'utilities',
  // Пораховане або службове — зіставляти нема з чим, і НЕ можна: «Разом на місяць»
  // як ставка оренди помножила б суму на площу.
  n: null, rentMonth: null, utilsMonth: null, totalMonth: null, parking: null, photos: null, created: null,
}

for (const lang of ['uk', 'en'] as const) {
  describe(`імпорт розпізнає власний експорт (${lang})`, () => {
    it('кожна колонка експорту зіставляється зі своїм полем, і лише з ним', async () => {
      await loadLang(lang)
      const cols = tableColumns('$')
      const mapped = autoMap(cols.map((c) => c.header))
      const got = Object.fromEntries(cols.map((c, i) => [c.id, mapped[i]]))
      // Антивакуум: нова колонка без рішення тут мусить валити тест.
      expect(Object.keys(got).sort()).toEqual(Object.keys(EXPECTED).sort())
      expect(got).toEqual(EXPECTED)
    })

    it('значення статусу, бази розрахунку й послуг читаються назад', async () => {
      await loadLang(lang)
      for (const [status, label] of Object.entries(STATUS_LABELS())) {
        expect(STATUS_ALIAS[label.toLowerCase()], `статус «${label}»`).toBe(status)
      }
      const cols = tableColumns('$')
      const db = makeDb()
      const at = (id: string, p: ReturnType<typeof makeProp>) => {
        const row = propertyRow(cols, p, 0, db)
        return String(row[cols.findIndex((c) => c.id === id)] ?? '')
      }
      const useful = makeProp(1, { area_basis: 'useful', utilities: ['electricity', 'water', 'heating', 'gas', 'backup'] })
      const total = makeProp(2, { area_basis: 'total' })
      expect(BASIS_ALIAS[at('areaBasis', useful).toLowerCase()]).toBe('useful')
      expect(BASIS_ALIAS[at('areaBasis', total).toLowerCase()]).toBe('total')
      expect(parseUtilities(at('utilities', useful))).toEqual(['electricity', 'water', 'heating', 'gas', 'backup'])
    })
  })
}
