import type { Database, Property, PropertyPhoto } from '@/types'

/**
 * Фікстури експорту — спільні для `export-table`, `export-xlsx`, `export-csv`
 * і `export-pdf`. Дати ФІКСОВАНІ рядками: `new Date()` у фікстурі зробив би
 * очікувані значення залежними від дня прогону.
 */
export const NOW = '2025-09-01T09:00:00.000Z'
export const DB_ID = '10000000-0000-0000-0000-000000000001'
export const OWNER_ID = '30000000-0000-0000-0000-000000000001'

export const makeDb = (over: Partial<Database> = {}): Database => ({
  id: DB_ID, owner_id: OWNER_ID, name: 'БЦ Рубін', address: 'вул. Хрещатик, 1, Київ',
  type: 'business_center', color: 'pink', created_at: NOW, updated_at: NOW,
  ...over,
})

export const propId = (n: number) => `20000000-0000-0000-0000-${String(n).padStart(12, '0')}`

export const makePhoto = (n: number, i: number, sortOrder = i): PropertyPhoto => ({
  id: `ph-${n}-${i}`, property_id: propId(n), storage_path: `${propId(n)}/${i}.jpg`,
  sort_order: sortOrder, created_at: NOW,
})

export const makeProp = (n: number, over: Partial<Property> = {}): Property => ({
  id: propId(n), db_id: DB_ID, owner_id: OWNER_ID, name: `Офіс ${n}`,
  status: 'free', rent_type: 'per_m2', has_parking: false, parking_spaces: 0,
  created_at: NOW, updated_at: NOW,
  ...over,
})

/**
 * Три обʼєкти, що разом задіюють усі грошові гілки:
 *  • №1 зайнятий, $/м² за БАЗОЮ «корисна» (100 м² × 18 = 1 800, а НЕ 18 і не 2 160);
 *  • №2 вільний, фіксована ставка без площі й без експлуатаційних;
 *  • №3 на продаж — без орендних цифр, лише ціна.
 */
export const makeProps = (): Property[] => [
  makeProp(1, {
    name: 'Офіс 101, 5 поверх', floor: '5', status: 'occupied',
    area_useful: 100, area_total: 120, area_basis: 'useful',
    rent_rate: 18, utilities_rate: 2.5,
    has_parking: true, parking_spaces: 3,
    utilities: ['electricity', 'water'],
    description: 'Світлий кутовий офіс',
    address: 'вул. Хрещатик, 1, 5 поверх',
    tenant_name: 'ТОВ «Ромашка»',
    lease_start_date: '2025-01-01', lease_end_date: '2026-06-30',
    photos: [makePhoto(1, 0)],
  }),
  makeProp(2, {
    name: 'Приміщення 2', floor: '1', status: 'free',
    area_useful: 45, area_total: 52, area_basis: 'total',
    rent_type: 'fixed', rent_rate: 25000,
    photos: [makePhoto(2, 0), makePhoto(2, 1)],
  }),
  makeProp(3, {
    name: 'Склад 3', status: 'for_sale',
    area_useful: 300, area_total: 320, sale_price: 450000,
    photos: [],
  }),
]
