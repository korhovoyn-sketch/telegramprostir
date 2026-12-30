'use client'

import { useEffect, useMemo, useRef, useState } from 'react'
import { useAppSlice } from '@/store/appStore'
import { useFileDrop } from '@/hooks/useFileDrop'
import { useProperties, nextSortBase } from '@/hooks/useProperties'
import { offlineGuard } from '@/lib/offline'
import { hapticSelection, hapticNotify } from '@/lib/telegram'
import Header from '@/components/ui/Header'
import { parseCsv } from '@/lib/csv'
import { supabase } from '@/lib/supabase'
import { sanitizeDecimal, objectsWord, hasArea, STATUS_LABELS } from '@/lib/utils'
import { IconFile, IconCheck, IconBan, IconLayoutGrid } from '@/components/Icons'
import type { Property, PropertyStatus } from '@/types'
import { tr } from '@/lib/i18n'
import { useLeaveGuard } from '@/lib/leaveGuard'

/**
 * Рівно те, що приймає `createProperties`. Тип названий, а не приліплений
 * подвійним кастом `as unknown as`: каст вимикав перевірку саме на межі
 * «клієнт → БД», тобто там, де вона єдина, що ловить хибну назву колонки.
 */
type NewProperty = Omit<Property, 'id' | 'owner_id' | 'created_at' | 'updated_at' | 'photos'>

/**
 * ІМПОРТ ОБʼЄКТІВ ІЗ CSV.
 *
 * Експорт у застосунку був завжди, зворотного шляху не було — власник із 40
 * офісами в таблиці мусив вводити їх руками, і саме це найдорожче в онбордингу.
 *
 * Формат — CSV, а не XLSX, і це не спрощення: `XLSX.read` не викликається в
 * проєкті НАВМИСНО (див. `src/lib/csv.ts` і `dependency-surface.test.ts`).
 *
 * Заголовки збігаються з експортними, тож файл, вивантажений із застосунку,
 * заходить назад без ручного зіставлення.
 */

type Field =
  | 'name' | 'floor' | 'status' | 'tenant_name' | 'landlord_name'
  | 'area_useful' | 'area_total' | 'area_basis' | 'rent_rate' | 'rent_type'
  | 'utilities_rate' | 'sale_price' | 'address' | 'description' | 'utilities'
  | 'lease_start_date' | 'lease_end_date' | 'parking_spaces'
// Межі імпорту — той самий клас дисципліни, що MAX_PHOTOS=20 і MAX_FILES=10.
const MAX_ROWS = 500
const MAX_FILE_MB = 5

/**
 * Межі довжини — з КОЛОНОК `properties` (VARCHAR у 014/064). Рядок файлу, що
 * їх перевищує, ВІДСІЮЄТЬСЯ з поясненням, а не обрізається: обрізаний орендар
 * чи опис — тиха втрата даних, а задовга клітинка, пропущена до БД, валила
 * УВЕСЬ пакет одним 400 («Спробуйте ще раз»), не кажучи, який рядок винен.
 */
const MAX_LEN: Partial<Record<Field, number>> = {
  name: 200, floor: 32, tenant_name: 200, landlord_name: 200, description: 4000,
}


const FIELDS = (): { id: Field; label: string; aliases: string[] }[] => ([
  { id: 'name',           label: tr('Назва'),                 aliases: ['назва', 'name', 'обʼєкт', 'обєкт', 'объект', 'номер місця'] },
  { id: 'floor',          label: tr('Поверх'),                aliases: ['поверх', 'floor', 'рівень'] },
  { id: 'status',         label: tr('Статус'),                aliases: ['статус', 'status'] },
  { id: 'tenant_name',    label: tr('Орендар'),               aliases: ['орендар', 'tenant', 'арендатор'] },
  { id: 'landlord_name',  label: tr('Орендодавець'),          aliases: ['орендодавець', 'landlord'] },
  { id: 'area_useful',    label: tr('Площа корисна'),         aliases: ['площа корисна (м²)', 'площа корисна', 'корисна площа', 'корисна', 'usable area (m²)', 'usable area', 'usable'] },
  { id: 'area_total',     label: tr('Площа розрахункова'),    aliases: ['площа розрахункова (м²)', 'площа розрахункова', 'розрахункова площа', 'загальна площа', 'розрахункова', 'rentable area (m²)', 'rentable area', 'rentable', 'billable area (m²)', 'billable area', 'billable'] },
  { id: 'area_basis',     label: tr('База розрахунку'),       aliases: ['база розрахунку', 'база', 'calculation basis', 'basis'] },
  { id: 'rent_rate',      label: tr('Ставка оренди'),         aliases: ['ставка оренди', 'ставка', 'оренда', 'rent rate', 'rent'] },
  { id: 'rent_type',      label: tr('Тип ставки'),            aliases: ['тип ставки', 'тип оренди', 'rate type'] },
  { id: 'utilities_rate', label: tr('Ставка експлуатаційних'), aliases: ['ставка експлуатаційних', 'експлуатаційні', 'комунальні', 'service charge rate', 'service charges'] },
  { id: 'sale_price',     label: tr('Ціна продажу'),          aliases: ['ціна продажу', 'ціна', 'sale price'] },
  { id: 'lease_start_date', label: tr('Договір з'),           aliases: ['договір з', 'початок договору', 'lease from'] },
  { id: 'lease_end_date',   label: tr('Договір до'),          aliases: ['договір до', 'кінець договору', 'lease until'] },
  { id: 'parking_spaces', label: tr('Місць паркінгу'),        aliases: ['місць паркінгу', 'паркомісць', 'parking spaces', 'spaces'] },
  { id: 'address',        label: tr('Адреса'),                aliases: ['адреса', 'address'] },
  { id: 'description',    label: tr('Опис'),                  aliases: ['опис', 'description', 'примітка'] },
  // Список послуг. «service charges» — заголовок цієї колонки в англійських
  // експортах ДО перейменування на «Utilities»: ставка експлуатаційних стоїть у
  // файлі раніше («Service charge rate») і забирає свій аліас першою.
  { id: 'utilities',      label: tr('Експлуатаційні послуги'), aliases: ['експлуатаційні послуги', 'послуги', 'utilities', 'service charges'] },
])

/**
 * База розрахунку і тип ставки — ГРОШОВІ поля, і саме тому вони тут, а не
 * хардкодом.
 *
 * Перша редакція форсила `area_basis:'total'` і `rent_type:'per_m2'`, тобто:
 *   • обʼєкт із базою «корисна» повертався з ІНШОЮ сумою на всіх поверхнях
 *     (той самий клас, що вже дав $1 800 на екрані проти $2 160 у PDF);
 *   • ПАРКІНГ із пласкою ставкою ставав $/м² — 15 м² × 30 = $450 замість $30.
 *
 * Значення розпізнаються рівно ті, які пише `propertyRow` (`lib/export/table.ts`).
 */
export const BASIS_ALIAS: Record<string, 'useful' | 'total'> = {
  'корисна': 'useful', 'useful': 'useful', 'usable': 'useful',
  'розрахункова': 'total', 'загальна': 'total', 'total': 'total', 'billable': 'total',
  // Те, що пише англійський експорт ЗАРАЗ (словник перейшов з «billable» на
  // «rentable», а аліаси лишились старі — базу рятував лише фолбек `?? 'total'`).
  'rentable': 'total',
}

/**
 * Підпис послуги → id. Експорт пише ПІДПИСИ мовою інтерфейсу, тож файл з
 * англійського застосунку несе «Water supply», з українського —
 * «Водопостачання». Доти колонку імпорт ігнорував (`utilities: null`), тобто
 * круговий рейс мовчки стирав список послуг кожного обʼєкта.
 */
const UTILITY_ALIAS: Record<string, string> = {
  'електропостачання': 'electricity', 'electricity': 'electricity',
  'водопостачання': 'water', 'water supply': 'water', 'water': 'water',
  'теплопостачання': 'heating', 'heating': 'heating',
  'газопостачання': 'gas', 'gas supply': 'gas', 'gas': 'gas',
  'резервне живлення': 'backup', 'backup power': 'backup', 'backup': 'backup',
}
export const parseUtilities = (v: string): string[] | null => {
  const ids = [...new Set(v.split(/[,;]/).map((x) => UTILITY_ALIAS[x.trim().toLowerCase()]).filter(Boolean))]
  return ids.length ? ids : null
}

function parseRentType(raw: string, dbType?: string): 'per_m2' | 'fixed' | 'per_day' {
  const v = raw.toLowerCase()
  if (v.includes('добу') || v.includes('day')) return 'per_day'
  if (v.includes('фіксован') || v.includes('fixed') || v.includes('сума')) return 'fixed'
  // 'm²' з ЛАТИНСЬКОЮ m — саме так пише англійський експорт ($/m²/mo). Без
  // цього рядка гілка трималась на фолбеку, а для паркінга фолбек — 'fixed',
  // тобто ставка за метр перетворилась би на пласку суму.
  if (v.includes('м²') || v.includes('m²') || v.includes('m2') || v.includes('per_m2')) return 'per_m2'
  // Порожня колонка: паркінг НЕ отримує $/м² за замовчуванням — там ставка
  // пласка, і мовчазний per_m2 помножив би її на площу місця.
  return dbType === 'parking' ? 'fixed' : 'per_m2'
}

export const STATUS_ALIAS: Record<string, PropertyStatus> = {
  'вільно': 'free', 'вільний': 'free', 'free': 'free', 'вакантно': 'free',
  'зайнято': 'occupied', 'зайнятий': 'occupied', 'occupied': 'occupied', 'орендовано': 'occupied',
  'продаж': 'for_sale', 'на продаж': 'for_sale', 'for_sale': 'for_sale', 'продається': 'for_sale',
  // Англійські ПІДПИСИ, які пише власний експорт у en-режимі. Службові
  // значення ('free', 'for_sale') тут уже були — але у файлі стоїть саме
  // підпис, тож без цих трьох рядків «For sale» падало у фолбек `?? 'free'`
  // і статус обʼєкта мовчки змінювався на протилежний за змістом.
  'vacant': 'free', 'for sale': 'for_sale', 'let': 'occupied',
}

/**
 * Заголовок → поле. Порівняння без регістру й зайвих пробілів, ДВА проходи.
 *
 * Другий прохід знімає хвостову дужку — і це не «про всяк випадок». Грошові
 * заголовки експорту параметризовані валютою (`Ціна продажу ($)`), тож
 * точного збігу з аліасом `ціна продажу` не було НІ ДЛЯ ОДНІЄЇ з трьох валют:
 * ціна продажу не зіставлялась автоматично взагалі, хоч уся суть однакових
 * заголовків саме в цьому. Площі свій `(м²)`-варіант в аліасах мали, гроші —
 * ні, тобто список аліасів уже був способом, який не масштабується.
 *
 * Порядок проходів принциповий: точний збіг лишається головним, а послаблення
 * застосовується ЛИШЕ до колонок, які інакше пропали б. Тому «Оренда на
 * місяць ($)» і «Разом на місяць ($)» так і лишаються незіставленими — вони
 * ПОРАХОВАНІ, і зіставляти їх нема з чим.
 */
export function autoMap(headers: string[]): (Field | null)[] {
  const norm = (v: string) => v.toLowerCase().replace(/\s+/g, ' ').trim()
  const bare = (v: string) => norm(v.replace(/\s*\([^()]*\)\s*$/, ''))
  const used = new Set<Field>()
  const out: (Field | null)[] = headers.map(() => null)

  const pass = (key: (h: string) => string) => {
    headers.forEach((h, i) => {
      if (out[i]) return
      const n = key(h)
      const hit = FIELDS().find((f) => !used.has(f.id) && f.aliases.some((a) => norm(a) === n))
      if (hit) { used.add(hit.id); out[i] = hit.id }
    })
  }
  pass(norm)
  pass(bare)
  return out
}

/**
 * Дата з експорту — `formatLeaseDate`, тобто «ДД.ММ.РРРР». ISO теж приймаємо:
 * таблицю могли заповнити руками або віддати з іншої системи.
 */
const parseDate = (v: string): string | null => {
  if (!v) return null
  const dot = v.match(/^(\d{2})\.(\d{2})\.(\d{4})$/)
  if (dot) return `${dot[3]}-${dot[2]}-${dot[1]}`
  return /^\d{4}-\d{2}-\d{2}$/.test(v) ? v : null
}

const num = (v: string | undefined): number | null => {
  if (!v) return null
  const clean = sanitizeDecimal(v.replace(/\s/g, ''))
  const n = parseFloat(clean)
  return Number.isFinite(n) ? n : null
}

export default function ImportObjectsScreen() {
  const { screenParams, databases, showToast } = useAppSlice('screenParams', 'databases', 'showToast')
  const dbId = screenParams.dbId as string
  const db = databases.find((d) => d.id === dbId)

  // Тип бази тут ГРОШОВИЙ: від нього залежить, чи стане порожня «Тип ставки»
  // пласкою сумою (паркінг) чи $/м². `databases` наповнює лише
  // `DatabaseListScreen`, тож на холодному вході стор може бути порожній — той
  // самий промах, що вже давав паркінгу ставку × площу на `PropertyDetailScreen`.
  // Тягнемо один рядок за id; RLS сама вирішує видимість.
  const [fetchedType, setFetchedType] = useState<string | null>(null)
  useEffect(() => {
    if (!dbId || db) return
    let stale = false
    supabase.from('databases').select('id,type').eq('id', dbId).maybeSingle()
      .then(({ data }) => { if (!stale && data) setFetchedType((data as { type: string }).type) })
    return () => { stale = true }
  }, [dbId, db])
  const dbType = db?.type ?? fetchedType ?? undefined
  const { properties, createProperties, loadProperties, loading } = useProperties(dbId)

  // Без цього список наявних імен ПОРОЖНІЙ, і перевірка дублікатів мовчки не
  // робить нічого: екран відкривається окремим маршрутом, тобто стор від
  // `db-objects` тут не гарантований (холодний вхід, повернення назад).
  // Знайдено гардом, не оглядом: обидва рядки заходили як нові.
  useEffect(() => { void loadProperties() }, [loadProperties])

  const fileRef = useRef<HTMLInputElement>(null)
  const [rows, setRows] = useState<string[][] | null>(null)
  const [mapping, setMapping] = useState<(Field | null)[]>([])
  const [fileName, setFileName] = useState('')
  // Обраний файл і зіставлені колонки, ще не імпортовані, — це робота, яку «Назад» губив мовчки.
  useLeaveGuard({ fileName, mapping })

  const headers = rows?.[0] ?? []
  const body = useMemo(() => rows?.slice(1) ?? [], [rows])
  const nameCol = mapping.indexOf('name')

  // Зайняті імена пропускаються, а не перезаписують: імпорт — це ДОДАВАННЯ, і
  // мовчазне затирання наявного обʼєкта було б найдорожчою з можливих
  // інтерпретацій «імпортувати».
  const existing = useMemo(
    () => new Set(properties.map((p) => p.name.trim().toLowerCase())),
    [properties],
  )

  const parsed = useMemo(() => {
    if (nameCol < 0) return { ok: [] as NewProperty[], skipped: [] as string[], tooLong: [] as string[], badArea: [] as string[], noName: 0 }
    const ok: NewProperty[] = []
    const skipped: string[] = []
    const tooLong: string[] = []
    const badArea: string[] = []
    const seen = new Set<string>()
    let noName = 0
    for (const r of body) {
      const name = (r[nameCol] ?? '').trim()
      if (!name) { noName++; continue }
      const key = name.toLowerCase()
      if (existing.has(key) || seen.has(key)) { skipped.push(name); continue }
      seen.add(key)

      const val = (f: Field) => {
        const i = mapping.indexOf(f)
        return i >= 0 ? (r[i] ?? '').trim() : ''
      }
      const over = (Object.keys(MAX_LEN) as Field[]).find((f) => val(f).length > MAX_LEN[f]!)
      if (over) { tooLong.push(name.length > 40 ? `${name.slice(0, 40)}…` : name); continue }
      // Те саме правило, що у формі (одиночне й масове створення): частина не
      // більша за ціле. Переставлені колонки чи описка в одній клітинці інакше
      // давали обʼєкт з корисною площею більшою за розрахункову.
      const areaU = num(val('area_useful'))
      const areaT = num(val('area_total'))
      if (hasArea(areaU) && hasArea(areaT) && areaU > areaT) {
        badArea.push(name.length > 40 ? `${name.slice(0, 40)}…` : name)
        continue
      }
      const rawStatus = val('status').toLowerCase()
      const status: PropertyStatus = STATUS_ALIAS[rawStatus] ?? 'free'
      ok.push({
        db_id: dbId,
        name,
        floor: val('floor') || null,
        status,
        area_useful: areaU,
        area_total: areaT,
        area_basis: BASIS_ALIAS[val('area_basis').toLowerCase()] ?? 'total',
        rent_type: parseRentType(val('rent_type'), dbType),
        rent_rate: num(val('rent_rate')),
        utilities_rate: num(val('utilities_rate')),
        sale_price: num(val('sale_price')),
        // Орендар має сенс лише в зайнятого: інакше в базі осідає «вільний
        // обʼєкт з орендарем» — саме та суміш, що вже їхала в експорт і на /v.
        tenant_name: status === 'occupied' ? (val('tenant_name') || null) : null,
        landlord_name: val('landlord_name') || null,
        address: val('address') || null,
        description: val('description') || null,
        has_parking: num(val('parking_spaces')) != null && num(val('parking_spaces'))! > 0,
        parking_spaces: Math.round(num(val('parking_spaces')) ?? 0),
        folder_id: null,
        utilities: parseUtilities(val('utilities')),
        // Дати договору — лише в зайнятого, з тієї ж причини, що й орендар.
        lease_start_date: status === 'occupied' ? (parseDate(val('lease_start_date'))) : null,
        lease_end_date: status === 'occupied' ? (parseDate(val('lease_end_date'))) : null,
        sort_order: 0,
      })
    }
    return { ok, skipped, tooLong, badArea, noName }
  }, [body, mapping, nameCol, dbId, existing, dbType])

  // Той самий шлях, що в інпута: `handleFile` — єдина точка розбору CSV.
  const csvDrop = useFileDrop({
    accept: (f) => /\.csv$/i.test(f.name) || f.type === 'text/csv' || f.type === 'text/plain',
    onFiles: (files) => { void handleFile(files[0]) },
    onRejected: () => showToast({ type: 'error', title: tr('Потрібен CSV'), subtitle: tr('Перетягніть файл .csv') }),
  })

  async function handleFile(file: File) {
    // МЕЖІ, і вони не косметичні: `file.text()` тягне файл ЦІЛКОМ у памʼять
    // webview на телефоні, `parseCsv` будує з нього повну матрицю, а
    // `createProperties` шле все ОДНИМ insert-ом. Без межі великий файл дає
    // не «завеликий файл», а зависання екрана й відмову PostgREST — тобто
    // найгіршу з можливих діагностик. Застосунок уже має цю дисципліну для
    // фото (20) і документів (10); імпорт лишався єдиним входом без неї.
    if (file.size > MAX_FILE_MB * 1024 * 1024) {
      showToast({
        type: 'error', title: tr('Файл завеликий'),
        subtitle: tr('Максимум {0} МБ — розділіть його на частини', MAX_FILE_MB),
      })
      return
    }
    const text = await file.text()
    const grid = parseCsv(text)
    if (grid.length - 1 > MAX_ROWS) {
      showToast({
        type: 'error', title: tr('Максимум {0} обʼєктів за раз', MAX_ROWS),
        subtitle: tr('У файлі {0} — розділіть його на частини', grid.length - 1),
      })
      return
    }
    if (grid.length < 2) {
      showToast({ type: 'error', title: tr('Порожній файл'), subtitle: tr('Потрібен рядок заголовків і хоча б один обʼєкт') })
      return
    }
    setFileName(file.name)
    setRows(grid)
    setMapping(autoMap(grid[0]))
    hapticSelection()
  }

  async function handleImport() {
    if (parsed.ok.length === 0 || offlineGuard()) return
    // Від МАКСИМУМУ, не від довжини: після ручного «Змінити порядок» довжина
    // не має нічого спільного з наявними значеннями, і імпортовані обʼєкти
    // вклинювались би в середину списку.
    // `base` — уже значення в одиницях ×100, тож крок ДОДАЄТЬСЯ, а не множить
    // суму: `(base + i + 1) * 100` множив максимум на 100 з кожним імпортом, і
    // на 3–4-му INT-колонка переповнювалась — імпорт у цю базу ламався назавжди.
    // Так само, як у PropertyFormScreen.
    const base = nextSortBase(properties)
    const payloads = parsed.ok.map((p, i) => ({ ...p, sort_order: base + (i + 1) * 100 }))
    // Хаптик — ПІСЛЯ відповіді, не до: інакше рука відчуває «імпортовано» і
    // на пакеті, який сервер відхилив.
    if (await createProperties(payloads)) hapticNotify('success')
  }

  const busy = loading

  return (
    <div className="scr bg-purple">
      <Header title={tr('Імпорт із CSV')} subtitle={db?.name} backLabel={tr('Назад')} />

      <div className="body has-flow-cta">
        {!rows ? (
          <>
            <div className="over"><span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconFile size={14} color="var(--info)" />{tr('Файл')}</span></div>
            <div
              className={`fg glass-s drop-zone${csvDrop.dropping ? ' dropping' : ''}`}
              {...csvDrop.dropProps}
              style={{ margin: '0 var(--g3) var(--g4)', padding: 'var(--pad-card)' }}
            >
              <div style={{ fontSize: 'var(--fs-foot)', color: 'var(--t2)', lineHeight: 'var(--lh-relax)' }}>
                {tr('Перший рядок — заголовки колонок. Якщо файл вивантажено з цього застосунку, колонки зіставляться самі. Файл можна перетягнути сюди.')}
              </div>
              <div style={{ fontSize: 'var(--fs-cap1)', color: 'var(--t3)', marginTop: 'var(--g2)' }}>
                {tr('Обовʼязкова лише «Назва». Обʼєкти з назвами, які вже є в базі, буде пропущено.')}
              </div>
            </div>
            <input
              ref={fileRef}
              type="file"
              accept=".csv,text/csv,text/plain"
              aria-label={tr('Файл CSV')}
              style={{ display: 'none' }}
              onChange={(e) => { const f = e.target.files?.[0]; if (f) void handleFile(f) }}
            />
            <button className="mbtn mbtn-flow" onClick={() => fileRef.current?.click()}>
              {tr('Обрати файл')}
            </button>
          </>
        ) : (
          <>
            <div className="over">
              <span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconLayoutGrid size={14} color="var(--violet)" />{tr('Колонки')}</span>
              <span className="over-a">{fileName}</span>
            </div>
            <div className="fg glass-s" style={{ margin: '0 var(--g3) var(--g4)' }}>
              {headers.map((h, i) => (
                <div className="fr" key={i}>
                  <span className="fr-l" style={{ minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{h || tr('Колонка {0}', i + 1)}</span>
                  <select
                    className="fr-i"
                    aria-label={tr('Куди імпортувати колонку «{0}»', h || i + 1)}
                    value={mapping[i] ?? ''}
                    onChange={(e) => {
                      const v = (e.target.value || null) as Field | null
                      setMapping((m) => m.map((x, j) => (j === i ? v : (v && x === v ? null : x))))
                    }}
                    style={{ marginLeft: 'auto', maxWidth: 190 }}
                  >
                    <option value="">{tr('— не імпортувати —')}</option>
                    {FIELDS().map((f) => <option key={f.id} value={f.id}>{f.label}</option>)}
                  </select>
                </div>
              ))}
            </div>

            <div className="over"><span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconCheck size={14} color="var(--ok-fg)" />{tr('Буде імпортовано')}</span></div>
            <div className="fg glass-s" style={{ margin: '0 var(--g3) var(--g4)', padding: 'var(--pad-card)' }}>
              {nameCol < 0 ? (
                <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)', color: 'var(--err-fg)', fontSize: 'var(--fs-foot)' }}>
                  <IconBan size={14} />{tr('Вкажіть, яка колонка містить назву')}
                </div>
              ) : (
                <>
                  <div style={{ fontSize: 'var(--fs-t3)', fontWeight: 'var(--fw-semi)', color: 'var(--t1)' }}>
                    {parsed.ok.length} {objectsWord(parsed.ok.length)}
                  </div>
                  {/* Пропуски перелічуються ПОІМЕННО, а не числом: «пропущено 7»
                      не дає жодного шляху дізнатись, що саме не заїхало. */}
                  {parsed.skipped.length > 0 && (
                    <div style={{ fontSize: 'var(--fs-cap1)', color: 'var(--t3)', marginTop: 'var(--g1-5)' }}>
                      {tr('Пропущено (назва вже є):')}{' '}{parsed.skipped.slice(0, 8).join(', ')}
                      {parsed.skipped.length > 8 ? tr(' та ще {0}', parsed.skipped.length - 8) : ''}
                    </div>
                  )}
                  {parsed.tooLong.length > 0 && (
                    <div style={{ fontSize: 'var(--fs-cap1)', color: 'var(--t3)', marginTop: 'var(--g1)' }}>
                      {tr('Пропущено (задовге значення):')}{' '}{parsed.tooLong.slice(0, 8).join(', ')}
                      {parsed.tooLong.length > 8 ? tr(' та ще {0}', parsed.tooLong.length - 8) : ''}
                    </div>
                  )}
                  {parsed.badArea.length > 0 && (
                    <div style={{ fontSize: 'var(--fs-cap1)', color: 'var(--t3)', marginTop: 'var(--g1)' }}>
                      {tr('Пропущено (корисна площа більша за розрахункову):')}{' '}{parsed.badArea.slice(0, 8).join(', ')}
                      {parsed.badArea.length > 8 ? tr(' та ще {0}', parsed.badArea.length - 8) : ''}
                    </div>
                  )}
                  {parsed.noName > 0 && (
                    <div style={{ fontSize: 'var(--fs-cap1)', color: 'var(--t3)', marginTop: 'var(--g1)' }}>
                      {tr('Рядків без назви:')}{' '}{parsed.noName}
                    </div>
                  )}
                  {parsed.ok.length > 0 && (
                    <div style={{ fontSize: 'var(--fs-cap1)', color: 'var(--t3)', marginTop: 'var(--g2)' }}>
                      {tr('Перший:')}{' '}{parsed.ok[0].name}
                      {parsed.ok[0].floor ? tr(' · {0} поверх', parsed.ok[0].floor) : ''}
                      {` · ${STATUS_LABELS()[parsed.ok[0].status]}`}
                    </div>
                  )}
                </>
              )}
            </div>

            <div style={{ display: 'flex', gap: 'var(--g2)', margin: '0 var(--g3) var(--g2)' }}>
              <button
                className="mbtn mbtn-flow"
                style={{ flex: 1 }}
                onClick={() => { setRows(null); setFileName(''); if (fileRef.current) fileRef.current.value = '' }}
              >
                {tr('Інший файл')}
              </button>
            </div>
            <button
              className={`mbtn success mbtn-flow ${parsed.ok.length === 0 || busy ? 'disabled' : ''} ${busy ? 'is-loading' : ''}`}
              disabled={parsed.ok.length === 0 || busy}
              aria-busy={busy}
              onClick={handleImport}
            >
              {tr('Імпортувати')}
            </button>
          </>
        )}
      </div>
    </div>
  )
}
