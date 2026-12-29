
import { getLang, locale, tr } from '@/lib/i18n'

/**
 * Retry wrapper for Supabase queries in Telegram's unreliable network.
 * Retries up to `attempts` times with exponential back-off on network errors.
 * Does NOT retry on 4xx / auth errors — those are deterministic failures.
 */
export async function withRetry<T>(
  fn: () => Promise<{ data: T | null; error: { message: string; status?: number } | null }>,
  attempts = 3,
): Promise<{ data: T | null; error: { message: string; status?: number } | null }> {
  let last: { data: T | null; error: { message: string; status?: number } | null } = { data: null, error: { message: 'Unknown' } }
  for (let i = 0; i < attempts; i++) {
    last = await fn()
    if (!last.error) return last
    const status = last.error.status ?? 0
    // Don't retry auth / bad-request errors
    if (status >= 400 && status < 500) return last
    if (i < attempts - 1) await new Promise((r) => setTimeout(r, 400 * 2 ** i))
  }
  return last
}

/**
 * Turn any thrown/returned Supabase/Postgres error into a safe, friendly
 * Ukrainian message for a user-facing toast — never the raw PostgREST/Postgres
 * text (which leaks column names, RLS policy text, constraint names). The raw
 * message is logged to console for diagnostics. Use this instead of
 * `subtitle: (e as Error).message` anywhere a toast is shown to the user.
 */
export function humanizeDbError(e: unknown, fallback = tr('Спробуйте ще раз')): string {
  const raw = e instanceof Error ? e.message
    : (typeof e === 'object' && e !== null && 'message' in e) ? String((e as { message: unknown }).message)
    : String(e ?? '')
  if (raw) console.error('[db]', raw)

  // Наш власний клас із dbWrite: мутація не зачепила жодного рядка. На дроті це
  // НЕ помилка (PostgREST під RLS віддає порожній набір і NULL error), тож
  // розпізнати її можна лише за іменем — жодна текстова гілка нижче її не ловить.
  // Звіряємось по імені, а не `instanceof`, щоб не тягнути імпорт у цей модуль.
  if (e instanceof Error && e.name === 'NoRowsAffectedError') {
    return tr('Немає доступу до цих даних.')
  }

  const m = raw.toLowerCase()
  // Network / connectivity (PostgREST resolves fetch failures as status 0)
  // `timeouterror` / `timed out` — межа запиту з lib/supabase.ts (сигнал пропав посеред запиту).
  if (m.includes('fetch') || m.includes('network') || m.includes('timeouterror') || m.includes('timed out')) {
    return tr('Немає зʼєднання. Перевірте інтернет і спробуйте ще раз.')
  }
  // RLS / permission denied — the user can't touch this row
  if (m.includes('row-level security') || m.includes('permission denied') || m.includes('not authorized')) {
    return tr('Немає доступу до цих даних.')
  }
  // Unique violation (Postgres 23505) — duplicate
  if (m.includes('duplicate key') || m.includes('23505') || m.includes('already exists')) {
    return tr('Такий запис уже існує.')
  }
  // Задовге значення (22001). Без цієї гілки воно падало у фолбек «Спробуйте
  // ще раз» — тобто людина повторювала ТЕ САМЕ введення, не знаючи, що не так.
  if (m.includes('value too long') || m.includes('22001')) {
    return tr('Одне з полів задовге. Скоротіть текст і спробуйте ще раз.')
  }
  // Некоректний формат значення: дата, число (22P02, 22007, 22008).
  if (m.includes('invalid input syntax') || m.includes('date/time field value out of range')
    || m.includes('out of range for type') || m.includes('22p02') || m.includes('22007') || m.includes('22008')) {
    return tr('Некоректне значення в одному з полів. Перевірте дати й числа.')
  }
  // Foreign-key / not-null / check violations — bad input shape
  if (m.includes('violates') || m.includes('23503') || m.includes('23502') || m.includes('23514')) {
    return tr('Некоректні дані. Перевірте введене й спробуйте ще раз.')
  }
  // Missing table/relation — deploy/migration issue, not the user's fault
  if (m.includes('does not exist') || m.includes('42p01')) {
    return tr('Сервіс тимчасово недоступний. Спробуйте пізніше.')
  }
  return fallback
}

const SUPABASE_URL = process.env.NEXT_PUBLIC_SUPABASE_URL ?? ''

export function photoUrl(storagePath: string): string {
  return `${SUPABASE_URL}/storage/v1/object/public/photos/${storagePath}`
}

/**
 * Фон мініатюри обʼєкта: фото, а без нього — фірмова підкладка.
 *
 * ОДНИМ shorthand-ом, і це не смак. Попередній рецепт клав у style і
 * `backgroundImage`, і `background: thumbUrl ? undefined : …` — а React для
 * `undefined` виставляє `style.background = ''`, що СКИДАЄ щойно задані
 * longhand-и. Заміряно: `getComputedStyle(...).backgroundImage === 'none'`,
 * тобто мініатюри в підбірках не малювались ніколи — ні в рієлтора, ні в
 * клієнта, якому він її надіслав.
 */
export function thumbBackground(thumbUrl: string | null): string {
  return thumbUrl ? `center / cover no-repeat url("${thumbUrl}")` : 'var(--purple-bg)'
}

// Скільки КАЛЕНДАРНИХ днів (у локальному поясі) минуло — а не скільки разів по
// 24 години. Підписи, що на цьому стоять, календарні: групи «Сьогодні»/«Вчора»
// у сповіщеннях і стовпчики днів тижня на графіку аналітики. Із 24-годинним
// вікном подія вчора о 23:00, відкрита сьогодні о 08:00, ставала «сьогоднішньою»
// і лягала не в той стовпчик.
export function daysSince(dateStr: string): number {
  const d = new Date(DATE_ONLY_RE.test(dateStr) ? `${dateStr}T00:00:00` : dateStr)
  if (Number.isNaN(d.getTime())) return Number.NaN
  const day = new Date(d.getFullYear(), d.getMonth(), d.getDate())
  const today = new Date()
  today.setHours(0, 0, 0, 0)
  return Math.round((today.getTime() - day.getTime()) / 86400000)
}

const DATE_ONLY_RE = /^\d{4}-\d{2}-\d{2}$/

/**
 * Календарний день мітки часу в ЛОКАЛЬНОМУ поясі (`YYYY-MM-DD`).
 * `iso.slice(0, 10)` дає день за UTC: дія о 00:30 за Києвом — це ще вчора за
 * UTC, тож межа періоду зʼїжджала на день і платіж межового дня діставався не
 * тій оренді. Дату без часу повертає як є.
 */
export function localDay(iso: string): string {
  if (DATE_ONLY_RE.test(iso)) return iso
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso.slice(0, 10)
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`
}

// dateStr — дата БЕЗ часу (lease_end_date), тож парситься як UTC-північ, а
// порівнюється з `Date.now()` — миттю в ЛОКАЛЬНОМУ календарі. Для Києва
// (UTC+2/+3) у перші 2-3 години доби локальна північ уже минула, а UTC-північ
// для цієї ж дати — ще ні, тож оренда, що закінчується «сьогодні», рахувалась
// як «через 1 день» (off-by-one). Той самий фікс `PaymentCalendarScreen.tsx`
// має локально (dateStr + 'T00:00:00') — тут той самий патерн для спільного
// шляху (useLeaseAlerts, PropertyDetailScreen).
export function daysUntil(dateStr: string): number {
  const today = new Date()
  today.setHours(0, 0, 0, 0)
  const due = new Date(dateStr + 'T00:00:00')
  return Math.round((due.getTime() - today.getTime()) / 86400000)
}

// Controlled decimal input: comma → dot, digits + a single dot only. Used
// with type="text" inputMode="decimal" — type="number" silently blanks the
// controlled value on an invalid intermediate state (second dot, trailing
// comma), «зникає введене», and lets a scroll wheel change the number.
export function sanitizeDecimal(raw: string): string {
  let s = raw.replace(/,/g, '.').replace(/[^\d.]/g, '')
  const parts = s.split('.')
  if (parts.length > 2 && parts.slice(1, -1).some(g => g.length === 3)) {
    // Pasted grouped amount («1,200,000» / «1.200.50»): 3-digit inner groups
    // are thousand separators. The tail is decimal only when it's 1-2 digits —
    // otherwise it's another group. Naively keeping the first dot would turn
    // 1,200,000 into 1.2 and silently store a wrong price.
    const tail = parts[parts.length - 1]
    s = tail.length >= 1 && tail.length <= 2
      ? parts.slice(0, -1).join('') + '.' + tail
      : parts.join('')
  } else {
    const i = s.indexOf('.')
    if (i !== -1) s = s.slice(0, i + 1) + s.slice(i + 1).replace(/\./g, '')
  }
  return s
}

export function sanitizeInt(raw: string): string {
  return raw.replace(/\D/g, '')
}

// ── Редагування з кареткою ────────────────────────────────────────────────
// Санітайзер сам по собі ламає КАРЕТКУ. Контрольований інпут: якщо після
// onChange значення в стані не збігається з DOM, React записує своє, і
// браузер ставить курсор у КІНЕЦЬ. Заміряно: відкинута літера посеред «1800»
// лишала курсор на 4 замість 2, кома (→ крапка) — на 5 замість 3. Тобто
// виправлення одного символу посеред суми вимагало повертати курсор руками.
//
// Тому правка рахує і значення, і нову позицію: каретка стає після тих
// символів, що ПЕРЕЖИЛИ санітайзер ліворуч від неї.
export interface CaretEdit { value: string; caret: number }

export function editDecimal(raw: string, caret: number): CaretEdit {
  let s = raw, at = caret
  // Друга крапка, НАДРУКОВАНА посеред числа, переносила кому: «18.5» з
  // крапкою після «1» ставало «1.85», тобто сума мовчки змінювалась удесятеро.
  // Новий роздільник там, де роздільник уже є, — відкидається. Вставка
  // («1,200,000») сюди не потрапляє: останній символ вставки — цифра.
  const typed = at > 0 ? s[at - 1] : ''
  if ((typed === '.' || typed === ',') && /[.,]/.test(s.slice(0, at - 1) + s.slice(at))) {
    s = s.slice(0, at - 1) + s.slice(at)
    at -= 1
  }
  const value = sanitizeDecimal(s)
  return { value, caret: Math.min(sanitizeDecimal(s.slice(0, at)).length, value.length) }
}

export function editInt(raw: string, caret: number): CaretEdit {
  const value = sanitizeInt(raw)
  return { value, caret: Math.min(sanitizeInt(raw.slice(0, caret)).length, value.length) }
}

/**
 * onChange числового поля: повертає значення для стану і, якщо санітайзер
 * його змінив, повертає каретку туди, де її чекає користувач. Позиція
 * ставиться мікрозадачею — ПІСЛЯ того, як React запише своє значення в DOM
 * (запис і ставить курсор у кінець), і лише якщо поле досі в фокусі й
 * містить саме це значення: наступний символ, що встиг прийти раніше, не
 * сміє бути перебитий застарілою позицією.
 */
export function caretEdit(
  e: import('react').ChangeEvent<HTMLInputElement>,
  edit: (raw: string, caret: number) => CaretEdit,
): string {
  const el = e.target
  const at = el.selectionStart ?? el.value.length
  const r = edit(el.value, at)
  if (r.value !== el.value) {
    queueMicrotask(() => {
      if (document.activeElement === el && el.value === r.value) el.setSelectionRange(r.caret, r.caret)
    })
  }
  return r.value
}

// Bare currency sign for unit labels («₴/м²») — same mapping as formatPrice.
export function currencySymbol(currency?: string | null): string {
  if (currency === 'EUR') return '€'
  if (!currency || currency === 'USD') return '$'
  return '₴'
}

export function formatPrice(amount: number, currency = 'USD'): string {
  // Через цей форматер проходять УСІ гроші застосунку, тож він мусить бути
  // невибухаючим: `undefined.toLocaleString` кидає і забирає екран у
  // ErrorBoundary, а NaN друкує «$NaN» просто в картку. Обидва варіанти гірші
  // за прочерк. Гарди на місцях виклику лишаються — це остання сітка, не
  // дозвіл передавати сюди що завгодно.
  if (!Number.isFinite(amount)) return '—'
  return `${currencySymbol(currency)}${amount.toLocaleString(locale())}`
}

// Дата БЕЗ часу («2026-08-01» — саме такі `lease_start_date`/`lease_end_date`)
// парситься як UTC-північ, а `toLocaleDateString` малює її в ЛОКАЛЬНОМУ поясі:
// у будь-якому відʼємному зміщенні виходить попередній день (заміряно —
// America/New_York і America/Los_Angeles дають «31.07.2026»). Той самий клас,
// що вже виправлено в `daysUntil`, але у форматері його не застосували.
//
// Це НЕ косметика: через `formatLeaseDate` іде і експорт (PDF/XLSX/CSV), а
// імпорт читає той самий формат — тобто зсунута дата повертається в БД і
// осідає там назавжди.
//
// Повний timestamp (`created_at` у колонці «Додано») зсуву не має і не
// потребує суфікса — його зона вже в рядку.
const DATE_ONLY = /^\d{4}-\d{2}-\d{2}$/

export function formatLeaseDate(d: string): string {
  const dt = new Date(DATE_ONLY.test(d) ? `${d}T00:00:00` : d)
  // Нерозпізнаний рядок давав літеральне «Invalid Date» просто в картку.
  if (Number.isNaN(dt.getTime())) return '—'
  // ISO для англійської — свідомо, і не лише заради кругового рейсу:
  // `mm/dd/yyyy` проти `dd/mm/yyyy` неможливо розрізнити за самим рядком, тож
  // будь-який слеш-формат зробив би дату договору здогадкою.
  //
  // Компоненти ЛОКАЛЬНІ, а не `toISOString()`: `dt` — це локальна північ, і
  // переведення в UTC у будь-якому ДОДАТНОМУ поясі дає попередній день. Тобто
  // саме в Україні (UTC+2/+3) англомовний експорт писав «2026-07-31» замість
  // «2026-08-01», а імпорт читав це назад — зсув осідав у БД.
  if (getLang() === 'en') {
    const p2 = (n: number) => String(n).padStart(2, '0')
    return `${dt.getFullYear()}-${p2(dt.getMonth() + 1)}-${p2(dt.getDate())}`
  }
  return dt.toLocaleDateString(locale(), { day: '2-digit', month: '2-digit', year: 'numeric' })
}

export function formatLeasePeriod(start?: string | null, end?: string | null): string | null {
  if (!start && !end) return null
  if (start && end) return `${formatLeaseDate(start)} — ${formatLeaseDate(end)}`
  if (start) return tr('від {0}', formatLeaseDate(start))
  return tr('до {0}', formatLeaseDate(end!))
}

export function formatDate(iso: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  const now = new Date()
  const diff = now.getTime() - d.getTime()
  const mins = Math.floor(diff / 60000)
  const hours = Math.floor(diff / 3600000)
  const days = Math.floor(diff / 86400000)

  if (mins < 1) return tr('щойно')
  if (mins < 60) return tr('{0} хв тому', mins)
  if (hours < 24) return tr('{0} год тому', hours)
  if (days === 1) return tr('вчора')
  if (days < 5) return tr('{0} дні тому', days)
  if (days < 7) return tr('{0} днів тому', days)

  return d.toLocaleDateString(locale(), { day: 'numeric', month: 'short' })
}

/**
 * Площа ЗАДАНА: додатне скінченне число. 0 — це «не вказано», а не площа нуль:
 * форма читає поля як `parseFloat(x) || undefined`, і збережений 0 мусить
 * вестись так само на КОЖНІЙ поверхні. Без цього превʼю форми рахувало від
 * розрахункової площі, а збережена картка — від нуля.
 */
export function hasArea(n: number | null | undefined): n is number {
  return typeof n === 'number' && Number.isFinite(n) && n > 0
}

// Which area a per-m² rate multiplies by. Owners choose per object (form
// toggle); default is 'total' (розрахункова, the renamed area_total). When the
// chosen area is missing, fall back to the other so nothing computes to zero.
export function basisArea(
  areaUseful: number | null | undefined,
  areaTotal: number | null | undefined,
  areaBasis: string | null | undefined,
): number {
  const chosen = areaBasis === 'useful' ? areaUseful : areaTotal
  const fallback = areaBasis === 'useful' ? areaTotal : areaUseful
  if (hasArea(chosen)) return chosen
  return hasArea(fallback) ? fallback : 0
}

/**
 * Пара площ одного обʼєкта для рядка метаданих: «45/52» (корисна/розрахункова),
 * лише корисна — «45», лише розрахункова — «—/52», жодної — null.
 *
 * Три правила, кожне виправляє знайдене: (1) невідома площа не вдає відому —
 * було «45/45» (`area_total ?? area_useful`), тобто розрахункова, якої ніхто не
 * вводив; (2) обʼєкт лише з розрахунковою площею (а база за замовчуванням саме
 * вона) показує її — раніше рядок з площею зникав, хоча ціну рахували з неї;
 * (3) нуль не друкується: `{p.area_useful && …}` у JSX виводить літеральне «0».
 */
export function areaPair(
  areaUseful: number | null | undefined,
  areaTotal: number | null | undefined,
): string | null {
  const u = hasArea(areaUseful)
  const t = hasArea(areaTotal)
  // Локаль мови: «62,4» українською, як на екрані обʼєкта. Сирий `${n}` давав
  // «62.4» у списку при «62,4» у деталях — два формати одного числа.
  const f = (n: number | null | undefined) => (n as number).toLocaleString(locale(), { maximumFractionDigits: 2 })
  if (u && t) return `${f(areaUseful)}/${f(areaTotal)}`
  if (u) return f(areaUseful)
  if (t) return `—/${f(areaTotal)}`
  return null
}

/** Розмір для сортування «за площею»: корисна, а за її відсутності — розрахункова, не 0. */
export function listedArea(
  areaUseful: number | null | undefined,
  areaTotal: number | null | undefined,
): number {
  if (hasArea(areaUseful)) return areaUseful
  return hasArea(areaTotal) ? areaTotal : 0
}

// Numeric key for floor sorting. Floors are free-text ("1", "-1", "B-1", "МП",
// "підвал"); take the leading signed integer so "-1" < "1" < "2" < "10", and
// push floors with no number (parking levels, "підвал") to the end.
export function floorSortKey(floor?: string | null): number {
  const m = floor?.match(/-?\d+/)
  return m ? parseInt(m[0], 10) : Number.POSITIVE_INFINITY
}

export function calcRent(areaUseful: number, rentRate: number, rentType: string): number {
  // per_m2 multiplies by useful area; fixed (monthly) and per_day (daily) store
  // the rate itself. calcRent returns the raw figure for that unit — for a
  // per_day spot that's the DAILY rate; monthlyRent() below scales it to a month.
  //
  // Невідома ставка — це НУЛЬ, а не NaN: сирий NaN їхав далі в підсумки (сума
  // ставала NaN цілком) і в компаратор сортування «за орендою», де будь-яке
  // порівняння з NaN дає false, тобто порядок ставав довільним.
  const rate = Number.isFinite(rentRate) ? rentRate : 0
  if (rentType === 'fixed' || rentType === 'per_day') return rate
  const area = Number.isFinite(areaUseful) ? areaUseful : 0
  return Math.round(area * rate)
}

// Monthly value of a rent, used only for income aggregations (dashboard stats,
// payment calendar). A daily parking rate is projected across ~30 days.
const DAYS_PER_MONTH = 30
export function monthlyRent(areaUseful: number, rentRate: number, rentType: string): number {
  // Власна гілка per_day не йде через calcRent, тож гард потрібен і тут: цією
  // функцією рахуються АГРЕГАТИ (дохід дашборда, підсумки календаря), а один
  // паркінг без добової ставки зробив би NaN усю суму, не свій рядок.
  if (rentType === 'per_day') {
    return Number.isFinite(rentRate) ? Math.round(rentRate * DAYS_PER_MONTH) : 0
  }
  return calcRent(areaUseful, rentRate, rentType)
}

// Ukrainian plural picker: 1 → one, 2-4 → few, else → many (with the 11-14
// exception). Replaces the hardcoded "обʼєктів" that read wrong for 1 ("1
// обʼєктів") and 2-4 ("2 обʼєктів") across cards, counts and delete dialogs.
export function pluralUk(n: number, one: string, few: string, many: string): string {
  // Англійська: однина рівно для 1, решта — множина. Словник цього НЕ покриває:
  // для 21 українська бере форму `one` («21 обʼєкт»), і переклад тієї форми дав
  // би «21 unit» замість «21 units». Тобто мова визначає не лише СЛОВА, а й
  // правило вибору між ними.
  if (getLang() === 'en') return Math.abs(n) === 1 ? one : few
  const mod10 = Math.abs(n) % 10
  const mod100 = Math.abs(n) % 100
  if (mod10 === 1 && mod100 !== 11) return one
  if (mod10 >= 2 && mod10 <= 4 && (mod100 < 12 || mod100 > 14)) return few
  return many
}

// "обʼєкт" / "обʼєкти" / "обʼєктів" — the app's most common counted noun.
/**
 * Орендодавець обʼєкта з урахуванням УСПАДКУВАННЯ від бази (міграція 064).
 *
 * `properties.landlord_name IS NULL` означає «як у базі», а не «немає»: стан
 * «у цього простору орендодавця немає, хоч у бази є» для назви беззмістовний,
 * і моделювати його довелось би sentinel-значенням або окремим булеаном.
 *
 * Порожній рядок трактується як NULL — інакше випадковий пробіл у полі тихо
 * ВИМКНУВ би успадкування, і обʼєкт лишився б без орендодавця, хоч у базі він
 * заданий.
 */
export function effectiveLandlord(
  propertyLandlord?: string | null,
  dbLandlord?: string | null,
): string | null {
  return propertyLandlord?.trim() || dbLandlord?.trim() || null
}

/** Чи обʼєкт ПЕРЕВИЗНАЧАЄ орендодавця бази — тобто чи його варто показувати
 *  на картці списку. Якщо орендодавець на всю базу один, той самий рядок на
 *  кожній картці лише шумить. */
export function overridesLandlord(
  propertyLandlord?: string | null,
  dbLandlord?: string | null,
): boolean {
  const own = propertyLandlord?.trim()
  return !!own && own !== (dbLandlord?.trim() || '')
}

export function objectsWord(n: number): string {
  return pluralUk(n, tr('обʼєкт'), tr('обʼєкти'), tr('обʼєктів'))
}

// Unit suffix for a rent RATE (the raw rent_rate value): per_m2 → /м²,
// per_day → /добу, else → /міс. Use only next to the rate itself.
export function rentUnitLabel(rentType: string | null | undefined): string {
  if (rentType === 'per_m2') return tr('/м²')
  if (rentType === 'per_day') return tr('/добу')
  return tr('/міс')
}

// Unit suffix for a COMPUTED rent amount (calcRent/monthlyRent output). per_m2
// and fixed both compute a MONTHLY figure, so the unit is /міс — NOT /м² (that
// would misread e.g. a $1 800 monthly total as $1 800 per square metre). per_day
// computes a daily figure, so /добу.
export function computedRentUnit(rentType: string | null | undefined): string {
  return rentType === 'per_day' ? tr('/добу') : tr('/міс')
}

// Name for a duplicated object: increment a trailing number («Офіс 101» →
// «Офіс 102», «A-09» → «A-10», zero-padding preserved), skipping names already
// taken; otherwise append «(копія)».
export function nextCopyName(base: string, taken: string[]): string {
  const has = new Set(taken)
  const m = base.match(/^(.*?)(\d+)\s*$/)
  if (m) {
    const pad = m[2].length
    let n = parseInt(m[2], 10)
    let candidate: string
    do {
      n += 1
      candidate = `${m[1]}${String(n).padStart(pad, '0')}`
    } while (has.has(candidate))
    return candidate
  }
  let candidate = tr('{0} (копія)', base)
  for (let i = 2; has.has(candidate); i++) candidate = tr('{0} (копія {1})', base, i)
  return candidate
}

// Sequence of names for bulk creation: a trailing number becomes the start of
// a run («Офіс 101» ×3 → 101, 102, 103, zero-padding preserved), otherwise an
// index is appended («Місце» ×3 → «Місце 1..3»). Taken names are skipped.
export function bulkCreateNames(base: string, count: number, taken: string[]): string[] {
  const trimmed = base.trim()
  if (count <= 1) return [trimmed]
  const has = new Set(taken)
  const names: string[] = []
  const m = trimmed.match(/^(.*?)(\d+)\s*$/)
  if (m) {
    const pad = m[2].length
    let n = parseInt(m[2], 10) - 1
    while (names.length < count) {
      n += 1
      const candidate = `${m[1]}${String(n).padStart(pad, '0')}`
      if (!has.has(candidate)) names.push(candidate)
    }
  } else {
    let i = 0
    while (names.length < count) {
      i += 1
      const candidate = `${trimmed} ${i}`
      if (!has.has(candidate)) names.push(candidate)
    }
  }
  return names
}

const PARKING_TYPE_LABELS = (): Record<string, string> => ({
  underground: tr('Підземний'),
  covered: tr('Критий'),
  open: tr('Просто неба'),
})
export function parkingTypeLabel(t: string | null | undefined): string | null {
  return t ? PARKING_TYPE_LABELS()[t] ?? null : null
}

export function calcUtilities(areaTotal: number, utilitiesRate: number): number {
  return Math.round(areaTotal * utilitiesRate)
}

// Build a safe download filename from a user-controlled name: collapse anything
// that isn't a Latin/Cyrillic letter or digit to '_', append the date and ext.
// A raw db name can carry '/', '\', control chars or emoji that break the file
// on some OSes or, worse, escape the intended directory.
export function safeFileName(name: string, ext: string): string {
  const slug = name.replace(/[^a-zA-Zа-яА-ЯіІїЇєЄ0-9]/g, '_').replace(/_+/g, '_').replace(/^_|_$/g, '') || 'export'
  return `${slug}_${new Date().toISOString().slice(0, 10)}.${ext}`
}

// Single source of truth for the rent + utilities monthly total. Mirrors the
// guard the screens used inline (rent needs a rate + useful area; utilities need
// a rate + total area) so every surface — cards, detail, /v — shows the same
// number. Accepts loose nullable numbers so it fits both Property and the /v
// preview row shapes.
export function calcRentUtils(
  areaUseful: number | null | undefined,
  areaTotal: number | null | undefined,
  rentRate: number | null | undefined,
  rentType: string | null | undefined,
  utilitiesRate: number | null | undefined,
  areaBasis: string | null | undefined,
  // ОБОВʼЯЗКОВИЙ, і саме тому позиційний булеан тут виправданий: `utilities_rate`
  // — колонка З ДВОМА ОДИНИЦЯМИ (для паркінга це пласка СУМА, для решти —
  // ставка $/м²), а розрізнити їх по самому рядку обʼєкта НЕМОЖЛИВО. Без
  // дефолта компілятор змушує кожен сайт виклику вирішити явно; з дефолтом
  // наступний виклик мовчки взяв би чужу одиницю.
  flatUtilities: boolean,
): { rent: number; utils: number; total: number } {
  // per_m2 multiplies rate × the chosen basis area (корисна/розрахункова);
  // fixed/per_day carry the rate itself, so they must NOT be gated on area (a
  // fixed monthly rent or a parking spot with no m² still has a rent).
  const rt = rentType ?? 'per_m2'
  const area = basisArea(areaUseful, areaTotal, areaBasis)
  const rent = rentRate ? calcRent(area, rentRate, rt) : 0
  // Гейт по `areaTotal` був ХИБНОЮ ЗМІННОЮ: обʼєкт із базою «корисна» і
  // порожньою розрахунковою площею діставав ПЛАСКІ Math.round(rate) — $3
  // замість 50 м² × 2.5 = $125. Превʼю самої форми при цьому давало 0, тобто
  // форма й решта застосунку показували РІЗНІ гроші за той самий рядок.
  // Паркінг ловиться не площею, а типом бази (`flatUtilities`) — інакше
  // 15 м² × 30 дало б $450 замість пласких $30.
  const utils = utilitiesRate
    ? (flatUtilities ? Math.round(utilitiesRate) : (area ? calcUtilities(area, utilitiesRate) : 0))
    : 0
  // total МУСИТЬ бути місячним. `rent` для per_day — сира ДОБОВА ставка
  // (calcRent навмисно лишає її сирою, щоб показати поряд із «/добу»), а
  // `utils` завжди місячна сума — `rent + utils` для per_day змішував добове
  // з місячним. Кожен ЕКРАН застосунку це вже обходив локальним `isDaily`-гардом
  // (DatabaseObjectsScreen, PropertyDetailScreen, RealtorDatabaseScreen, /v),
  // але ExportScreen (PDF і XLSX) такого гарда не мав і рахував «Разом/міс» /
  // «Сума оренди ($/міс)» із цієї суміші — реальна цифра в завантажуваному
  // звіті. monthlyRent() — та сама нормалізація, що дає дохід дашборда.
  const monthlyRentAmt = rentRate ? monthlyRent(area, rentRate, rt) : 0
  return { rent, utils, total: monthlyRentAmt + utils }
}

export function greeting(): string {
  const hour = new Date().getHours()
  return hour < 12 ? tr('Доброго ранку') : hour < 17 ? tr('Добрий день') : tr('Добрий вечір')
}

export function getInitials(firstName?: string | null, lastName?: string | null): string {
  // НЕВИБУХАЮЧА, з тієї ж причини, що й `formatPrice`: `undefined.charAt`
  // кидає і забирає ВЕСЬ екран профілю в ErrorBoundary — замість аватара з
  // прочерком користувач бачить «Щось пішло не так» і кнопку перезапуску.
  //
  // Досяжність не теоретична: `updateProfile` робить `setUser(data)` з
  // відповіді PATCH, тож будь-яка відповідь без `first_name` (звужений
  // `select`, зміна USER_COLUMNS, часткова відповідь бекенда) знімає екран.
  // Спіймано гардом мови, який тапає перемикач і бʼє саме в цей шлях.
  const f = firstName?.trim().charAt(0).toUpperCase() ?? ''
  const l = lastName?.trim().charAt(0).toUpperCase() ?? ''
  return f + l || '?'
}

export const DB_TYPE_LABELS = (): Record<string, string> => ({
  business_center: tr('Бізнес-центр'),
  residential: tr('ЖК'),
  retail: tr('Рітейл'),
  warehouse: tr('Склади'),
  individual: tr('Приватне'),
  parking: tr('Паркінг'),
})

export const STATUS_LABELS = (): Record<string, string> => ({
  free: tr('Вільно'),
  occupied: tr('Зайнято'),
  for_sale: tr('Продаж'),
})

export const STATUS_BADGE_CLS: Record<string, string> = {
  free: 'bdg-ok',
  occupied: 'bdg-busy',
  for_sale: 'bdg-sale',
}

export const STATUS_COLORS: Record<string, { bg: string; color: string }> = {
  free:     { bg: 'rgba(52,199,89,.18)',   color: '#34c759' },
  occupied: { bg: 'rgba(255,159,10,.18)',  color: '#ff9f0a' },
  for_sale: { bg: 'rgba(122,179,255,.18)', color: '#7ab3ff' },
}

// Єдине джерело стопів для кольору мітки бази. Раніше пікер (DB_COLORS) і
// сама іконка (GLASS_GRADS в Icons.tsx) малювались із РІЗНИХ палітр: «teal»
// у пікері виглядав другим блакитним і після вибору ставав бірюзовим на
// іконці — «обираєш одне, отримуєш інше». Icons.tsx деривує свої градієнти
// звідси; glow-кольори лишаються локально в Icons.
export const DB_COLOR_STOPS: Record<string, { from: string; to: string }> = {
  purple: { from: '#D4B8FF', to: '#7330E0' },
  blue:   { from: '#8CC8FF', to: '#1D52E0' },
  green:  { from: '#9FF4B4', to: '#1F9C4C' },
  orange: { from: '#FFCF8C', to: '#D9700F' },
  pink:   { from: '#FFB0DA', to: '#D62B8C' },
  teal:   { from: '#8FF8E4', to: '#0E9C92' },
}

export const DB_COLORS: Record<string, string> = Object.fromEntries(
  Object.entries(DB_COLOR_STOPS).map(([name, { from, to }]) => [name, `linear-gradient(135deg,${from},${to})`])
)

// Cancelled by the next focus event so rapid tab-through doesn't stack scrolls.
let _scrollTimer: ReturnType<typeof setTimeout> | undefined

/**
 * onFocusCapture handler: scrolls the focused input/textarea into view once the
 * on-screen keyboard has opened. Telegram's webview overlays the keyboard without
 * resizing the layout viewport on iOS, so fields below the fold stay hidden.
 * Two-pass: immediate nearest-scroll (no jank) + a delayed MINIMAL nudge after
 * the iOS keyboard finishes opening (~500 ms) that reveals the field only if it
 * is actually obscured. It deliberately does NOT re-center: force-centering every
 * focused field yanked already-visible fields to mid-screen on each focus, which
 * read as the caret "jumping" between fields while typing.
 */
export function scrollFocusedIntoView(e: import('react').FocusEvent<HTMLElement>): void {
  const el = e.target as HTMLElement
  const tag = el?.tagName
  if (tag !== 'INPUT' && tag !== 'TEXTAREA' && tag !== 'SELECT') return

  clearTimeout(_scrollTimer)

  // Pass 1: bring element into the layout viewport with no animation.
  // 'nearest' avoids jarring jumps when the element is already partially visible.
  el.scrollIntoView({ behavior: 'instant' as ScrollBehavior, block: 'nearest' })

  // Pass 2: once the keyboard is fully open, nudge by the MINIMUM needed to clear
  // the sticky header (top) or the keyboard (bottom). A field already comfortably
  // in view is left exactly where it is — no re-centering, no jump.
  _scrollTimer = setTimeout(() => {
    const vh = window.visualViewport?.height ?? window.innerHeight
    const rect = el.getBoundingClientRect()
    const TOP_GAP = 56    // keep clear of the sticky header
    const BOTTOM_GAP = 20 // small breathing room above the keyboard
    let delta = 0
    if (rect.bottom > vh - BOTTOM_GAP) delta = rect.bottom - (vh - BOTTOM_GAP)
    else if (rect.top < TOP_GAP) delta = rect.top - TOP_GAP
    if (delta === 0) return // already visible — do nothing

    // Скрол-контейнер екрана — `.body`; шита модалки — `.modal-body`. Без другого
    // селектора цей прохід мовчки нічого не знаходив усередині будь-якої з 16
    // модалок і падав на грубіший `el.scrollIntoView` нижче, який не знає про
    // TOP_GAP/BOTTOM_GAP і не координується зі sticky-кнопками модалки.
    const scrollParent = el.closest('.body, .modal-body') as HTMLElement | null
    if (scrollParent) scrollParent.scrollBy({ top: delta, behavior: 'smooth' })
    else el.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
  }, 500)
}

/**
 * Пошук за КЛЮЧОВОЮ ФРАЗОЮ, а не за точним підрядком.
 *
 * Дві причини, чому підрядка мало (обидві — з реальної бази користувача):
 *  • назви довгі й зі службовими вставками — «Офіс 10 поверху ( мале крило )».
 *    Запит «офіс мале» як підрядок не збігається НІ з чим, хоч людина ввела
 *    дві правильні ознаки того самого обʼєкта;
 *  • шукають не лише за назвою — за орендарем, адресою, поверхом.
 *
 * Тому: запит ріжеться на токени по пробілах, і КОЖЕН мусить зустрітись у
 * будь-якому з полів. Порядок слів не важить, зайві слова між ними — теж.
 * Порожній запит пропускає все (фільтр вимкнено).
 */
export function matchesQuery(query: string, ...fields: (string | null | undefined)[]): boolean {
  const tokens = query.toLowerCase().split(/\s+/).filter(Boolean)
  if (tokens.length === 0) return true
  const hay = fields.filter(Boolean).join(' ').toLowerCase()
  return tokens.every((t) => hay.includes(t))
}

/**
 * Найдовший токен запиту — ним звужуємо ВИБІРКУ з бази (ilike), а повний
 * багатослівний збіг лишається на `matchesQuery` уже на клієнті. Так серверний
 * запит лишається одним ilike, але не втрачає рядки через порядок слів.
 *
 * Символи, зарезервовані фільтрами PostgREST (`,`, `(`, `)`, `*`), вирізаємо:
 * назви на кшталт «Офіс ( мале крило )» інакше ламають синтаксис `or=(...)`.
 */
export function searchPattern(query: string): string {
  const tokens = query.replace(/[,()*]/g, ' ').split(/\s+/).filter(Boolean)
  return tokens.reduce((longest, t) => (t.length > longest.length ? t : longest), '')
}


/**
 * Порядок фото — це ОБКЛАДИНКА, а не косметика.
 *
 * `photos?.[0]` править обкладинкою в пʼятьох місцях застосунку, але вбудоване
 * відношення PostgREST повертає в ДОВІЛЬНОМУ порядку: `select` його не сортує,
 * а `order` для вбудованих треба просити окремо. Публічна `/v` при цьому має
 * власний `ORDER BY ph.sort_order` у RPC — тобто обкладинка, яку бачить
 * власник, і та, яку бачить потенційний орендар, могли розходитись, і жоден
 * тест цього не бачив, бо мок віддає фікстуру в порядку її оголошення.
 *
 * Сортуємо на клієнті, а не запитом: результат тоді не залежить від того, що
 * саме віддав бекенд, і перевіряється звичайним юніт-тестом.
 */
export function withSortedPhotos<T extends { photos?: { sort_order?: number | null }[] | null }>(row: T): T {
  if (!row?.photos || row.photos.length < 2) return row
  const photos = [...row.photos].sort((a, b) => (a.sort_order ?? 0) - (b.sort_order ?? 0))
  return { ...row, photos }
}
