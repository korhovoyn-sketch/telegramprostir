
import { tr } from '@/lib/i18n'
/**
 * Верифікація того, що мутація СПРАВДІ зачепила рядки.
 *
 * PostgREST під RLS не вважає заблокований запис помилкою: `.delete()` чи
 * `.update()`, які не пройшли політику, повертають **порожній набір і NULL у
 * `error`**. Тобто «видалив» і «не мав права» на дроті виглядають однаково, і
 * клієнт за замовчуванням рапортує успіх.
 *
 * Ціна цієї неоднозначності була не теоретична: `deleteDatabase` і
 * `batchDeleteProperties` спершу стирали файли зі storage, а рядок видаляли
 * ПОТІМ. Заблокований DELETE давав тост «Базу видалено», база лишалась жива —
 * але всі фото вже були знищені безповоротно.
 *
 * Звідси правило, яке тепер тримає весь модуль: **мутація зобовʼязана
 * повернути зачеплені рядки (`.select('id')`) і довести їхню кількість**, а
 * будь-яке знищення файлів іде ЛИШЕ після доведеного видалення рядка.
 */

/** Помилка, яку `humanizeDbError` мапить у зрозуміле «немає доступу». */
export class NoRowsAffectedError extends Error {
  readonly code = '42501'
  constructor(what: string) {
    super(tr('Немає доступу: {0}', what))
    this.name = 'NoRowsAffectedError'
  }
}

/**
 * Кидає, якщо мутація не зачепила очікувану кількість рядків.
 *
 * @param rows    те, що повернув `.select(...)` після delete/update
 * @param expected скільки рядків мало бути зачеплено
 * @param what    що саме робили — іде в текст помилки
 */
export function assertAffected<T>(
  rows: T[] | null | undefined,
  expected: number,
  what: string,
): T[] {
  const got = rows?.length ?? 0
  // Строга рівність, а не `> 0`: часткове застосування пакетної операції — теж
  // провал, і мовчки лишити половину незміненою гірше, ніж сказати про це.
  if (got !== expected) throw new NoRowsAffectedError(what)
  return rows as T[]
}

/**
 * Розмір пачки для `.in(колонка, ids)`.
 *
 * PostgREST несе фільтр у РЯДКУ ЗАПИТУ навіть для UPDATE/DELETE, а UUID у
 * `in.(...)` важить ~39 байт. Шлюз Supabase ріже рядок запиту близько 8 КБ
 * (414), тобто ~200 ідентифікаторів. «Вибрати все» у базі на 300 обʼєктів
 * упиралось саме сюди, і видалити таку базу не вдавалось узагалі: попереднє
 * читання шляхів файлів падало, а воно ЗУПИНЯЄ видалення.
 */
export const IN_CHUNK = 100

export function chunked<T>(items: readonly T[], size: number = IN_CHUNK): T[][] {
  const out: T[][] = []
  for (let i = 0; i < items.length; i += size) out.push(items.slice(i, i + size))
  return out
}

interface ChunkResult<R> { data: R[] | null; error: unknown }

/**
 * Виконує запит пачками ПОСЛІДОВНО і зводить рядки. Зупиняється на першій
 * помилці й повертає її: для мутації це означає, що пачки ДО неї вже
 * застосовані — викликач показує помилку, а `assertAffected` на зведеному
 * результаті тут не допоможе, бо до нього не дійде.
 */
export async function inChunks<R>(
  ids: readonly string[],
  run: (chunk: string[]) => PromiseLike<ChunkResult<R>>,
  size: number = IN_CHUNK,
): Promise<{ data: R[]; error: unknown }> {
  const data: R[] = []
  for (const chunk of chunked(ids, size)) {
    const res = await run(chunk)
    if (res.error) return { data, error: res.error }
    if (res.data) data.push(...res.data)
  }
  return { data, error: null }
}
