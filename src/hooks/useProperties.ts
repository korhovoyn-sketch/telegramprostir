'use client'

import { useState, useCallback, useEffect, useRef } from 'react'
import { supabase } from '@/lib/supabase'
import { humanizeDbError, objectsWord, withSortedPhotos } from '@/lib/utils'
import { assertAffected, inChunks } from '@/lib/dbWrite'
import { isMissingOptionalColumn, stripOptionalKeys, stripOptionalSelect, withOptionalColumns } from '@/lib/optionalColumns'
import { readSnapshot, writeSnapshot } from '@/lib/snapshot'
import { useAppStore, useAppSlice } from '@/store/appStore'
import type { Property, PropertyStatus } from '@/types'
import { tr } from '@/lib/i18n'

// Scalar column list + the photos relation, shared across every select so the
// four query sites can't drift apart (and none falls back to select('*')).
//
// КОЛОНКА, ЯКОЇ ТУТ НЕМА, — ЦЕ КОЛОНКА, ЯКУ РЕДАГУВАННЯ СТИРАЄ. `parking_type`
// і `ev_charger` бракувало: форма префілиться з рядка ЦЬОГО select-а, тож вони
// приходили `undefined` → поля скидались у порожнє → PATCH писав `null`, і
// тост казав «Збережено». Створення при цьому працювало, тобто дефект бив саме
// по редагуванню вже заповненого паркінга.
const PROPERTY_COLUMNS = `
  id, db_id, owner_id, name, floor, status,
  area_useful, area_total, area_basis, folder_id, rent_type, rent_rate, utilities_rate,
  has_parking, parking_spaces, parking_type, ev_charger, description,
  address, utilities,
  sale_price, tenant_name, landlord_name, lease_start_date, lease_end_date,
  sort_order, created_at, updated_at
`
/**
 * Наступний `sort_order` — від МАКСИМУМУ наявних, а не від їхньої кількості.
 *
 * Третє входження цього рецепта (форма обʼєкта, перенос у базу, імпорт), тож
 * він тут, а не скопійований учетверте. Довжина списку годиться лише поки
 * порядок ніхто не міняв: після ручного «Змінити порядок» значення стають
 * 100, 500, 9000 — і нові рядки, пораховані від `length`, ВКЛИНЮЮТЬСЯ в
 * середину, а то й колідують із наявними.
 */
export const nextSortBase = (properties: { sort_order?: number | null }[]): number =>
  Math.max(0, ...properties.map((p) => p.sort_order ?? 0))

export const PROPERTY_WITH_PHOTOS = `${PROPERTY_COLUMNS}, photos:property_photos(id, storage_path, sort_order)`

// loadProperties/loadSingleProperty additionally pull the view relation so the
// card can show a view count; create/update don't need it (a fresh row has none).
const PROPERTY_SELECT = `${PROPERTY_WITH_PHOTOS}, views:property_views(id)`

// Deploy-order safety: колонки, яких може ще не бути в базі (043, 064), і
// ретрай без них — у `lib/optionalColumns`. Там же пояснення, чому ретрай
// мусить стояти на КОЖНОМУ запиті, що їх згадує, а не лише на читанні.
const PROPERTY_SELECT_PRE043 = stripOptionalSelect(PROPERTY_SELECT)
export const PROPERTY_WITH_PHOTOS_PRE043 = stripOptionalSelect(PROPERTY_WITH_PHOTOS)
// `.select().single()` мусить повернути обʼєкт, але проксі/мок може віддати
// масив. Без розгортання рядок у списку став би масивом — і екран падав із
// «Cannot read properties of undefined» замість того, щоб просто оновитись.
function one<T>(data: unknown): T {
  return (Array.isArray(data) ? data[0] : data) as T
}

/**
 * PATCH одного обʼєкта з ретраєм без опційних колонок — і в тілі, і в
 * `select=`. Без ретраю бекенд без 064 відмовляв КОЖНОМУ збереженню: форма
 * обʼєкта, «Здати в оренду», «Звільнити» — усе йде сюди.
 */
function updateRow(id: string, payload: Partial<Property>, ifUnchangedSince?: string) {
  return withOptionalColumns((pre) => {
    const body = { ...payload, updated_at: new Date().toISOString() }
    const patch = pre ? stripOptionalKeys(body) : body
    const cols = pre ? PROPERTY_WITH_PHOTOS_PRE043 : PROPERTY_WITH_PHOTOS
    // Оптимістична конкурентність: запис лише якщо рядок з моменту читання не
    // змінювали. Мітка йде РЯДКОМ, як її віддав сервер: розбір у Date обрізав
    // би мікросекунди до мілісекунд, і рівність не зійшлась би ніколи. Дві
    // гілки, а не умовне `.eq` посеред ланцюга: гард `mutation-discipline`
    // читає ланцюг цілком і мусить бачити в ньому `.select()`.
    return ifUnchangedSince
      ? supabase.from('properties').update(patch).eq('id', id).eq('updated_at', ifUnchangedSince).select(cols).single()
      : supabase.from('properties').update(patch).eq('id', id).select(cols).single()
  })
}

/**
 * 0 рядків від PostgREST — це дві різні речі, нерозрізненні на дроті: рядок
 * змінили, поки форма була відкрита (конфлікт), або запис заблокувала RLS.
 * Розрізняє лише наступне читання: рядок видно з ІНШОЮ міткою — конфлікт;
 * не видно, або мітка та сама, — відмова, і перезаписувати там нічого.
 */
async function findConflict(id: string, since: string): Promise<string | null> {
  const { data, error } = await supabase
    .from('properties')
    .select('updated_at')
    .eq('id', id)
    .maybeSingle()
  if (error || !data) return null
  return data.updated_at !== since ? data.updated_at : null
}

export function useProperties(dbId?: string) {
  const [loading, setLoading] = useState(false)
  // Запис — окремий прапорець, а не той самий `loading`. Форма вантажить список
  // (тихе оновлення з кешу) і зберігає ОДНОЧАСНО, тож `finally` завантаження,
  // що доїхало посеред збереження, гасив спінер кнопки: запит ще летів, а
  // кнопка знову була активна — другий тап слав ДРУГИЙ insert (два обʼєкти).
  // Назовні це й далі один `loading`: споживачам не треба знати, що саме йде.
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [properties, setProperties] = useState<Property[]>([])
  const { showToast, navigate, backThenReplace } = useAppSlice('showToast', 'navigate', 'backThenReplace')
  const userId = useAppStore((s) => s.user?.id)

  // Mirror of `properties` for reading inside stable callbacks — screens
  // re-run their load effect off the callback identity, so loadProperties
  // must not depend on the list itself.
  const propertiesRef = useRef(properties)
  useEffect(() => { propertiesRef.current = properties }, [properties])

  // db_id, для якого `properties` — ПОВНИЙ список (а не один рядок із
  // loadSingleProperty). Тільки такий стан можна писати в SWR-кеш.
  const fullListDbIdRef = useRef<string | null>(null)

  // Кеш мусить переживати мутації, а не лише завантаження. Доки цього не було,
  // після збереження в кеші лишалося СТАРЕ значення: наступний екран малював
  // його першим, а форма редагування з нього ж робила префіл — користувач бачив
  // «зміни не зберігаються». Ефект тримає кеш синхронним з будь-якою мутацією,
  // тож новий мутатор не може про це забути.
  useEffect(() => {
    if (!userId || properties.some((p) => p._stale)) return
    const full = fullListDbIdRef.current
    if (full) { writeSnapshot(`props:${full}`, userId, properties); return }
    // Екран деталей тримає ОДИН рядок (loadSingleProperty), але теж його мутує
    // (здати/звільнити, ставки). Вливаємо рядок у кеш списку його бази, щоб
    // список не намалював стару картку.
    for (const p of properties) {
      if (!p.db_id) continue
      const key = `props:${p.db_id}`
      const cached = readSnapshot<Property[]>(key, userId)
      const i = cached?.findIndex((c) => c.id === p.id) ?? -1
      if (!cached || i === -1) continue
      const next = [...cached]
      next[i] = { ...cached[i], ...p }
      writeSnapshot(key, userId, next)
    }
  }, [properties, userId])

  // Пікери (`folder-picker`, `db-picker`) мутують обʼєкти з ВЛАСНОГО екземпляра
  // хука, де списку немає взагалі — ефект вище там не пише нічого. А список,
  // куди вони повертають, перемонтовується і малює спершу КЕШ: тост казав
  // «1 обʼєкт без папки», а картка стояла в старій папці, доки не доїде запит
  // (на LTE — секунди, без мережі — назавжди). Тому такі мутації правлять кеш
  // бази самі. Гард — `folder-moves.spec.ts`.
  const patchListSnapshot = useCallback((targetDbId: string, fn: (rows: Property[]) => Property[]) => {
    if (!userId) return
    const key = `props:${targetDbId}`
    const cached = readSnapshot<Property[]>(key, userId)
    if (cached) writeSnapshot(key, userId, fn(cached))
  }, [userId])

  const loadProperties = useCallback(async (id?: string) => {
    const targetDbId = id || dbId
    if (!targetDbId) return

    // Stale-while-revalidate: screens remount on every navigation, so without
    // this every visit opens on a skeleton. Paint the last known list
    // instantly and refresh silently in the background.
    let painted = propertiesRef.current.length > 0
    if (!painted && userId) {
      const cached = readSnapshot<Property[]>(`props:${targetDbId}`, userId)
      if (cached?.length) {
        fullListDbIdRef.current = targetDbId
        setProperties(cached.map((p) => ({ ...p, _stale: true })))
        painted = true
      }
    }
    if (!painted) setLoading(true)
    setError(null)
    try {
      const primary = await supabase
        .from('properties')
        .select(PROPERTY_SELECT)
        .eq('db_id', targetDbId)
        .order('sort_order', { ascending: true })
        .order('created_at', { ascending: true })

      let rows = primary.data as unknown as Record<string, unknown>[] | null
      let err = primary.error
      if (err && isMissingOptionalColumn(err)) {
        const fb = await supabase
          .from('properties')
          .select(PROPERTY_SELECT_PRE043)
          .eq('db_id', targetDbId)
          .order('sort_order', { ascending: true })
          .order('created_at', { ascending: true })
        rows = fb.data as unknown as Record<string, unknown>[] | null
        err = fb.error
      }
      if (err) throw err
      const mapped = (rows ?? []).map((p) => {
        const { views, ...rest } = p as Record<string, unknown>
        return withSortedPhotos({ ...rest, _view_count: (views as unknown[])?.length ?? 0 } as { photos?: { sort_order?: number | null }[] | null })
      })
      fullListDbIdRef.current = targetDbId
      setProperties(mapped as unknown as Property[])
    } catch (e) {
      const msg = humanizeDbError(e)
      setError(msg)
      showToast({ type: 'error', title: tr('Помилка завантаження'), subtitle: msg })
    } finally {
      setLoading(false)
    }
  }, [dbId, userId, showToast])

  const loadSingleProperty = useCallback(async (propertyId: string) => {
    // Той самий SWR, що й у списку: екран обʼєкта перемонтовується на кожному вході, і без цього
    // щоразу стояв на спінері, доки не доїде запит — після «Зберегти» це ~2 с порожнього екрана
    // (запис власника), хоча свіжий рядок уже лежить у кеші списку бази (його туди пише мутація).
    let painted = propertiesRef.current.some((p) => p.id === propertyId)
    if (!painted && userId && dbId) {
      const cached = readSnapshot<Property[]>(`props:${dbId}`, userId)?.find((p) => p.id === propertyId)
      if (cached) {
        fullListDbIdRef.current = null
        setProperties([{ ...cached, _stale: true }])
        painted = true
      }
    }
    if (!painted) setLoading(true)
    setError(null)
    try {
      const primary = await supabase
        .from('properties')
        .select(PROPERTY_SELECT)
        .eq('id', propertyId)
        .single()

      let row = primary.data as unknown as Record<string, unknown> | null
      let err = primary.error
      if (err && isMissingOptionalColumn(err)) {
        const fb = await supabase
          .from('properties')
          .select(PROPERTY_SELECT_PRE043)
          .eq('id', propertyId)
          .single()
        row = fb.data as unknown as Record<string, unknown> | null
        err = fb.error
      }
      // Рієлтор обʼєкта в `properties` не бачить (082): його рядок — у
      // представленні без орендаря. Друга спроба лише на «рядка немає», тож
      // власник, редактор і гість платять за неї нічим.
      if (err?.code === 'PGRST116') {
        const viaRealtor = await withOptionalColumns((pre) => supabase
          .from('properties_realtor')
          .select(pre ? PROPERTY_SELECT_PRE043 : PROPERTY_SELECT)
          .eq('id', propertyId)
          .single())
        if (!viaRealtor.error) { row = viaRealtor.data as unknown as Record<string, unknown> | null; err = null }
      }
      if (err) throw err
      const { views, ...rest } = row as Record<string, unknown>
      const mapped = withSortedPhotos({ ...rest, _view_count: (views as unknown[])?.length ?? 0 } as unknown as Property)
      // Один рядок — не повний список бази: кеш списку з нього писати НЕ можна.
      fullListDbIdRef.current = null
      setProperties([mapped])
    } catch (e) {
      const msg = humanizeDbError(e)
      setError(msg)
      showToast({ type: 'error', title: tr('Помилка завантаження'), subtitle: msg })
    } finally {
      setLoading(false)
    }
  }, [showToast, userId, dbId])

  const createProperty = useCallback(async (
    payload: Omit<Property, 'id' | 'owner_id' | 'created_at' | 'updated_at' | 'photos'>
  ) => {
    if (!userId) return
    setSaving(true)
    try {
      // Дані належать власнику БАЗИ: коли створює член команди, owner_id має
      // бути власників, інакше RLS-власницькі перевірки далі по системі
      // почнуть «губити» обʼєкт (і WITH CHECK редакторської політики це
      // однаково вимагає).
      const dbOwner = useAppStore.getState().databases.find(d => d.id === payload.db_id)?.owner_id
      const row = { ...payload, owner_id: dbOwner ?? userId }
      const primary = await supabase
        .from('properties')
        .insert(row)
        .select(PROPERTY_WITH_PHOTOS)
        .single()

      let created = primary.data as unknown as Property | null
      let err = primary.error
      if (err && isMissingOptionalColumn(err)) {
        const pre043 = stripOptionalKeys(row)
        const fb = await supabase
          .from('properties')
          .insert(pre043)
          .select(PROPERTY_WITH_PHOTOS_PRE043)
          .single()
        created = fb.data as unknown as Property | null
        err = fb.error
      }
      if (err) throw err
      // У КІНЕЦЬ: там він і стане після перезавантаження (sort_order — далі за
      // максимум). На початку він стояв лише до першого оновлення списку.
      setProperties((prev) => [...prev, created as Property])
      showToast({ type: 'success', title: tr('Обʼєкт додано') })
      backThenReplace('db-objects', { dbId: payload.db_id })
      return true
    } catch (e) {
      showToast({ type: 'error', title: tr('Помилка'), subtitle: humanizeDbError(e) })
      return false
    } finally {
      setSaving(false)
    }
  }, [userId, showToast, backThenReplace])

  // Bulk create — one INSERT for the whole batch (e.g. 10 parking spots at
  // once), so it's a single round-trip and either all rows land or none.
  const createProperties = useCallback(async (
    payloads: Omit<Property, 'id' | 'owner_id' | 'created_at' | 'updated_at' | 'photos'>[]
  ): Promise<boolean> => {
    if (!userId || payloads.length === 0) return false
    setSaving(true)
    try {
      const dbOwner = useAppStore.getState().databases.find(d => d.id === payloads[0].db_id)?.owner_id
      const rows = payloads.map(p => ({ ...p, owner_id: dbOwner ?? userId }))
      const primary = await supabase
        .from('properties')
        .insert(rows)
        .select(PROPERTY_WITH_PHOTOS)

      let created = primary.data as unknown as Property[] | null
      let err = primary.error
      if (err && isMissingOptionalColumn(err)) {
        // ОБИДВІ колонки, а не лише `folder_id`: для масиву supabase-js будує
        // `columns=` з `Object.keys`, тож `landlord_name` зі значенням
        // `undefined` теж потрапляв туди — і масове створення падало без 064
        // навіть із порожнім полем орендодавця.
        const pre043 = rows.map(stripOptionalKeys)
        const fb = await supabase
          .from('properties')
          .insert(pre043)
          .select(PROPERTY_WITH_PHOTOS_PRE043)
        created = fb.data as unknown as Property[] | null
        err = fb.error
      }
      if (err) throw err
      setProperties((prev) => [...((created ?? []) as Property[]), ...prev])
      showToast({ type: 'success', title: tr('Додано {0} {1}', payloads.length, objectsWord(payloads.length)) })
      backThenReplace('db-objects', { dbId: payloads[0].db_id })
      return true
    } catch (e) {
      showToast({ type: 'error', title: tr('Помилка'), subtitle: humanizeDbError(e) })
      return false
    } finally {
      setSaving(false)
    }
  }, [userId, showToast, backThenReplace])

  const updateProperty = useCallback(async (
    id: string,
    payload: Partial<Property>,
    opts?: {
      optimistic?: boolean
      silent?: boolean
      errorTitle?: string
      /** `updated_at`, який форма прочитала при відкритті: запис іде лише якщо рядок не змінювали. */
      ifUnchangedSince?: string
      /** Рядок змінили. Викликач отримує нову мітку і САМ показує повідомлення (йому потрібна дія «Перезаписати»). */
      onConflict?: (currentUpdatedAt: string) => void
    },
  ): Promise<boolean> => {
    // Optimistic path: apply locally right away, sync in the background,
    // roll back on failure. Used for one-tap status changes (free/rent) so
    // the UI never blocks on the network.
    if (opts?.optimistic) {
      // Відкат ЛИШЕ свого рядка, а не знімок УСЬОГО списку. Зі знімком два
      // паралельні мутейти затирали одне одного: B стартує вже після
      // оптимістичної правки A, тож `prevList` у B її містить — і невдача A
      // повертала список у стан, де змін B немає, включно з тими, що вже
      // ЗАКОМІЧЕНІ на сервері. На LTE це досяжно двома тапами поспіль.
      const prevItem = propertiesRef.current.find((p) => p.id === id)
      setProperties((prev) => prev.map((p) => (p.id === id ? ({ ...p, ...payload } as Property) : p)))
      try {
        const { data, error } = await updateRow(id, payload)
        if (error) throw error
        // Сортування ОБОВʼЯЗКОВЕ і тут: цей — оптимістичний — шлях досягається
        // зі «Здати в оренду», «Звільнити обʼєкт» і undo, тобто зі звичайного
        // перемикання статусу. Без нього несортований масив їде прямо в стор і
        // у SWR-снапшот, а `photos[0]` на героєві обʼєкта — це обкладинка:
        // перемикання статусу мовчки міняло б її. Сусідній рядок нижче фікс
        // отримав, цей — ні; клас закриває гард `photo-order.test.ts`.
        const updated = withSortedPhotos(one<Property>(data))
        setProperties((prev) => prev.map((p) => (
          p.id === id ? ({ ...updated, _view_count: (p as Property & { _view_count?: number })._view_count } as Property) : p
        )))
        if (!opts.silent) showToast({ type: 'success', title: tr('Збережено') })
        return true
      } catch (e) {
        if (prevItem) setProperties((prev) => prev.map((p) => (p.id === id ? prevItem : p)))
        showToast({ type: 'error', title: tr('Не збереглося — повернуто як було'), subtitle: humanizeDbError(e) })
        return false
      }
    }

    setSaving(true)
    try {
      const { data, error } = await updateRow(id, payload, opts?.ifUnchangedSince)

      if (error) {
        if (opts?.ifUnchangedSince && opts.onConflict && (error as { code?: string }).code === 'PGRST116') {
          const latest = await findConflict(id, opts.ifUnchangedSince)
          if (latest) {
            opts.onConflict(latest)
            return false
          }
        }
        throw error
      }
      const updated = withSortedPhotos(one<Property>(data))
      setProperties((prev) => prev.map((p) => (p.id === id ? updated : p)))
      if (!opts?.silent) showToast({ type: 'success', title: tr('Збережено') })
      return true
    } catch (e) {
      // Заголовок — від викликача, ПРИЧИНА — завжди звідси. Раніше екран
      // показував власний тост поверх цього, а стор тримає ОДИН тост: людина
      // читала «Не вдалося здати в оренду» і не дізнавалась чому.
      showToast({ type: 'error', title: opts?.errorTitle ?? tr('Помилка'), subtitle: humanizeDbError(e) })
      return false
    } finally {
      setSaving(false)
    }
  }, [showToast])

  const deleteProperty = useCallback(async (id: string, dbId: string) => {
    setSaving(true)
    try {
      // Спершу ЧИТАЄМО шляхи (після каскаду їх не дістати), потім видаляємо
      // рядок і доводимо це, і лише тоді чистимо storage — див. lib/dbWrite.ts.
      const [{ data: photos, error: photosErr }, { data: docs, error: docsErr }] = await Promise.all([
        supabase.from('property_photos').select('storage_path').eq('property_id', id),
        supabase.from('property_files').select('storage_path').eq('property_id', id),
      ])
      // Шляхи не прочитались — НЕ видаляємо. Після каскаду їх не дістати, а
      // бакет фото ПУБЛІЧНИЙ: знімки лишились би доступні за URL, роздані на
      // /v, без жодного способу їх знайти й прибрати.
      if (photosErr) throw photosErr
      if (docsErr) throw docsErr

      const { data: deleted, error } = await supabase
        .from('properties')
        .delete()
        .eq('id', id)
        .select('id')
      if (error) throw error
      assertAffected(deleted, 1, tr('видалення обʼєкта'))

      // Файли прибирає СЕРВЕР — тригер 077, у тій самій транзакції, що й
      // видалення рядка. Цей виклик після каскаду зазвичай не знаходить нічого:
      // політика сховища питає про обʼєкт, якого вже немає. Він лишається
      // безпечним запасним шляхом — порядок «спершу рядок» тримається.
      if (photos && photos.length > 0) {
        await supabase.storage.from('photos').remove(photos.map((p) => p.storage_path))
      }
      if (docs && docs.length > 0) {
        await supabase.storage.from('property-files').remove(docs.map((d) => d.storage_path))
      }

      setProperties((prev) => prev.filter((p) => p.id !== id))
      showToast({ type: 'success', title: tr('Обʼєкт видалено') })
      // backThenReplace, не navigate: видалення відкривається ЛИШЕ з форми
      // редагування, куди заходять з property-detail того ж обʼєкта — просте
      // navigate лишило б і деталі, і форму цього вже неіснуючого обʼєкта в
      // history, і Back після видалення повертав би на мертвий екран.
      backThenReplace('db-objects', { dbId })
    } catch (e) {
      showToast({ type: 'error', title: tr('Помилка'), subtitle: humanizeDbError(e) })
    } finally {
      setSaving(false)
    }
  }, [showToast, backThenReplace])

  const batchDeleteProperties = useCallback(async (ids: string[]) => {
    if (ids.length === 0) return
    setSaving(true)
    try {
      // Читаємо шляхи → видаляємо рядки й доводимо це → лише тоді чистимо
      // storage. Зворотний порядок знищував фото навіть тоді, коли RLS не дав
      // видалити жодного рядка (див. lib/dbWrite.ts).
      const [{ data: photos, error: photosErr }, { data: docs, error: docsErr }] = await Promise.all([
        inChunks<{ storage_path: string }>(ids, (c) => supabase.from('property_photos').select('storage_path').in('property_id', c)),
        inChunks<{ storage_path: string }>(ids, (c) => supabase.from('property_files').select('storage_path').in('property_id', c)),
      ])
      // Див. deleteProperty: без шляхів видалення лишило б фото в публічному бакеті.
      if (photosErr) throw photosErr
      if (docsErr) throw docsErr

      const { data: deleted, error } = await inChunks<{ id: string }>(ids, (c) => supabase
        .from('properties')
        .delete()
        .in('id', c)
        .select('id'))
      if (error) throw error
      assertAffected(deleted, ids.length, tr('видалення обʼєктів'))

      // Файли прибирає СЕРВЕР — тригер 077, у тій самій транзакції, що й
      // видалення рядка. Цей виклик після каскаду зазвичай не знаходить нічого:
      // політика сховища питає про обʼєкт, якого вже немає. Він лишається
      // безпечним запасним шляхом — порядок «спершу рядок» тримається.
      if (photos && photos.length > 0) {
        await supabase.storage.from('photos').remove(photos.map(p => p.storage_path))
      }
      if (docs && docs.length > 0) {
        await supabase.storage.from('property-files').remove(docs.map(d => d.storage_path))
      }
      setProperties(prev => prev.filter(p => !ids.includes(p.id)))
      showToast({ type: 'success', title: tr('Видалено {0} {1}', ids.length, objectsWord(ids.length)) })
    } catch (e) {
      showToast({ type: 'error', title: tr('Помилка видалення'), subtitle: humanizeDbError(e) })
    } finally {
      setSaving(false)
    }
  }, [showToast])

  const batchUpdateStatus = useCallback(async (ids: string[], status: PropertyStatus) => {
    if (ids.length === 0) return
    try {
      // «Вільно» мусить прибрати й ОРЕНДАРЯ з датами — рівно як одиночний шлях
      // (`handleFreeProperty`). Інакше обʼєкт лишався «вільним» із живим
      // орендарем і договором, і ця суміш їхала в експорт та в публічну /v.
      const cleared = status === 'free'
        ? { tenant_name: null, lease_start_date: null, lease_end_date: null }
        : {}
      const updatedAt = new Date().toISOString()
      const { data: updated, error } = await inChunks<{ id: string }>(ids, (c) => supabase
        .from('properties')
        .update({ status, ...cleared, updated_at: updatedAt })
        .in('id', c)
        .select('id'))
      if (error) throw error
      assertAffected(updated, ids.length, tr('зміну статусу'))
      setProperties(prev => prev.map(p => ids.includes(p.id) ? { ...p, status, ...cleared } : p))
      const label: Record<PropertyStatus, string> = { free: tr('Вільно'), occupied: tr('Зайнято'), for_sale: tr('Продаж') }
      showToast({ type: 'success', title: `${ids.length} ${objectsWord(ids.length)} — ${label[status]}` })
    } catch (e) {
      showToast({ type: 'error', title: tr('Помилка'), subtitle: humanizeDbError(e) })
    }
  }, [showToast])

  // Move one or more objects into a folder (folderId = null → ungroup).
  const moveToFolder = useCallback(async (ids: string[], folderId: string | null): Promise<boolean> => {
    if (ids.length === 0) return false
    // Той самий per-item відкат, що в `updateProperty`: повертаємо `folder_id`
    // лише зачепленим рядкам, не чіпаючи сусідні оптимістичні правки.
    const prevFolders = new Map(propertiesRef.current.map((p) => [p.id, p.folder_id]))
    setProperties(prev => prev.map(p => ids.includes(p.id) ? { ...p, folder_id: folderId } : p))
    try {
      const updatedAt = new Date().toISOString()
      const { data: moved, error } = await inChunks<{ id: string }>(ids, (c) => supabase
        .from('properties')
        .update({ folder_id: folderId, updated_at: updatedAt })
        .in('id', c)
        .select('id'))
      if (error) throw error
      assertAffected(moved, ids.length, tr('переміщення в папку'))
      if (dbId) patchListSnapshot(dbId, (rows) => rows.map((p) => ids.includes(p.id) ? { ...p, folder_id: folderId, updated_at: updatedAt } : p))
      showToast({
        type: 'success',
        title: folderId
          ? tr('{0} {1} переміщено', ids.length, objectsWord(ids.length))
          : tr('{0} {1} без папки', ids.length, objectsWord(ids.length)),
      })
      return true
    } catch (e) {
      setProperties(prev => prev.map(p => (
        ids.includes(p.id) ? { ...p, folder_id: prevFolders.get(p.id) ?? null } : p
      )))
      showToast({ type: 'error', title: tr('Не вдалося перемістити'), subtitle: humanizeDbError(e) })
      return false
    }
  }, [showToast, dbId, patchListSnapshot])

  // Перенести обʼєкти в ІНШУ базу. Три речі, які мусять статися разом:
  //  • folder_id скидається — папка належить базі-джерелу, інакше обʼєкт у новій
  //    базі посилався б на чужу папку і зник би з її списку;
  //  • owner_id стає власником БАЗИ-приймача (той самий інваріант, що в create:
  //    RLS WITH CHECK редакторської політики це вимагає, і редактор не має
  //    привласнювати рядки собі);
  //  • sort_order дописується в кінець приймача, інакше перенесені вклинюються
  //    в середину за старими номерами.
  const moveToDatabase = useCallback(async (
    ids: string[],
    targetDbId: string,
    targetOwnerId: string,
    targetName: string,
  ): Promise<boolean> => {
    if (ids.length === 0) return false
    const prevList = propertiesRef.current
    setProperties((prev) => prev.filter((p) => !ids.includes(p.id)))
    try {
      const updatedAt = new Date().toISOString()
      const { data: moved, error } = await inChunks<{ id: string }>(ids, (c) => withOptionalColumns((pre) => {
        const body = { db_id: targetDbId, owner_id: targetOwnerId, folder_id: null, updated_at: updatedAt }
        return supabase.from('properties').update(pre ? stripOptionalKeys(body) : body).in('id', c).select('id')
      }))
      if (error) throw error
      assertAffected(moved, ids.length, tr('перенесення в іншу базу'))
      // Джерело втрачає рядки, приймач — отримує. Приймачеві вони дописуються в
      // кінець, як і на сервері нижче; кеш, якого ще нема, не створюємо.
      if (dbId) {
        const src = userId ? readSnapshot<Property[]>(`props:${dbId}`, userId) : null
        const movedRows = (src ?? []).filter((p) => ids.includes(p.id))
          .map((p) => ({ ...p, db_id: targetDbId, owner_id: targetOwnerId, folder_id: null, updated_at: updatedAt }))
        patchListSnapshot(dbId, (rows) => rows.filter((p) => !ids.includes(p.id)))
        if (movedRows.length) patchListSnapshot(targetDbId, (rows) => [...rows.filter((p) => !ids.includes(p.id)), ...movedRows])
      }

      // Порядок — окремим, НЕобовʼязковим кроком: сам перенос уже стався одним
      // запитом (усе або нічого), а невдале перенумерування зіпсує лише порядок.
      try {
        const { data: tail } = await supabase
          .from('properties')
          .select('sort_order')
          .eq('db_id', targetDbId)
          .order('sort_order', { ascending: false })
          .limit(1)
        const base = Math.max(0, (tail?.[0]?.sort_order as number | undefined) ?? 0)
        await Promise.all(ids.map((id, i) =>
          supabase.from('properties').update({ sort_order: base + (i + 1) * 100 }).eq('id', id)))
      } catch { /* порядок — не критично */ }

      showToast({
        type: 'success',
        title: tr('{0} {1} у базі «{2}»', ids.length, objectsWord(ids.length), targetName),
        actionLabel: tr('Відкрити'),
        onAction: () => navigate('db-objects', { dbId: targetDbId }),
      })
      return true
    } catch (e) {
      setProperties(prevList)
      showToast({ type: 'error', title: tr('Не вдалося перенести'), subtitle: humanizeDbError(e) })
      return false
    }
  }, [showToast, navigate, dbId, userId, patchListSnapshot])

  const reorderProperty = useCallback(async (id: string, direction: 'up' | 'down') => {
    const idx = properties.findIndex(p => p.id === id)
    if (idx === -1) return
    const neighborIdx = direction === 'up' ? idx - 1 : idx + 1
    if (neighborIdx < 0 || neighborIdx >= properties.length) return

    try {
      // Перенумерувати ВСІХ перед обміном, якщо в когось немає sort_order АБО
      // є дублікати: обмін двох однакових значень — це no-op, і стрілка для
      // такої пари не працювала б ніколи. Дублікати виникають легко — два
      // редактори створюють обʼєкт одночасно від того самого локального максимуму.
      let base = properties
      const orders = properties.map(p => p.sort_order)
      if (orders.some(o => !o) || new Set(orders).size !== orders.length) {
        base = properties.map((p, i) => ({ ...p, sort_order: (i + 1) * 100 }))
        const results = await Promise.all(
          base.map(p => supabase.from('properties').update({ sort_order: p.sort_order }).eq('id', p.id).select('id'))
        )
        for (const r of results) {
          if (r.error) throw r.error
          assertAffected(r.data, 1, tr('зміну порядку'))
        }
      }

      const a = base[idx]
      const b = base[neighborIdx]

      // Optimistic swap
      const next = base
        .map(p =>
          p.id === a.id ? { ...p, sort_order: b.sort_order } :
          p.id === b.id ? { ...p, sort_order: a.sort_order } : p
        )
        .sort((x, y) => (x.sort_order ?? 0) - (y.sort_order ?? 0) || x.created_at.localeCompare(y.created_at))
      setProperties(next)

      // `.select('id')` + assertAffected, як і в кожної сусідньої мутації цього
      // хука: під RLS заблокований UPDATE повертає порожній набір і NULL у
      // `error`, тобто «переставив» і «не мав права» на дроті нерозрізненні.
      // Без цього редактор, чий доступ відкликали посеред роботи, бачив би
      // переставлений список, який мовчки повертається на місце при наступному
      // завантаженні. Це була ЄДИНА мутація тут без такого доведення.
      const [swapA, swapB] = await Promise.all([
        supabase.from('properties').update({ sort_order: b.sort_order }).eq('id', a.id).select('id'),
        supabase.from('properties').update({ sort_order: a.sort_order }).eq('id', b.id).select('id'),
      ])
      if (swapA.error) throw swapA.error
      if (swapB.error) throw swapB.error
      assertAffected(swapA.data, 1, tr('зміну порядку'))
      assertAffected(swapB.data, 1, tr('зміну порядку'))
    } catch (e) {
      setProperties(properties) // rollback
      showToast({ type: 'error', title: tr('Не вдалося зберегти порядок'), subtitle: humanizeDbError(e) })
    }
  }, [properties, showToast])

  const deletePhoto = useCallback(async (photoId: string, storagePath: string) => {
    try {
      // Рядок ПЕРШИМ і з доказом, файл — після. Сусіди в цьому ж файлі
      // (`deleteProperty`, `batchDeleteProperties`) давно на цьому порядку;
      // `deletePhoto` лишалась єдиним винятком. Зворотний порядок знищував
      // знімок навіть тоді, коли політика не пускала видалити рядок, — і
      // власник діставав вічно биту картинку без жодної помилки.
      const { data, error } = await supabase
        .from('property_photos').delete().eq('id', photoId).select('id')
      if (error) throw error
      assertAffected(data, 1, tr('видалення фото'))
      // Стан оновлюємо ОДРАЗУ після доведеного видалення рядка: саме рядок є
      // джерелом правди для застосунку, і він уже знесений. Якщо кинути тут
      // виняток через storage, фото лишиться намальованим при мертвому рядку.
      setProperties((prev) => prev.map((p) => ({
        ...p,
        photos: p.photos?.filter((ph) => ph.id !== photoId),
      })))

      // Storage-аналог `assertAffected`, і саме ДОВЖИНА, а не `error`.
      // `storage.remove()` на схований політикою обʼєкт повертає ПОРОЖНІЙ
      // масив і `error: null` — тобто «стер» і «не мав права» тут так само
      // нерозрізненні, як у PostgREST під RLS (правило 8). Попередня редакція
      // перевіряла `error` і мала коментар, що ловить мовчазну відмову; не
      // ловила.
      //
      // Бакет `photos` ПУБЛІЧНИЙ, тож осиротілий файл лишається доступним за
      // своїм URL — тут це не «нешкідливий сміттєвий файл» (пор. правило 9,
      // писане про приватний бакет), а знімок, який власник вважає видаленим.
      // Тому кажемо прямо, замість мовчати.
      const { data: removed, error: rmErr } = await supabase.storage
        .from('photos').remove([storagePath])
      if (rmErr || (removed?.length ?? 0) !== 1) {
        showToast({
          type: 'error',
          title: tr('Фото прибрано, але файл лишився'),
          subtitle: tr('Спробуйте ще раз пізніше — знімок може бути доступним за прямим посиланням'),
        })
      }
    } catch (e) {
      showToast({ type: 'error', title: tr('Помилка видалення фото'), subtitle: humanizeDbError(e) })
      throw e
    }
  }, [showToast])

  return {
    loading: loading || saving,
    error,
    properties,
    loadProperties,
    loadSingleProperty,
    createProperty,
    createProperties,
    updateProperty,
    reorderProperty,
    batchDeleteProperties,
    batchUpdateStatus,
    moveToFolder,
    moveToDatabase,
    deleteProperty,
    deletePhoto,
  }
}
