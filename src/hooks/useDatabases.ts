'use client'

import { useState, useCallback } from 'react'
import { supabase } from '@/lib/supabase'
import { useAppStore, useAppSlice } from '@/store/appStore'
import { monthlyRent, basisArea, calcRentUtils, humanizeDbError } from '@/lib/utils'
import { assertAffected, inChunks } from '@/lib/dbWrite'
import { stripOptionalKeys, withOptionalColumns } from '@/lib/optionalColumns'
import { readSnapshot, writeSnapshot } from '@/lib/snapshot'
import type { Database } from '@/types'
import { tr } from '@/lib/i18n'

// Single source of truth for the databases column list — keeps loadDatabases,
// createDatabase and updateDatabase from drifting apart.
const DB_COLUMNS = 'id,owner_id,name,address,type,color,landlord_name,created_at,updated_at'
/**
 * Те саме БЕЗ токена шарингу — для баз, де користувач лише РЕДАКТОР.
 *
 * `share_token` — це публічний /v-лінк власника. Шаринг бази owner-only за
 * задумом (див. Team editors), тож редактор із цим токеном роздавав би доступ,
 * якого йому не давали, а відкликання membership цього не скасувало б:
 * ротації токенів при цьому ніхто не робить. Гірше — `writeSnapshot` кладе
 * рядок у localStorage редактора, де він переживає відкликання геть.
 */
const DB_COLUMNS_MEMBER = 'id,owner_id,name,address,type,color,landlord_name,created_at,updated_at'

/**
 * Deploy-order safety для `landlord_name` (064).
 *
 * ЦЕ НАЙРИЗИКОВАНІШЕ МІСЦЕ такої колонки в усьому застосунку: PostgREST на
 * невідому колонку віддає 400 на ВЕСЬ запит, а цей запит малює домашній
 * екран. Тобто фронт, задеплоєний раніше за міграцію, показав би не «без
 * орендодавця», а порожній застосунок.
 */
const DB_COLUMNS_PRE064 = 'id,owner_id,name,address,type,color,created_at,updated_at'
const DB_COLUMNS_MEMBER_PRE064 = 'id,owner_id,name,address,type,color,created_at,updated_at'
// `utilities_rate` тут потрібен для другої грошової цифри на екрані списку.
// Колонка з `001_schema.sql`, тобто є в КОЖНІЙ розгорнутій базі — ризику 400 на
// невідому колонку (урок 042/064) немає. Константа одна на всі чотири гілки
// селекта, включно з pre-064 фолбеками, тож правка тут покриває їх усі.
const DB_REL = 'properties(status, rent_rate, area_useful, area_total, area_basis, rent_type, utilities_rate)'
const isMissingLandlordColumn = (e: unknown): boolean => {
  const err = e as { code?: string; message?: string } | null
  return err?.code === '42703' || /landlord_name/i.test(err?.message ?? '')
}

/** Рядок обʼєкта в тому вигляді, в якому його віддає вкладений select `DB_REL`. */
export type DbPropRow = {
  status: string
  rent_rate?: number
  area_useful?: number
  area_total?: number
  area_basis?: string
  rent_type?: string
  utilities_rate?: number
}

/**
 * Експлуатаційні за місяць по ЗАЙНЯТИХ обʼєктах бази.
 *
 * Винесено з тіла хука навмисно — щоб це можна було закріпити ЧИСЛОМ у юніті:
 * `utilities_rate` — колонка з ДВОМА одиницями (для паркінга пласка СУМА, для
 * решти ставка $/м²), і розрізнити їх по самому рядку обʼєкта НЕМОЖЛИВО. Той
 * самий клас уже давав паркінгу 15 м² × 30 = $450 замість $30.
 *
 * Тип бази тут надійний, бо ітеруються рядки САМИХ БАЗ, а не читається тип зі
 * стору — саме той промах двічі давав хибну цифру на детальній обʼєкта.
 *
 * Береться `.utils`, і це не байдуже: він завжди МІСЯЧНИЙ, тоді як `.rent` для
 * `per_day` — сира ДОБОВА ставка. Підміняти ним `_monthly_income` (який іде
 * через `monthlyRent` із нормалізацією ×30) не можна.
 */
export function dbMonthlyUtils(props: DbPropRow[], dbType: string | undefined): number {
  const flat = dbType === 'parking'
  return props
    .filter((p) => p.status === 'occupied' && p.utilities_rate)
    .reduce((sum, p) => sum + calcRentUtils(
      p.area_useful, p.area_total, p.rent_rate, p.rent_type,
      p.utilities_rate, p.area_basis, flat,
    ).utils, 0)
}

export function useDatabases() {
  const [loading, setLoading] = useState(false)
  // Запис — окремий прапорець (той самий урок, що в useProperties): `finally`
  // тихого завантаження списку, що доїхав посеред створення, гасив би спінер.
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const { setDatabases, databases, showToast, backThenReplace, navigateVia } = useAppSlice('setDatabases', 'databases', 'showToast', 'backThenReplace', 'navigateVia')
  const userId = useAppStore((s) => s.user?.id)
  const setMemberDbIds = useAppStore(st => st.setMemberDbIds)

  const loadDatabases = useCallback(async () => {
    if (!userId) return

    // Stale-while-revalidate: on a cold start paint the last known list
    // immediately and refresh silently — the skeleton shows only when there
    // is truly nothing to draw. State is read via getState() so the callback
    // identity stays stable (screens re-run their effect off it).
    let painted = useAppStore.getState().databases.length > 0
    if (!painted) {
      const cached = readSnapshot<Database[]>('databases', userId)
      if (cached?.length) {
        setDatabases(cached)
        painted = true
      }
    }
    if (!painted) setLoading(true)
    setError(null)
    try {
      // Власні бази + бази, де користувач — член команди (editor).
      // Двома запитами: PostgREST не вміє OR із підзапитом, а окремий запит
      // по membership-ах дає ще й ids для canEdit-шлюзів у сторі.
      const [own, memberRes] = await Promise.all([
        supabase
          .from('databases')
          .select(`${DB_COLUMNS}, ${DB_REL}`)
          .eq('owner_id', userId)
          .order('created_at', { ascending: false }),
        supabase
          .from('db_members')
          .select('db_id')
          .eq('user_id', userId)
          .eq('status', 'active'),
      ])

      let data = own.data
      let error = own.error
      if (error && isMissingLandlordColumn(error)) {
        const fb = await supabase
          .from('databases')
          .select(`${DB_COLUMNS_PRE064}, ${DB_REL}`)
          .eq('owner_id', userId)
          .order('created_at', { ascending: false })
        // Рядок фолбека не має `landlord_name` — і це коректно: у типі
        // `Database` колонка ОПЦІЙНА, тож споживач нижче з нею й так працює
        // через `?? null`. Каст лише узгоджує два різні набори колонок.
        data = fb.data as typeof own.data
        error = fb.error
      }

      if (error) throw error

      // На бекенді без міграції 041 таблиці db_members НЕМАЄ — команда тоді
      // просто вимкнена, власні бази працюють як раніше. Але лише ВІДСУТНЯ
      // таблиця означає «команди нема»: тимчасовий 5xx чи таймаут цього
      // одного запиту раніше обнуляв memberDbIds, бази команди зникали зі
      // списку (і зі снапшота), а шлюзи редагування закривались — мовчки.
      // Тоді лишаємо попередній стан команди і кажемо про збій.
      const memberErr = memberRes.error as { code?: string } | null
      const memberTableMissing = memberErr?.code === '42P01' || memberErr?.code === 'PGRST205'
      const memberTransient = !!memberErr && !memberTableMissing
      const memberIds = memberTransient
        ? useAppStore.getState().memberDbIds
        : (memberErr ? [] : (memberRes.data ?? []))
          .map((r: { db_id: string }) => r.db_id)
          .filter((id: string) => !(data ?? []).some((d) => (d as { id: string }).id === id))
      setMemberDbIds(memberIds)

      let memberRows: typeof data = []
      // Уже оброблені рядки (з порахованими `_property_count` тощо) — повз
      // перерахунок нижче, інакше лічильники обнулились би.
      let keptMemberRows: Database[] = []
      if (memberTransient) {
        keptMemberRows = useAppStore.getState().databases.filter((d) => d._member)
        showToast({
          type: 'error',
          title: tr('Бази команди не завантажились'),
          subtitle: humanizeDbError(memberRes.error),
        })
      } else if (memberIds.length > 0) {
        const mPrimary = await supabase
          .from('databases')
          .select(`${DB_COLUMNS_MEMBER}, ${DB_REL}`)
          .in('id', memberIds)
          .order('created_at', { ascending: false })
        const mFallback = mPrimary.error && isMissingLandlordColumn(mPrimary.error)
          ? await supabase
              .from('databases')
              .select(`${DB_COLUMNS_MEMBER_PRE064}, ${DB_REL}`)
              .in('id', memberIds)
              .order('created_at', { ascending: false })
          : null
        const { data: mData, error: mErr } =
          (mFallback ?? mPrimary) as typeof mPrimary
        // Тихо ковтати цю помилку не можна: членство Є, але самі рядки баз не
        // прийшли — користувач побачив би, що бази команди просто зникли, без
        // жодного пояснення. Власні бази при цьому валити не варто, тож
        // повідомляємо тостом і малюємо те, що вдалось дістати.
        if (mErr) {
          showToast({
            type: 'error',
            title: tr('Бази команди не завантажились'),
            subtitle: humanizeDbError(mErr),
          })
        }
        // Каст свідомий: у member-рядках НЕМА `share_token`/`share_expires_at`,
        // і саме цього ми й домагались. Далі `_member: true` гейтить шаринг у
        // UI, тож відсутні поля ніде не читаються.
        memberRows = (mData ?? []) as unknown as typeof memberRows
      }

      const dbs = [
        ...(data || []),
        ...(memberRows || []).map((d) => ({ ...(d as Record<string, unknown>), _member: true })),
      ].map((d) => {
        const row = d as Record<string, unknown>
        const props = (row.properties as DbPropRow[]) ?? []
        const monthlyIncome = props
          .filter(p => p.status === 'occupied' && p.rent_rate)
          .reduce((sum, p) => {
            if (!p.rent_rate) return sum
            return sum + monthlyRent(basisArea(p.area_useful, p.area_total, p.area_basis), p.rent_rate, p.rent_type ?? 'per_m2')
          }, 0)
        const monthlyUtils = dbMonthlyUtils(props, row.type as string | undefined)
        return {
          ...row,
          properties: undefined,
          _property_count:  props.length,
          _free_count:      props.filter(p => p.status === 'free').length,
          _occupied_count:  props.filter(p => p.status === 'occupied').length,
          _monthly_income:  monthlyIncome,
          _monthly_utils:   monthlyUtils,
        }
      })

      const all = [...(dbs as unknown as Database[]), ...keptMemberRows]
      setDatabases(all)
      writeSnapshot('databases', userId, all)
    } catch (e) {
      const msg = humanizeDbError(e)
      setError(msg)
      showToast({ type: 'error', title: tr('Помилка завантаження'), subtitle: msg })
    } finally {
      setLoading(false)
    }
  }, [userId, setDatabases, setMemberDbIds, showToast])

  // `opts.navigate: false` — коли база створюється ЯК КРОК іншої дії (перенос
  // обраних обʼєктів у нову базу): тоді екран лишається на місці, а викликач
  // сам вирішує, куди вести після переносу.
  const createDatabase = useCallback(async (
    payload: Omit<Database, 'id' | 'owner_id' | 'share_token' | 'created_at' | 'updated_at'>,
    opts?: { navigate?: boolean },
  ): Promise<Database | null> => {
    if (!userId) return null
    setSaving(true)
    try {
      // Ретрай без `landlord_name` — той самий, що вже стояв на ЧИТАННІ списку
      // баз. Без нього бекенд без 064 не давав створити ЖОДНОЇ бази.
      const { data, error } = await withOptionalColumns((pre) => {
        const row = { ...payload, owner_id: userId }
        return supabase
          .from('databases')
          .insert(pre ? stripOptionalKeys(row) : row)
          .select(pre ? DB_COLUMNS_PRE064 : DB_COLUMNS)
          .single()
      })

      if (error) throw error
      // Через `unknown`: умовний `select` парсер типів supabase-js не розбирає.
      const created = data as unknown as Database

      setDatabases([created, ...databases])
      showToast({ type: 'success', title: tr('Базу створено') })
      // НЕ backThenReplace: форму відкривають зі списку баз (або з порожнього
      // стану), і він зняв би зі стека сам список — «‹ Бази» в шапці нової бази
      // не вела б нікуди. Дім — завжди список: порожній стан після створення
      // вже неправдивий.
      if (opts?.navigate !== false) navigateVia('db-list', 'db-objects', { dbId: created.id })
      return created
    } catch (e) {
      showToast({ type: 'error', title: tr('Помилка'), subtitle: humanizeDbError(e) })
      return null
    } finally {
      setSaving(false)
    }
  }, [userId, databases, setDatabases, showToast, navigateVia])

  const updateDatabase = useCallback(async (id: string, payload: Partial<Database>) => {
    setSaving(true)
    try {
      // `.single()` уже сам падає, коли рядків нуль (PGRST116), тож окремий
      // assertAffected тут зайвий — мовчазного провалу на цьому шляху немає.
      const { data, error } = await withOptionalColumns((pre) => {
        const body = { ...payload, updated_at: new Date().toISOString() }
        return supabase
          .from('databases')
          .update(pre ? stripOptionalKeys(body) : body)
          .eq('id', id)
          .select(pre ? DB_COLUMNS_PRE064 : DB_COLUMNS)
          .single()
      })

      if (error) throw error

      setDatabases(databases.map((d) => (d.id === id ? { ...d, ...(data as unknown as Database) } : d)))
      showToast({ type: 'success', title: tr('Базу оновлено') })
      return true
    } catch (e) {
      showToast({ type: 'error', title: tr('Помилка'), subtitle: humanizeDbError(e) })
      return false
    } finally {
      setSaving(false)
    }
  }, [databases, setDatabases, showToast])

  const deleteDatabase = useCallback(async (id: string) => {
    setSaving(true)
    try {
      // ПОРЯДОК ТУТ — ЧАСТИНА КОНТРАКТУ, не стильова дрібниця.
      //
      // Спершу лише ЧИТАЄМО шляхи файлів (рядки ще на місці — після каскаду їх
      // вже не дістати), потім видаляємо рядок бази і ДОВОДИМО, що він зник, і
      // лише тоді знищуємо файли.
      //
      // Раніше було навпаки, і це коштувало даних: заблокований RLS DELETE
      // повертає 0 рядків БЕЗ помилки, тож застосунок рапортував «Базу
      // видалено», база лишалась жива — а всі її фото були вже стерті.
      // Осиротілий файл при цьому не є витоком (політики читання привʼязані до
      // рядків, яких уже немає), тож новий порядок строго безпечніший.
      // Будь-яке читання тут, що не вдалося, ЗУПИНЯЄ видалення: після каскаду
      // шляхів уже не дістати, а бакет фото публічний — знімки лишились би
      // доступні за URL, роздані на /v, назавжди й без способу їх прибрати.
      const { data: props, error: propsErr } = await supabase
        .from('properties')
        .select('id')
        .eq('db_id', id)
      if (propsErr) throw propsErr

      let paths: { photos: string[]; docs: string[] } = { photos: [], docs: [] }
      if (props && props.length > 0) {
        const propIds = props.map((p) => p.id)
        const [{ data: photos, error: photosErr }, { data: docs, error: docsErr }] = await Promise.all([
          inChunks<{ storage_path: string }>(propIds, (c) => supabase.from('property_photos').select('storage_path').in('property_id', c)),
          inChunks<{ storage_path: string }>(propIds, (c) => supabase.from('property_files').select('storage_path').in('property_id', c)),
        ])
        if (photosErr) throw photosErr
        if (docsErr) throw docsErr
        paths = {
          photos: (photos ?? []).map((p) => p.storage_path),
          docs: (docs ?? []).map((d) => d.storage_path),
        }
      }

      const { data: deleted, error } = await supabase
        .from('databases')
        .delete()
        .eq('id', id)
        .select('id')
      if (error) throw error
      assertAffected(deleted, 1, tr('видалення бази'))

      // Файли прибирає СЕРВЕР — тригер 077, у тій самій транзакції, що й
      // видалення рядка. Цей виклик після каскаду зазвичай не знаходить нічого:
      // політика сховища питає про обʼєкт, якого вже немає. Він лишається
      // безпечним запасним шляхом — порядок «спершу рядок» тримається.
      if (paths.photos.length > 0) {
        await supabase.storage.from('photos').remove(paths.photos)
      }
      if (paths.docs.length > 0) {
        await supabase.storage.from('property-files').remove(paths.docs)
      }

      setDatabases(databases.filter((d) => d.id !== id))
      showToast({ type: 'success', title: tr('Базу видалено') })
      // backThenReplace, не navigate: поточний екран (db-objects тієї ж бази)
      // інакше лишався б у history — Back після видалення повертав би на
      // спінер бази, якої вже нема (той самий клас, що і в deleteProperty).
      backThenReplace('db-list')
    } catch (e) {
      showToast({ type: 'error', title: tr('Помилка'), subtitle: humanizeDbError(e) })
    } finally {
      setSaving(false)
    }
  }, [databases, setDatabases, showToast, backThenReplace])

  return { loading: loading || saving, error, databases, loadDatabases, createDatabase, updateDatabase, deleteDatabase }
}
