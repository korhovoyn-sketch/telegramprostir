'use client'

import { useState, useCallback, useRef, useEffect } from 'react'
import { supabase } from '@/lib/supabase'
import { humanizeDbError } from '@/lib/utils'
import { assertAffected } from '@/lib/dbWrite'
import { useAppStore, useAppSlice } from '@/store/appStore'
import type { PropertyFolder } from '@/types'
import { tr } from '@/lib/i18n'

const FOLDER_COLUMNS = 'id, db_id, owner_id, name, sort_order, created_at, updated_at'

// Missing table (043 not applied) — the whole feature degrades silently: the
// list renders flat, folder actions are hidden. Detect both the PostgREST
// "relation does not exist" code and a message referencing the table.
const isMissingFolderTable = (e: unknown): boolean => {
  const err = e as { code?: string; message?: string } | null
  return err?.code === '42P01' || /property_folders/i.test(err?.message ?? '')
}

export function useFolders(dbId?: string) {
  const [folders, setFolders] = useState<PropertyFolder[]>([])
  const [loading, setLoading] = useState(false)
  // true once we know the backing table is absent → screens hide folder UI.
  const [unavailable, setUnavailable] = useState(false)
  /**
   * Збій ЗАВАНТАЖЕННЯ — не те саме, що `unavailable`.
   *
   * `unavailable` означає «таблиці немає» (42P01, міграція 043 не накочена) —
   * стан постійний, і ховати розділ там правильно. Обрив звʼязку ж тимчасовий,
   * а наслідок доти був однаковий: порожній список, тобто «папок немає». На
   * екрані керування папками це найгірша з можливих неправд — користувач
   * створює папку, яка вже існує.
   */
  const [error, setError] = useState<string | null>(null)
  /**
   * Список папок ПРИЇХАВ (або таблиці немає). Без цього порожній список двозначний:
   * «папок немає» і «ще не завантажили» виглядають однаково, а від цього залежать
   * дві перевірки — дубль імені при створенні й «мертва» папка у формі обʼєкта.
   */
  const [loaded, setLoaded] = useState(false)
  const loadedRef = useRef(false)
  const { showToast } = useAppSlice('showToast')
  const userId = useAppStore((s) => s.user?.id)

  const foldersRef = useRef(folders)
  useEffect(() => { foldersRef.current = folders }, [folders])

  const loadFolders = useCallback(async (id?: string) => {
    const targetDbId = id || dbId
    if (!targetDbId) return
    setLoading(true)
    setError(null)
    try {
      const { data, error } = await supabase
        .from('property_folders')
        .select(FOLDER_COLUMNS)
        .eq('db_id', targetDbId)
        .order('sort_order', { ascending: true })
        .order('created_at', { ascending: true })

      if (error) {
        if (isMissingFolderTable(error)) { setUnavailable(true); setFolders([]); loadedRef.current = true; setLoaded(true); return }
        throw error
      }
      setFolders((data ?? []) as PropertyFolder[])
      loadedRef.current = true
      setLoaded(true)
    } catch (e) {
      setError(humanizeDbError(e))
      showToast({ type: 'error', title: tr('Помилка завантаження папок'), subtitle: humanizeDbError(e) })
    } finally {
      setLoading(false)
    }
  }, [dbId, showToast])

  const createFolder = useCallback(async (name: string): Promise<PropertyFolder | null> => {
    const targetDbId = dbId
    if (!targetDbId || !userId) return null
    const trimmed = name.trim()
    if (!trimmed) return null
    // Список невідомий (ще летить або не доїхав) — перевірка на дубль нічого не
    // знає, і друга «Орендарі» пішла б на сервер. Краще попросити почекати.
    if (!loadedRef.current) {
      showToast({ type: 'error', title: tr('Список папок ще не завантажено'), subtitle: tr('Зачекайте мить і повторіть') })
      return null
    }
    // Дублікати імен збивають з пантелику (дві однакові папки в списку) — не даємо.
    if (foldersRef.current.some(f => f.name.trim().toLowerCase() === trimmed.toLowerCase())) {
      showToast({ type: 'error', title: tr('Така папка вже є'), subtitle: tr('«{0}» вже існує в цій базі', trimmed) })
      return null
    }
    try {
      // Дані належать власнику БАЗИ (як і обʼєкти): editor-політика це форсить
      // через WITH CHECK, тож owner_id має бути власників, не творця.
      const dbOwner = useAppStore.getState().databases.find(d => d.id === targetDbId)?.owner_id
      const maxOrder = foldersRef.current.reduce((m, f) => Math.max(m, f.sort_order), 0)
      const { data, error } = await supabase
        .from('property_folders')
        .insert({ db_id: targetDbId, owner_id: dbOwner ?? userId, name: trimmed, sort_order: maxOrder + 100 })
        .select(FOLDER_COLUMNS)
        .single()

      if (error) throw error
      setFolders(prev => [...prev, data as PropertyFolder])
      showToast({ type: 'success', title: tr('Папку створено') })
      return data as PropertyFolder
    } catch (e) {
      showToast({ type: 'error', title: tr('Помилка'), subtitle: humanizeDbError(e) })
      return null
    }
  }, [dbId, userId, showToast])

  const renameFolder = useCallback(async (id: string, name: string) => {
    const trimmed = name.trim()
    if (!trimmed) return
    const prev = foldersRef.current
    const current = prev.find(f => f.id === id)
    if (current && current.name === trimmed) return // без змін — не смикаємо мережу
    if (prev.some(f => f.id !== id && f.name.trim().toLowerCase() === trimmed.toLowerCase())) {
      showToast({ type: 'error', title: tr('Така папка вже є'), subtitle: tr('«{0}» вже існує в цій базі', trimmed) })
      return
    }
    setFolders(list => list.map(f => f.id === id ? { ...f, name: trimmed } : f))
    try {
      const { data, error } = await supabase
        .from('property_folders')
        .update({ name: trimmed, updated_at: new Date().toISOString() })
        .eq('id', id)
        .select('id')
      if (error) throw error
      assertAffected(data, 1, tr('перейменування папки'))
    } catch (e) {
      setFolders(prev)
      showToast({ type: 'error', title: tr('Помилка'), subtitle: humanizeDbError(e) })
    }
  }, [showToast])

  // Deleting a folder ungroups its objects (properties.folder_id → NULL via
  // ON DELETE SET NULL); the caller reloads properties to reflect that.
  const deleteFolder = useCallback(async (id: string): Promise<boolean> => {
    const prev = foldersRef.current
    setFolders(list => list.filter(f => f.id !== id))
    try {
      const { data, error } = await supabase
        .from('property_folders')
        .delete()
        .eq('id', id)
        .select('id')
      if (error) throw error
      assertAffected(data, 1, tr('видалення папки'))
      showToast({ type: 'success', title: tr('Папку видалено') })
      return true
    } catch (e) {
      setFolders(prev)
      showToast({ type: 'error', title: tr('Помилка'), subtitle: humanizeDbError(e) })
      return false
    }
  }, [showToast])

  const reorderFolder = useCallback(async (id: string, direction: 'up' | 'down') => {
    const list = foldersRef.current
    const idx = list.findIndex(f => f.id === id)
    if (idx === -1) return
    const neighborIdx = direction === 'up' ? idx - 1 : idx + 1
    if (neighborIdx < 0 || neighborIdx >= list.length) return

    // Однакові sort_order (дві папки, створені одночасно від одного
    // локального максимуму) роблять обмін no-op — стрілка мовчки не працює.
    // Тоді спершу перенумеровуємо весь список.
    let base = list
    if (new Set(list.map(f => f.sort_order)).size !== list.length) {
      base = list.map((f, i) => ({ ...f, sort_order: (i + 1) * 100 }))
      try {
        const results = await Promise.all(base.map(f =>
          supabase.from('property_folders').update({ sort_order: f.sort_order }).eq('id', f.id).select('id')))
        for (const r of results) {
          if (r.error) throw r.error
          assertAffected(r.data, 1, tr('зміну порядку папок'))
        }
      } catch (e) {
        showToast({ type: 'error', title: tr('Не вдалося зберегти порядок'), subtitle: humanizeDbError(e) })
        return
      }
    }
    const a = base[idx]
    const b = base[neighborIdx]
    const next = base
      .map(f =>
        f.id === a.id ? { ...f, sort_order: b.sort_order } :
        f.id === b.id ? { ...f, sort_order: a.sort_order } : f
      )
      .sort((x, y) => x.sort_order - y.sort_order || x.created_at.localeCompare(y.created_at))
    setFolders(next)
    try {
      // supabase-js НЕ кидає винятків — він повертає `{ error }`. Тож голий
      // `try/catch` навколо цих викликів був мертвим: офлайн чи відмова RLS
      // проходили мовчки, на екрані лишався новий порядок, а після
      // перезаходу папки «самі» стрибали назад. Сусідній `reorderProperty`
      // перевіряє обидва результати — тут те саме.
      const [swapA, swapB] = await Promise.all([
        supabase.from('property_folders').update({ sort_order: b.sort_order }).eq('id', a.id).select('id'),
        supabase.from('property_folders').update({ sort_order: a.sort_order }).eq('id', b.id).select('id'),
      ])
      if (swapA.error) throw swapA.error
      if (swapB.error) throw swapB.error
      assertAffected(swapA.data, 1, tr('зміну порядку папок'))
      assertAffected(swapB.data, 1, tr('зміну порядку папок'))
    } catch (e) {
      setFolders(list)
      showToast({ type: 'error', title: tr('Не вдалося зберегти порядок'), subtitle: humanizeDbError(e) })
    }
  }, [showToast])

  return { folders, loading, loaded, unavailable, error, loadFolders, createFolder, renameFolder, deleteFolder, reorderFolder }
}
