'use client'

import { supabase } from '@/lib/supabase'
import { tr } from '@/lib/i18n'
import { useFeed } from '@/hooks/useFeed'

/**
 * Хто відкривав ВАШІ бази, обʼєкти й підбірки за останній тиждень.
 *
 * Похідний блок, як «Терміни договорів» і «Найближчі платежі»: дані вже лежать у `property_views`, тож крон і
 * рядки в `notifications` не потрібні.
 *
 * ЗГРУПОВАНО ПО ГЛЯДАЧУ, а не стрічкою подій: питання тут «хто з партнерів реально працює», а двадцять рядків
 * «Олена переглянула обʼєкт» ховали б нагадування про платежі. Що саме відкривали — у шиті за тапом.
 *
 * АНОНІМИ — одним рядком «За посиланням»: публічну `/v` пише `record_public_view` без особи. Доти їх тут не
 * було зовсім, і власник, що розіслав посилання клієнтам, бачив порожньо.
 */
export const VIEWER_ACTIVITY_DAYS = 7

export interface ViewedTarget {
  kind: 'property' | 'database' | 'collection'
  id: string
  /** База обʼєкта — для переходу на нього. */
  dbId?: string
  /** Вигляд іконки бази. */
  dbType?: string | null
  dbColor?: string | null
  name: string
  count: number
  lastAt: string
}

export interface ViewerActivity {
  /** `null` — відкриття за публічним посиланням, без особи. */
  viewerId: string | null
  viewerName: string
  targets: ViewedTarget[]
  lastAt: string
}

interface ViewRow {
  viewer_id: string | null
  viewer_name: string | null
  created_at: string
  property: { id: string; db_id: string; name: string; owner_id: string } | null
  database: { id: string; name: string; owner_id: string; type: string | null; color: string | null } | null
  collection: { id: string; name: string; realtor_id: string } | null
}

/** Чиє відкрили — лише моє: RLS віддає редакторові й перегляди бази ВЛАСНИКА, а це не його аудиторія. */
function targetOf(r: ViewRow, userId: string): Omit<ViewedTarget, 'count' | 'lastAt'> | null {
  if (r.property) return r.property.owner_id === userId ? { kind: 'property', id: r.property.id, dbId: r.property.db_id, name: r.property.name } : null
  if (r.database) return r.database.owner_id === userId ? { kind: 'database', id: r.database.id, name: r.database.name, dbType: r.database.type, dbColor: r.database.color } : null
  if (r.collection) return r.collection.realtor_id === userId ? { kind: 'collection', id: r.collection.id, name: r.collection.name } : null
  return null
}

export function groupViews(rows: ViewRow[], userId: string): ViewerActivity[] {
  const byViewer = new Map<string, ViewerActivity>()
  for (const r of rows) {
    if (r.viewer_id === userId) continue
    const t = targetOf(r, userId)
    if (!t) continue
    const key = r.viewer_id ?? ''
    let v = byViewer.get(key)
    if (!v) {
      v = {
        viewerId: r.viewer_id,
        viewerName: r.viewer_id ? (r.viewer_name?.trim() || tr('Учасник')) : tr('За посиланням'),
        targets: [],
        // Вибірка відсортована спаданням, тож перший запис — найсвіжіший.
        lastAt: r.created_at,
      }
      byViewer.set(key, v)
    }
    const seen = v.targets.find((x) => x.kind === t.kind && x.id === t.id)
    if (seen) seen.count += 1
    else v.targets.push({ ...t, count: 1, lastAt: r.created_at })
  }
  return [...byViewer.values()]
}

async function fetchViewers(userId: string): Promise<ViewerActivity[]> {
  const since = new Date(Date.now() - VIEWER_ACTIVITY_DAYS * 86400000).toISOString()
  const { data, error } = await supabase
    .from('property_views')
    .select('viewer_id,viewer_name,created_at,property:properties(id,db_id,name,owner_id),database:databases(id,name,owner_id,type,color),collection:collections(id,name,realtor_id)')
    // Власні — геть НА СЕРВЕРІ: інакше старі рядки власника забивали вікно в 500 і витісняли чужі.
    .or(`viewer_id.is.null,viewer_id.neq.${userId}`)
    .gte('created_at', since)
    .order('created_at', { ascending: false })
    .limit(500)
  if (error) throw error
  return groupViews((data ?? []) as unknown as ViewRow[], userId)
}

export const useViewerActivity = () => useFeed('views', fetchViewers)
