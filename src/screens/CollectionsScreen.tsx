'use client'

import { useEffect, useState, useCallback, useRef } from 'react'
import { useAppStore, useAppSlice } from '@/store/appStore'
import RetryState from '@/components/ui/RetryState'
import { SkeletonList } from '@/components/ui/SkeletonLoader'
import { hapticNotify } from '@/lib/telegram'
import { offlineGuard } from '@/lib/offline'
import { confirmAction } from '@/lib/confirm'
import { supabase } from '@/lib/supabase'
import { assertAffected } from '@/lib/dbWrite'
// Явні колонки, а не `*`: `properties.share_token` — це ПУБЛІЧНИЙ /v-лінк, і
// віддавати його підписаному рієлторові означає дати доступ, що переживе
// відписку (ротація токенів при відписці не робиться).
import { PROPERTY_WITH_PHOTOS, PROPERTY_WITH_PHOTOS_PRE043 } from '@/hooks/useProperties'
import { withOptionalColumns } from '@/lib/optionalColumns'
import TabBar from '@/components/ui/TabBar'
import { StatusBadge } from '@/components/ui/Badge'
import ActionSheet from '@/components/ui/ActionSheet'
import { IconPlus, IconShare, IconX, IconChevronLeft, IconTrash, IconBuilding, IconChartBar, IconChevronRight, IconInbox } from '@/components/Icons'
import { calcRent, basisArea, areaPair, computedRentUnit, objectsWord, formatDate, photoUrl, humanizeDbError, withSortedPhotos, thumbBackground } from '@/lib/utils'
import ShareSheet from '@/components/ui/ShareSheet'
import type { Property, Collection } from '@/types'
import CoachMark from '@/components/ui/CoachMark'
import FloatingButton from '@/components/ui/FloatingButton'
import { useOnboarding } from '@/hooks/useOnboarding'
import { useHideOnScrollDown } from '@/hooks/useHideOnScrollDown'
import { tr } from '@/lib/i18n'
import OwnerMoney from '@/components/ui/OwnerMoney'

// ─── Extended types ────────────────────────────────────────────────────────────

interface CollectionWithCount extends Collection {
  property_count: number
  thumb_urls: string[]
}

interface CollectionProperty {
  property_id: string
  property: Property & { photos: { storage_path: string }[] }
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

function rentOf(p: Property): number {
  return calcRent(basisArea(p.area_useful, p.area_total, p.area_basis), p.rent_rate ?? 0, p.rent_type)
}

// ─── Collection List View ─────────────────────────────────────────────────────

function CollectionCard({
  col,
  onClick,
  onShare,
}: {
  col: CollectionWithCount
  onClick: () => void
  onShare: (e: React.MouseEvent) => void
}) {
  return (
    // Не <button>: усередині є власна кнопка «Поділитись», а кнопка в кнопці —
    // невалідна розмітка. Тож роль і клавіші — руками, щоб картка була досяжна
    // з клавіатури (Telegram Desktop) і названа для читалки.
    <div
      className="collection-c glass-s"
      role="button"
      tabIndex={0}
      aria-label={col.name}
      onClick={onClick}
      onKeyDown={(e) => { if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); onClick() } }}
      style={{ cursor: 'pointer' }}
    >
      <div className="collection-h">
        <div style={{ flex: 1, minWidth: 0 }}>
          <div className="collection-n">{col.name}</div>
          <div className="collection-meta">
            {col.is_draft && <span className="bdg bdg-info">{tr('Чернетка')}</span>}
            <span>·</span>
            <span>{formatDate(col.updated_at)}</span>
            <span>·</span>
            <span>{col.property_count} {objectsWord(col.property_count)}</span>
          </div>
        </div>
        <button
          className="owner-act"
          aria-label={tr('Поділитись підбіркою')}
          onClick={onShare}
        >
          <IconShare size={14} />
        </button>
      </div>

      <div className="collection-thumbs">
        {col.thumb_urls.length > 0 ? (
          col.thumb_urls.map((url, i) => (
            <div
              key={i}
              className="collection-thumb"
              style={{
                backgroundImage: `url(${url})`,
                backgroundSize: 'cover',
                backgroundPosition: 'center',
              }}
            />
          ))
        ) : (
          <>
            <div className="collection-thumb" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center' }}><IconBuilding size={18} color="#A87CFF" /></div>
            <div className="collection-thumb" style={{ display: 'flex', alignItems: 'center', justifyContent: 'center' }}><IconBuilding size={18} color="#A87CFF" /></div>
          </>
        )}
        {col.property_count > col.thumb_urls.length && col.thumb_urls.length > 0 && (
          <div className="collection-thumb more">+{col.property_count - col.thumb_urls.length}</div>
        )}
      </div>
    </div>
  )
}

// ─── Collection Detail View ───────────────────────────────────────────────────

function CollectionDetail({
  collection,
  onBack,
  onUpdate,
  onDelete,
}: {
  collection: CollectionWithCount
  onBack: () => void
  onUpdate: (updated: CollectionWithCount) => void
  onDelete: (id: string) => void
}) {
  const { user, showToast, isOnline, navigate } = useAppSlice('user', 'showToast', 'isOnline', 'navigate')
  const fabHidden = useHideOnScrollDown()

  const [collectionProps, setCollectionProps] = useState<CollectionProperty[]>([])
  const [loadingProps, setLoadingProps] = useState(true)
  // Збій завантаження ≠ «підбірка порожня». Доти catch лишав список порожнім, і
  // екран упевнено казав «Немає обʼєктів. Додай перший» — про підбірку, у якій
  // обʼєкти є. Рієлтор міг «додати» їх удруге й отримати помилку дубля.
  const [propsError, setPropsError] = useState<string | null>(null)

  // Available properties to add
  const [availableProps, setAvailableProps] = useState<Property[]>([])
  const [loadingAvail, setLoadingAvail] = useState(false)
  const [showAddModal, setShowAddModal] = useState(false)
  const [adding, setAdding] = useState<Set<string>>(new Set())
  const addingRef = useRef<Set<string>>(new Set())
  const [showShare, setShowShare] = useState(false)

  const loadCollectionProperties = useCallback(async () => {
    setLoadingProps(true)
    setPropsError(null)
    try {
      const { data, error } = await withOptionalColumns((pre) => supabase
        .from('collection_properties')
        // Явні колонки: `properties(*, …)` віддавав рієлторові `share_token`
        // ЧУЖИХ обʼєктів — публічний /v-лінк, що переживе видалення підбірки.
        // Підбірки — інструмент рієлтора, тож обʼєкти — через представлення
        // без орендаря (082); вкладений вибір PostgREST розвʼязує за ключем.
        .select('property_id, property:properties_realtor(' + (pre ? PROPERTY_WITH_PHOTOS_PRE043 : PROPERTY_WITH_PHOTOS) + ')')
        .eq('collection_id', collection.id))
      if (error) throw error
      setCollectionProps((data ?? []) as unknown as CollectionProperty[])
    } catch (e) {
      setPropsError(humanizeDbError(e))
    } finally {
      setLoadingProps(false)
    }
  }, [collection.id])

  useEffect(() => {
    loadCollectionProperties()
  }, [loadCollectionProperties])

  async function loadAvailableProperties() {
    if (!user) return
    setLoadingAvail(true)
    try {
      // Get subscribed db ids
      const { data: subs, error: subsErr } = await supabase
        .from('realtor_subscriptions')
        .select('db_id')
        .eq('realtor_id', user.id)
      if (subsErr) throw subsErr

      const dbIds = (subs ?? []).map((s: { db_id: string }) => s.db_id)
      if (dbIds.length === 0) {
        setAvailableProps([])
        return
      }

      const { data: props, error: propsErr } = await withOptionalColumns((pre) => supabase
        .from('properties_realtor')
        .select(pre ? PROPERTY_WITH_PHOTOS_PRE043 : PROPERTY_WITH_PHOTOS)
        .in('db_id', dbIds)
        .order('created_at', { ascending: false }))
      if (propsErr) throw propsErr

      // Filter out already-added properties
      const addedIds = new Set(collectionProps.map((cp) => cp.property_id))
      const available = ((props ?? []) as unknown as Property[]).filter((p) => !addedIds.has(p.id))
      setAvailableProps(available)
    } catch (e) {
      showToast({ type: 'error', title: tr('Помилка завантаження'), subtitle: humanizeDbError(e) })
    } finally {
      setLoadingAvail(false)
    }
  }

  function openAddModal() {
    setShowAddModal(true)
    loadAvailableProperties()
  }

  async function addProperty(propertyId: string) {
    // Гард СИНХРОННИЙ і ПООБʼЄКТНИЙ: рядок зникає зі списку лише ПІСЛЯ
    // відповіді, тож на LTE він лишається під пальцем усю дорогу. Складений
    // ключ у БД (`PRIMARY KEY (collection_id, property_id)`) дубль не пустить,
    // але користувач отримував замість цього сиру помилку унікальності — тобто
    // «вже додано» виглядало як збій.
    if (addingRef.current.has(propertyId)) return
    if (offlineGuard()) return
    addingRef.current.add(propertyId)
    setAdding((prev) => new Set(prev).add(propertyId))
    try {
      const { error } = await supabase
        .from('collection_properties')
        .insert({ collection_id: collection.id, property_id: propertyId })
      if (error) throw error

      // Reload
      await loadCollectionProperties()
      setAvailableProps((prev) => prev.filter((p) => p.id !== propertyId))

      // Update count in parent
      onUpdate({ ...collection, property_count: collection.property_count + 1 })
      showToast({ type: 'success', title: tr('Обʼєкт додано') })
    } catch (e) {
      showToast({ type: 'error', title: tr('Помилка'), subtitle: humanizeDbError(e) })
    } finally {
      addingRef.current.delete(propertyId)
      setAdding((prev) => { const n = new Set(prev); n.delete(propertyId); return n })
    }
  }

  async function removeProperty(propertyId: string) {
    if (offlineGuard()) return
    try {
      const { error } = await supabase
        // rls-ok: звʼязок «обʼєкт у підбірці» — власні рядки рієлтора без
        // файлів; помилка проявиться на перезавантаженні, обʼєкт цілий
        .from('collection_properties')
        .delete()
        .eq('collection_id', collection.id)
        .eq('property_id', propertyId)
      if (error) throw error

      setCollectionProps((prev) => prev.filter((cp) => cp.property_id !== propertyId))
      onUpdate({ ...collection, property_count: Math.max(0, collection.property_count - 1) })
      showToast({ type: 'success', title: tr('Обʼєкт видалено') })
    } catch (e) {
      showToast({ type: 'error', title: tr('Помилка'), subtitle: humanizeDbError(e) })
    }
  }

  async function shareCollection() {
    if (collection.property_count === 0) {
      showToast({ type: 'error', title: tr('Підбірка порожня'), subtitle: tr('Додайте обʼєкти перед тим як ділитися') })
      return
    }
    if (!isOnline && collection.is_draft) { showToast({ type: 'error', title: tr('Немає інтернету'), subtitle: tr('Збереження недоступне офлайн') }); return }
    // Mark as active (not draft) when sharing.
    //
    // Тут раніше стояла причина «невдача видно одразу при наступному відкритті
    // списку» — вона описувала НЕ ТОЙ наслідок. Якщо UPDATE мовчки не пройде,
    // шит шарингу відкриється однаково, і користувач роздасть лінк, який
    // `get_public_collection_preview` відфільтрує по `is_draft = false`, тобто
    // одержувач побачить порожньо. Дізнається про це власник не «при
    // наступному відкритті», а від скарги того, кому надіслав.
    if (collection.is_draft) {
      try {
        const { error } = await supabase
          // rls-ok: прапорець на ВЛАСНОМУ рядку рієлтора (realtor_id = я), тож відмова політики означала б, що зламано саму col_realtor_all
          .from('collections')
          .update({ is_draft: false, updated_at: new Date().toISOString() })
          .eq('id', collection.id)
        if (error) throw error
        onUpdate({ ...collection, is_draft: false })
      } catch (e) {
        showToast({ type: 'error', title: tr('Помилка'), subtitle: humanizeDbError(e) })
        return
      }
    }
    setShowShare(true)
  }

  async function deleteCollection() {
    const ok = await confirmAction({
      title: tr('Видалити підбірку?'),
      message: tr('Підбірку "{0}" буде видалено. Це незворотно.', collection.name),
      confirmLabel: tr('Видалити'),
      destructive: true,
    })
    if (!ok || offlineGuard()) return
    try {
      // Деструктивна дія: файлового дозволу тут раніше вистачало, щоб вона
      // лишалась без доказу запису — тобто заблокована RLS відмова малювала
      // «Підбірку видалено», а підбірка жила далі.
      const { data, error } = await supabase
        .from('collections')
        .delete()
        .eq('id', collection.id)
        .select('id')
      if (error) throw error
      assertAffected(data, 1, tr('видалення підбірки'))
      hapticNotify('success')
      showToast({ type: 'success', title: tr('Підбірку видалено') })
      onDelete(collection.id)
    } catch (e) {
      showToast({ type: 'error', title: tr('Помилка'), subtitle: humanizeDbError(e) })
    }
  }

  return (
    <div className="scr bg-violet">
      {/* Header */}
      <div className="hdr">
        <button
          className="hdr-a"
          aria-label={tr('Назад')}
          onClick={onBack}
          
        >
          <IconChevronLeft size={16} />
        </button>
        <div className="hdr-t" style={{ flex: 1, textAlign: 'center' }}>
          <div style={{ fontSize: 'var(--fs-sub)', fontWeight: 'var(--fw-bold)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
            {collection.name}
          </div>
          {collection.is_draft && (
            <div style={{ fontSize: 'var(--fs-cap1)', color: 'var(--t3)' }}>{tr('Чернетка')}</div>
          )}
        </div>
        <div style={{ display: 'flex', gap: 'var(--g2)' }}>
          <button
            className="hdr-a"
            aria-label={tr('Видалити підбірку')}
            onClick={deleteCollection}
            style={{ color: 'var(--err)' }}
          >
            <IconTrash size={16} />
          </button>
          <button
            className="hdr-a"
            aria-label={tr('Поділитись підбіркою')}
            onClick={shareCollection}
            
          >
            <IconShare size={16} />
          </button>
        </div>
      </div>

      {/* Body */}
      <div className="body has-fab">
        {/* Відкриття підбірки клієнтом уже писались (`record_public_view`
            з `p_kind='col'`) і мали RLS-політику для рієлтора — але їх не
            читав ЖОДЕН екран: аналітика відкривалась лише з `propertyId` або
            `dbId`. Тобто на питання «чи відкрив клієнт те, що я надіслав»
            відповідь була в базі й недосяжна. */}
        <button
          className="row glass-s"
          onClick={() => { navigate('sharing-analytics', { collectionId: collection.id }) }}
          style={{ width: 'calc(100% - 24px)', margin: '0 var(--g3) var(--g3)', textAlign: 'left' }}
        >
          <div className="row-ic" style={{ background: 'var(--info-bg)', flexShrink: 0 }}>
            <IconChartBar size={18} color="var(--info-fg)" />
          </div>
          <div className="row-mn" style={{ flex: 1, minWidth: 0 }}>
            <div className="row-t">{tr('Аналітика підбірки')}</div>
            <div className="row-s">{tr('Хто і коли відкривав посилання')}</div>
          </div>
          <IconChevronRight size={16} color="var(--t3)" />
        </button>

        {loadingProps ? (
          <SkeletonList count={4} />
        ) : propsError ? (
          <RetryState subtitle={propsError} onRetry={() => void loadCollectionProperties()} />
        ) : collectionProps.length === 0 ? (
          <div className="empty-state" style={{ paddingTop: 'var(--g8)' }}>
            <div className="empty-ic"><IconBuilding size={32} /></div>
            <div className="empty-h">{tr('Немає обʼєктів')}</div>
            <div className="empty-s">{tr('Додай перший обʼєкт до підбірки')}</div>
          </div>
        ) : (
          <div className="list">
            {collectionProps.map((cp) => {
              const p = cp.property
              if (!p) return null
              const firstPhoto = withSortedPhotos(p).photos?.[0]
              const thumbUrl = firstPhoto ? photoUrl(firstPhoto.storage_path) : null

              return (
                <div key={cp.property_id} className="row glass-s" style={{ alignItems: 'flex-start', gap: 'var(--g2-5)' }}>
                  {/* Thumbnail */}
                  <div
                    className="row-ic"
                    style={{ background: thumbBackground(thumbUrl), flexShrink: 0 }}
                  >
                    {!thumbUrl && <IconBuilding size={18} color="#A87CFF" />}
                  </div>

                  {/* Info */}
                  <div className="row-mn" style={{ flex: 1, minWidth: 0 }}>
                    <div className="row-t">{p.name}</div>
                    <div className="row-s" style={{ gap: 'var(--g1-5)', flexWrap: 'wrap' }}>
                      <StatusBadge status={p.status} />
                      {areaPair(p.area_useful, p.area_total) && (
                        <span>{areaPair(p.area_useful, p.area_total)} {tr('м²')}</span>
                      )}
                      {/* Обʼєкти підбірки — різних власників: ставка у валюті КОЖНОГО. */}
                      {(p.rent_rate ?? 0) > 0 && (
                        <span><OwnerMoney dbId={p.db_id} ownerId={p.owner_id} value={rentOf(p)} suffix={computedRentUnit(p.rent_type)} /></span>
                      )}
                    </div>
                  </div>

                  {/* Remove button */}
                  <button
                    className="owner-act"
                    aria-label={tr('Видалити з підбірки')}
                    onClick={() => removeProperty(cp.property_id)}
                    style={{ flexShrink: 0, marginTop: 2 }}
                  >
                    <IconX size={14} />
                  </button>
                </div>
              )
            })}
          </div>
        )}
      </div>

      {/* Add button */}
      <FloatingButton
        variant="create"
        tone="violet"
        compact
        hidden={fabHidden}
        icon={<IconPlus size={14} />}
        label={tr('Додати обʼєкт')}
        onClick={openAddModal}
      />

      {/* Add property modal */}
      <ActionSheet
        open={showAddModal}
        title={tr('Додати обʼєкт')}
        subtitle={tr('Оберіть обʼєкт із підписаних баз')}
        onClose={() => setShowAddModal(false)}
        actions={[
          { label: tr('Закрити'), variant: 'secondary', onClick: () => setShowAddModal(false) },
        ]}
      >
          <div style={{ marginTop: 'var(--g1)' }}>
            {loadingAvail ? (
              <div className="loader-wrap" style={{ padding: 'var(--g6) 0' }}>
                <div className="loader" />
              </div>
            ) : availableProps.length === 0 ? (
              <div style={{ textAlign: 'center', padding: 'var(--g6) 0', color: 'var(--t3)', fontSize: 'var(--fs-foot)' }}>
                {tr('Немає доступних обʼєктів')}
              </div>
            ) : (
              <div className="list" style={{ gap: 'var(--g1-5)' }}>
                {availableProps.map((p) => {
                  const firstPhoto = withSortedPhotos(p).photos?.[0]
                  const thumbUrl = firstPhoto ? photoUrl(firstPhoto.storage_path) : null

                  return (
                    <div key={p.id} className="row glass-s" style={{ alignItems: 'center', gap: 'var(--g2)' }}>
                      <div
                        className="row-ic"
                        style={{ background: thumbBackground(thumbUrl), flexShrink: 0, width: 36, height: 36 }}
                      >
                        {!thumbUrl && <IconBuilding size={16} color="#A87CFF" />}
                      </div>
                      <div className="row-mn" style={{ flex: 1, minWidth: 0 }}>
                        <div className="row-t" style={{ fontSize: 'var(--fs-foot)' }}>{p.name}</div>
                        <div className="row-s" style={{ gap: 'var(--g1)' }}>
                          <StatusBadge status={p.status} />
                          {areaPair(p.area_useful, p.area_total) && <span>{areaPair(p.area_useful, p.area_total)} {tr('м²')}</span>}
                        </div>
                      </div>
                      <button
                        className="owner-act"
                        aria-label={tr('Додати до підбірки')}
                        onClick={() => addProperty(p.id)}
                        disabled={adding.has(p.id)}
                        aria-busy={adding.has(p.id)}
                        style={{ flexShrink: 0, background: 'var(--purple-bd)' }}
                      >
                        <IconPlus size={14} />
                      </button>
                    </div>
                  )
                })}
              </div>
            )}
          </div>
      </ActionSheet>

      <ShareSheet
        open={showShare}
        kind="col"
        id={collection.id}
        name={collection.name}
        shareText={collection.name}
        onClose={() => setShowShare(false)}
      />
    </div>
  )
}

// ─── Main Screen ──────────────────────────────────────────────────────────────

export default function CollectionsScreen() {
  const fabHidden = useHideOnScrollDown()
  const { showToast, screenParams } = useAppSlice('showToast', 'screenParams')
  const userId = useAppStore((s) => s.user?.id)
  const [collections, setCollections] = useState<CollectionWithCount[]>([])
  const [loading, setLoading] = useState(true)
  /** Порожній стан малює власну CTA — плаваюча дублювала б її підпис. */
  const showEmptyCta = !loading && collections.length === 0
  const [loadError, setLoadError] = useState<string | null>(null)
  const [selectedCollection, setSelectedCollection] = useState<CollectionWithCount | null>(null)
  const [shareTarget, setShareTarget] = useState<CollectionWithCount | null>(null)
  const [creating, setCreating] = useState(false)
  const creatingRef = useRef(false)
  const fabRef = useRef<HTMLButtonElement>(null)
  const { isDone: fabSeen, markDone: markFabSeen } = useOnboarding('col-fab')

  const loadCollections = useCallback(async () => {
    if (!userId) return
    setLoading(true)
    setLoadError(null)
    try {
      // Single query for counts + one batch query for thumbnails — no N+1
      const { data: colsData, error } = await supabase
        .from('collections')
        // idor-ok: ВЛАСНІ підбірки рієлтора (.eq('realtor_id', user.id)) —
        // `share_token` тут його власний і потрібен, щоб ділитись. Витік — це
        // чужий токен, а не свій.
        .select('id,realtor_id,name,is_draft,share_token,share_expires_at,created_at,updated_at,collection_properties(count)')
        .eq('realtor_id', userId)
        .order('created_at', { ascending: false })
      if (error) throw error

      const cols = colsData ?? []
      if (cols.length === 0) { setCollections([]); return }

      // Batch-fetch up to 3 thumbnail paths per collection in one round-trip
      const colIds = cols.map(c => c.id)
      const { data: cpRows } = await supabase
        .from('collection_properties')
        .select('collection_id, property:properties_realtor(id, photos:property_photos(storage_path,sort_order))')
        .in('collection_id', colIds)

      // Build map: collectionId → first 3 photo URLs
      const thumbMap: Record<string, string[]> = {}
      for (const row of (cpRows ?? []) as unknown as Array<{
        collection_id: string
        property: { id: string; photos: { storage_path: string; sort_order: number | null }[] } | null
      }>) {
        const urls = (thumbMap[row.collection_id] ??= [])
        const cover = withSortedPhotos(row.property ?? { photos: [] }).photos?.[0]
        if (urls.length < 3 && cover?.storage_path) {
          urls.push(photoUrl(cover.storage_path))
        }
      }

      const enriched: CollectionWithCount[] = cols.map(col => {
        const countArr = (col as unknown as { collection_properties: { count: number }[] }).collection_properties
        const property_count = Array.isArray(countArr) && countArr.length > 0 ? countArr[0].count : 0
        return { ...col, property_count, thumb_urls: thumbMap[col.id] ?? [] } as CollectionWithCount
      })

      setCollections(enriched)
    } catch (e) {
      const msg = humanizeDbError(e)
      setLoadError(msg)
      showToast({ type: 'error', title: tr('Помилка завантаження'), subtitle: msg })
    } finally {
      setLoading(false)
    }
  }, [userId, showToast])

  useEffect(() => {
    loadCollections()
  }, [loadCollections])

  // Auto-open a collection when navigated here via deep link
  useEffect(() => {
    const id = screenParams.collectionId as string | undefined
    if (!id || selectedCollection) return
    const match = collections.find(c => c.id === id)
    if (match) setSelectedCollection(match)
  }, [screenParams.collectionId, collections, selectedCollection])

  async function createCollection() {
    if (!userId) return
    // Гард СИНХРОННИЙ (ref), бо стан оновлюється асинхронно і два швидкі тапи
    // проскакували обидва — а між ними ще й читалась та сама `collections
    // .length`, тобто зʼявлялись ДВІ підбірки з ОДНАКОВОЮ назвою. Це рівно те
    // «повторне введення», яке користувач потім розбирає руками.
    if (creatingRef.current) return
    if (offlineGuard()) return
    creatingRef.current = true
    setCreating(true)
    // Від НАЙМЕНШОГО вільного номера, а не від довжини: видалили «Підбірка 1» —
    // і довжина знову дає число, яке вже зайняте.
    const taken = new Set(collections.map((c) => c.name))
    let n = 1
    while (taken.has(tr('Підбірка {0}', n))) n += 1
    const name = tr('Підбірка {0}', n)
    try {
      const { data, error } = await supabase
        .from('collections')
        .insert({ realtor_id: userId, name, is_draft: true })
        // idor-ok: рієлтор СТВОРЮЄ власну підбірку (realtor_id = user.id у
        // самому insert) — токен у відповіді його власний, ним він і ділиться
        .select('id,realtor_id,name,is_draft,share_token,share_expires_at,created_at,updated_at')
        .single()
      if (error) throw error
      const newCol: CollectionWithCount = {
        ...(data as Collection),
        property_count: 0,
        thumb_urls: [],
      }
      setCollections([newCol, ...collections])
      showToast({ type: 'success', title: tr('Підбірку створено') })
    } catch (e) {
      showToast({ type: 'error', title: tr('Помилка'), subtitle: humanizeDbError(e) })
    } finally {
      creatingRef.current = false
      setCreating(false)
    }
  }

  function handleShare(e: React.MouseEvent, col: CollectionWithCount) {
    e.stopPropagation()
    if (col.property_count === 0) {
      useAppStore.getState().showToast({ type: 'error', title: tr('Підбірка порожня'), subtitle: tr('Додайте обʼєкти перед тим як ділитися') })
      return
    }
    setShareTarget(col)
  }

  function handleCollectionUpdate(updated: CollectionWithCount) {
    setCollections((prev) =>
      prev.map((c) => (c.id === updated.id ? updated : c))
    )
    setSelectedCollection(updated)
  }

  function handleCollectionDelete(id: string) {
    setCollections((prev) => prev.filter((c) => c.id !== id))
    setSelectedCollection(null)
  }

  // ── Detail view ──
  if (selectedCollection) {
    return (
      <CollectionDetail
        collection={selectedCollection}
        onBack={() => setSelectedCollection(null)}
        onUpdate={handleCollectionUpdate}
        onDelete={handleCollectionDelete}
      />
    )
  }

  // ── List view ──
  return (
    <div className="scr bg-violet">
      <div className="hdr">
        <div className="hdr-sp" />
        <div className="hdr-t">{tr('Підбірки')}</div>
        <div className="hdr-sp" />
      </div>

      <div className="body has-fab">
        <div className="greet">{tr('Мої підбірки')}</div>
        <div className="display">{tr('Для клієнтів')}</div>

        {/* Порожній стан має ВЛАСНУ первинну дію, тож FAB із тим самим підписом
            ховається: інакше на екрані одночасно дві однакові кнопки
            «Створити підбірку» — а порожній стан на те й порожній, що
            прокручувати нема чого, і плаваюча дія там нічого не додає. */}
        {loading ? (
          <SkeletonList count={4} />
        ) : loadError && collections.length === 0 ? (
          <RetryState subtitle={loadError} onRetry={loadCollections} />
        ) : collections.length === 0 ? (
          <div className="empty-state" style={{ paddingTop: 'var(--g8)' }}>
            <div className="empty-ic"><IconInbox size={32} /></div>
            <div className="empty-h">{tr('Немає підбірок')}</div>
            <div className="empty-s">{tr('Створи першу підбірку обʼєктів для клієнта')}</div>
            <button
              className={`mbtn success mbtn-flow cta-pulse${creating ? ' is-loading' : ''}`}
              disabled={creating}
              aria-busy={creating}
              onClick={createCollection}
            >
              {tr('Створити підбірку')}
            </button>
          </div>
        ) : (
          <div className="list cards">
            {collections.map((col) => (
              <CollectionCard
                key={col.id}
                col={col}
                onClick={() => setSelectedCollection(col)}
                onShare={(e) => handleShare(e, col)}
              />
            ))}
          </div>
        )}
      </div>

      {/* FAB */}
      <FloatingButton
        ref={fabRef}
        variant="create"
        tone="violet"
        compact
        raised
        hidden={fabHidden || showEmptyCta}
        icon={<IconPlus size={14} />}
        label={tr('Створити підбірку')}
        disabled={creating}
        onClick={createCollection}
      />

      {!fabSeen && !loading && (
        <CoachMark
          title={tr('Створіть підбірку')}
          body={tr('Натисніть +, щоб зібрати підбірку обʼєктів для клієнта та поділитися посиланням.')}
          targetRef={fabRef}
          placement="above"
          onDone={markFabSeen}
        />
      )}

      <ShareSheet
        open={!!shareTarget}
        kind="col"
        id={shareTarget?.id ?? null}
        name={shareTarget?.name ?? null}
        shareText={shareTarget?.name ?? null}
        onClose={() => setShareTarget(null)}
      />

      <TabBar />
    </div>
  )
}
