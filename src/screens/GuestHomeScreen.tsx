'use client'

import { useEffect, useState } from 'react'
import { useAppSlice } from '@/store/appStore'
import RetryState from '@/components/ui/RetryState'
import { supabase } from '@/lib/supabase'
import TabBar from '@/components/ui/TabBar'
import OtherAccess from '@/components/OtherAccess'
import SkeletonLoader from '@/components/ui/SkeletonLoader'
import { IconKey, IconBuilding, IconChevronRight } from '@/components/Icons'
import { StatusBadge } from '@/components/ui/Badge'
import { greeting, humanizeDbError, pluralUk } from '@/lib/utils'
import type { GuestLink } from '@/types'
import { tr } from '@/lib/i18n'
import { onActivateKey } from '@/lib/pressable'

export default function GuestHomeScreen() {
  const { user, navigate } = useAppSlice('user', 'navigate')
  const [links, setLinks] = useState<GuestLink[]>([])
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState<string | null>(null)
  // Скільки доступів знайшла секція «Інші доступи»: якщо гість водночас
  // редактор команди чи підписник, «Немає доступних обʼєктів» було б неправдою.
  // `null` — секція ще не відповіла: тоді порожній стан не малюємо, інакше він
  // блимав би перед появою доступів.
  const [otherCount, setOtherCount] = useState<number | null>(null)

  async function load() {
    if (!user) return
    setLoading(true)
    setLoadError(null)
    try {
      const { data, error } = await supabase
        .from('guest_links')
        // Явні колонки, а не `*`. ГІСТЬ — найменш довірений принципал у моделі,
        // а `*` віддавав йому `properties.share_token` і `databases.share_token`,
        // тобто вічні публічні /v-лінки на всю базу власника, які пережили б
        // відкликання самого гостьового доступу.
        .select('id,owner_id,property_id,db_id,invite_token,label,status,claimed_at,created_at,property:properties(id,db_id,name,status),database:databases(id,name,type,color)')
        .eq('guest_user_id', user.id)
        .eq('status', 'active')
        .order('claimed_at', { ascending: false })
      if (error) throw error
      setLinks((data ?? []) as unknown as GuestLink[])
    } catch (e) {
      setLoadError(humanizeDbError(e))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [user?.id])

  const greet = greeting()

  return (
    <div className="scr bg-teal">
      <div className="hdr">
        <div className="hdr-av av-grad-guest">
          {(user?.first_name ?? 'G').charAt(0).toUpperCase()}
        </div>
        <div className="hdr-t">
          <div style={{ fontSize: 'var(--fs-call)', fontWeight: 'var(--fw-bold)' }}>prostir</div>
        </div>
        {/* Notifications live in the tab bar (with unread badge) — a header
            bell here duplicated that tab and confused users. */}
        <div className="hdr-sp" />
      </div>

      <div className="body has-tabbar">
        <div className="greet">{greet}, {user?.first_name}</div>
        <div className="display">{tr('Мої обʼєкти')}</div>

        <div className="stat-g cols-2">
          <div className="stat glass-s">
            <div className="stat-n">{links.length}</div>
            <div className="stat-l">{pluralUk(links.length, tr('Доступ'), tr('Доступи'), tr('Доступів'))}</div>
          </div>
          <div className="stat glass-s">
            <div className="stat-n">{links.filter(l => l.property_id).length}</div>
            <div className="stat-l">{tr('Обʼєктів')}</div>
          </div>
        </div>

        {loading || (links.length === 0 && !loadError && otherCount === null) ? (
          <SkeletonLoader rowHeight={69} />
        ) : loadError ? (
          <RetryState subtitle={loadError} onRetry={load} />
        ) : links.length === 0 && otherCount ? null : links.length === 0 ? (
          <div className="empty-state" style={{ paddingTop: 'var(--g8)' }}>
            <div className="empty-ic"><IconBuilding size={32} /></div>
            <div className="empty-h">{tr('Немає доступних обʼєктів')}</div>
            <div className="empty-s">{tr('Власник надішле вам запрошення-посилання')}</div>
          </div>
        ) : (
          <div>
            {links.map((link) => {
              const isProperty = !!link.property_id
              const name = isProperty
                ? (link.property?.name ?? tr('Обʼєкт'))
                : (link.database?.name ?? tr('База'))
              const status = isProperty ? (link.property?.status ?? null) : null
              const open = () => {
                if (isProperty) navigate('property-detail', { propertyId: link.property_id!, dbId: link.property?.db_id })
                else navigate('db-objects', { dbId: link.db_id! })
              }

              return (
                <div
                  key={link.id}
                  className="glass-s"
                  style={{ margin: '0 var(--g3) var(--g2-5)', borderRadius: 'var(--r-md)', padding: 'var(--g3) 14px', display: 'flex', alignItems: 'center', gap: 'var(--g3)', cursor: 'pointer' }}
                  role="button"
                  tabIndex={0}
                  onClick={open}
                  onKeyDown={onActivateKey(open)}
                >
                  <div style={{ width: 40, height: 40, borderRadius: 'var(--r-sm)', background: isProperty ? 'rgba(74,222,128,.15)' : 'var(--info-bg)', display: 'flex', alignItems: 'center', justifyContent: 'center', flexShrink: 0 }}>
                    {isProperty
                      ? <IconKey size={18} color="var(--ok-bright)" />
                      : <IconBuilding size={18} color="var(--info)" />}
                  </div>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div style={{ fontSize: 'var(--fs-sub)', fontWeight: 'var(--fw-semi)', color: 'var(--t1)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {name}
                    </div>
                    {link.label && (
                      <div style={{ fontSize: 'var(--fs-cap1)', color: 'var(--t3)', marginTop: 2, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {link.label}
                      </div>
                    )}
                    {status && <div style={{ marginTop: 'var(--g1)' }}><StatusBadge status={status} /></div>}
                    {!isProperty && (
                      <div style={{ fontSize: 'var(--fs-cap1)', color: 'var(--t3)', marginTop: 2 }}>{tr('База обʼєктів')}</div>
                    )}
                  </div>
                  <IconChevronRight size={12} color="var(--t4)" />
                </div>
              )
            })}
          </div>
        )}

        <OtherAccess show={['subscriptions', 'team']} onCount={setOtherCount} hidden={loading} />

        <div style={{ height: 100 }} />
      </div>

      <TabBar />
    </div>
  )
}
