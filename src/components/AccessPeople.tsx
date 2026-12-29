'use client'

import { useEffect, useMemo, useState } from 'react'
import { supabase } from '@/lib/supabase'
import { useAppSlice } from '@/store/appStore'
import ActionSheet from '@/components/ui/ActionSheet'
import { IconChevronRight } from '@/components/Icons'
import { hapticImpact } from '@/lib/telegram'
import { pluralUk } from '@/lib/utils'
import { tr } from '@/lib/i18n'

/**
 * «Хто має доступ» — люди, яких власник сам пустив у свої бази: команда
 * (`db_members`, редагують) і гості (`guest_links`, переглядають). Лише
 * АКТИВНІ: очікуване запрошення ще нікого не пустило, відкликане — уже ні.
 *
 * Мовчазно ховається, якщо людей немає або запит упав: це підказка на зведенні,
 * а не екран керування — помилку там покаже сам `team`/`manage-guests`.
 */

interface Person {
  key: string
  name: string
  kind: 'team' | 'guest'
  dbId: string | null
  propertyId: string | null
}

interface MemberRow { id: string; db_id: string; user_id: string | null; member_name: string | null }
interface GuestRow { id: string; db_id: string | null; property_id: string | null; guest_user_id: string | null; guest_name: string | null }

const AVATAR_TONES = ['var(--info)', 'var(--violet)', 'var(--ok-bright)', 'var(--warn)', 'var(--pink)']

function tone(s: string): string {
  let h = 0
  for (const ch of s) h = (h * 31 + ch.charCodeAt(0)) | 0
  return AVATAR_TONES[Math.abs(h) % AVATAR_TONES.length]
}

function initials(name: string): string {
  const w = name.replace(/[«»"'.,]/g, ' ').split(/\s+/).filter(Boolean)
  return w.slice(0, 2).map((x) => [...x][0]).join('').toUpperCase() || '?'
}

// Розкладка «орбітою», як на референсі: один більший у центрі, решта навколо.
// dx/dy — куди аватар відходить на дотик (від центру назовні); d — зсув фази
// «плавання», щоб аватари не рухались строєм.
// t — період дрейфу: різний у кожного, інакше орбіта крутиться «строєм».
const SLOTS: Array<{ x: number; y: number; s: number; dx: number; dy: number; d: number; t: number }> = [
  { x: 34, y: 14, s: 40, dx: 0, dy: 0, d: 0, t: 7.2 },
  { x: 2, y: 2, s: 26, dx: -4, dy: -3, d: -1.1, t: 5.6 },
  { x: 82, y: 4, s: 24, dx: 4, dy: -3, d: -2.3, t: 6.4 },
  { x: 6, y: 40, s: 22, dx: -4, dy: 3, d: -0.6, t: 5.1 },
  { x: 80, y: 38, s: 26, dx: 4, dy: 3, d: -1.7, t: 6.9 },
]

/**
 * `onCount` — для хоста, що резервує місце під орбіту ДО відповіді: орбіта вища
 * за колонку суми, і її поява без резерву зсувала вміст «Моїх баз» на 15px.
 */
export default function AccessPeople({ dbs, ownerId, onCount }: { dbs: Array<{ id: string; name: string }>; ownerId: string | undefined; onCount?: (n: number) => void }) {
  const { navigate } = useAppSlice('navigate')
  const [people, setPeople] = useState<Person[]>([])
  const [open, setOpen] = useState(false)
  const idsKey = dbs.map((d) => d.id).sort().join(',')

  useEffect(() => {
    if (!ownerId || !idsKey) { setPeople([]); return }
    let alive = true
    const ids = idsKey.split(',')
    void Promise.all([
      supabase.from('db_members').select('id,db_id,user_id,member_name').in('db_id', ids).eq('status', 'active'),
      supabase.from('guest_links').select('id,db_id,property_id,guest_user_id,guest_name').eq('owner_id', ownerId).eq('status', 'active'),
    ]).then(([m, g]) => {
      if (!alive) return
      // Одна людина — один рядок: член команди у двох базах або гість із двома
      // посиланнями інакше роздували б «N людей мають доступ». Команда йде
      // першою, тож людина з обома ролями показана як команда (ширше право).
      const seen = new Set<string>()
      const out: Person[] = []
      const push = (uid: string | null, p: Person) => {
        const k = uid ? `u${uid}` : p.key
        if (seen.has(k)) return
        seen.add(k)
        out.push(p)
      }
      for (const r of (m.error ? [] : (m.data ?? [])) as MemberRow[]) {
        push(r.user_id, { key: `t${r.id}`, name: r.member_name || tr('Учасник команди'), kind: 'team', dbId: r.db_id, propertyId: null })
      }
      // Гість ОБʼЄКТА має db_id = null (CreateInviteScreen) — його не можна
      // відкидати: доступ у нього є, просто до одного обʼєкта, а не до бази.
      for (const r of (g.error ? [] : (g.data ?? [])) as GuestRow[]) {
        if (!r.db_id && !r.property_id) continue
        push(r.guest_user_id, { key: `g${r.id}`, name: r.guest_name || tr('Гість'), kind: 'guest', dbId: r.db_id, propertyId: r.property_id })
      }
      setPeople(out)
      onCount?.(out.length)
    })
    return () => { alive = false }
  }, [ownerId, idsKey, onCount])

  const dbName = useMemo(() => new Map(dbs.map((d) => [d.id, d.name])), [dbs])

  if (people.length === 0) return null
  const shown = people.slice(0, SLOTS.length)
  const label = pluralUk(people.length, tr('людина має доступ'), tr('людини мають доступ'), tr('людей мають доступ'))

  return (
    <>
      <button
        type="button"
        className="ap-btn"
        aria-label={`${people.length} ${label}`}
        onClick={() => { hapticImpact('light'); setOpen(true) }}
      >
        <span className="ap-orbit" aria-hidden="true">
          {shown.map((p, i) => (
            <span
              key={p.key}
              className="ap-slot"
              style={{
                left: SLOTS[i].x, top: SLOTS[i].y, width: SLOTS[i].s, height: SLOTS[i].s,
                animationDelay: `${SLOTS[i].d}s`, animationDuration: `${SLOTS[i].t}s`, animationDirection: i % 2 ? 'reverse' : 'normal',
                ['--tone' as string]: tone(p.name), ['--dx' as string]: `${SLOTS[i].dx}px`, ['--dy' as string]: `${SLOTS[i].dy}px`,
              }}
            >
              <span className="ap-av" style={{ fontSize: Math.round(SLOTS[i].s * 0.38) }}>{initials(p.name)}</span>
            </span>
          ))}
        </span>
      </button>

      <ActionSheet open={open} title={tr('Хто має доступ')} subtitle={tr('Команда редагує, гості лише переглядають')}
        onClose={() => setOpen(false)}
        actions={[{ label: tr('Закрити'), variant: 'secondary', onClick: () => setOpen(false) }]}
      >
        <div className="sheet-group">
          {people.map((p) => (
            <button
              key={p.key}
              type="button"
              className="sheet-row"
              onClick={() => {
                setOpen(false)
                if (p.kind === 'team' && p.dbId) navigate('team', { dbId: p.dbId })
                else if (p.propertyId) navigate('manage-guests', { propertyId: p.propertyId })
                else if (p.dbId) navigate('manage-guests', { dbId: p.dbId })
              }}
            >
              <span className="ap-av ap-av-row" style={{ ['--tone' as string]: tone(p.name) }} aria-hidden="true">{initials(p.name)}</span>
              <span className="sheet-lbl">
                {p.name}
                <small className="ap-sub">
                  {p.kind === 'team' ? tr('Команда') : tr('Гість')} · {p.dbId ? (dbName.get(p.dbId) ?? '') : tr('один обʼєкт')}
                </small>
              </span>
              <IconChevronRight size={16} className="sheet-chev" />
            </button>
          ))}
        </div>
      </ActionSheet>
    </>
  )
}
