'use client'

import { useEffect, useRef, useState } from 'react'
import { Photo } from '@/components/ui/Photo'
import { supabase } from '@/lib/supabase'
import { TG_BOT, buildDeepLink } from '@/lib/telegram'
import { IconBuilding, IconRuler, IconMapPin, IconBolt, IconPhoto, IconLink, IconWifiOff, IconTabBookmark } from '@/components/Icons'
import { photoUrl, calcRentUtils, basisArea, hasArea, areaPair, rentUnitLabel, parkingTypeLabel, formatPrice, objectsWord, pluralUk, DB_COLORS } from '@/lib/utils'
import { tr } from '@/lib/i18n'
import { UTILITY_META } from '@/lib/utilityMeta'

// ── data types returned by the RPCs ──────────────────────────────────────────

interface PropertyPreview {
  property_id: string
  property_name: string
  property_status: 'free' | 'occupied' | 'for_sale'
  property_floor: string | null
  property_area_useful: number | null
  property_area_total: number | null
  property_area_basis: string | null
  property_rent_type: 'per_m2' | 'fixed' | 'per_day'
  property_rent_rate: number | null
  property_utilities_rate: number | null
  property_description: string | null
  property_address: string | null
  property_has_parking: boolean
  property_parking_spaces: number
  property_parking_type: 'underground' | 'covered' | 'open' | null
  property_ev_charger: boolean
  property_sale_price: number | null
  share_expires_at: string | null
  db_id: string
  db_name: string
  db_type: string
  db_color: string
  owner_first_name: string
  owner_last_name: string | null
  owner_tg_username: string | null
  owner_phone: string | null
  // Optional until migration 040 is applied — the client must not assume them.
  owner_currency?: string | null
  // Optional until 064; уже злите COALESCE(обʼєкт, база) на боці превʼю.
  property_landlord_name?: string | null
  // З 081. До накату ключа немає зовсім — блок просто не малюється.
  property_utilities?: string[] | null
  photos: string[]
}

interface DbRow {
  db_id: string
  db_name: string
  db_type: string
  db_color: string
  share_expires_at: string | null
  property_id: string | null
  property_name: string | null
  property_status: string | null
  property_floor: string | null
  property_area_useful: number | null
  property_area_total: number | null
  property_rent_type: string | null
  property_rent_rate: number | null
  property_sale_price?: number | null
  property_description: string | null
  owner_first_name: string
  owner_last_name: string | null
  owner_tg_username: string | null
  owner_phone: string | null
  owner_currency?: string | null
  property_landlord_name?: string | null
  first_photo: string | null
}

interface ColRow {
  collection_id: string
  collection_name: string
  share_expires_at: string | null
  realtor_first_name: string
  realtor_last_name: string | null
  realtor_tg_username: string | null
  realtor_phone: string | null
  property_id: string | null
  property_name: string | null
  property_status: string | null
  property_floor: string | null
  property_area_useful: number | null
  property_area_total: number | null
  property_rent_type: string | null
  property_rent_rate: number | null
  property_sale_price?: number | null
  property_description: string | null
  owner_currency?: string | null
  db_id: string | null
  db_name: string | null
  db_type: string | null
  db_color: string | null
  first_photo: string | null
}

// ── helpers ───────────────────────────────────────────────────────────────────

const STATUS_LABEL = (): Record<string, string> => ({ free: tr('Вільно'), occupied: tr('Зайнято'), for_sale: tr('Продаж') })
const STATUS_COLOR: Record<string, string> = {
  free: 'rgba(74,222,128,1)',
  occupied: 'rgba(251,191,36,1)',
  for_sale: 'rgba(96,165,250,1)',
}
const STATUS_BG: Record<string, string> = {
  free: 'rgba(74,222,128,.15)',
  occupied: 'rgba(251,191,36,.15)',
  for_sale: 'rgba(96,165,250,.15)',
}
const DB_TYPE_LABEL = (): Record<string, string> => ({
  business_center: tr('Бізнес-центр'),
  residential: tr('Житловий комплекс'),
  retail: tr('Торговий центр'),
  warehouse: tr('Склад'),
  individual: tr('Індивідуальний обʼєкт'),
  parking: tr('Паркінг'),
})

function fmtArea(u: number | null, t: number | null) { const s = areaPair(u, t); return s ? tr('{0} м²', s) : null }
// Currency comes from the owner's profile (migration 040); default to USD for
// responses from a not-yet-migrated backend.
function fmtPrice(n: number | null, currency?: string | null, suffix = '') {
  if (n == null) return null
  return `${formatPrice(n, currency ?? 'USD')}${suffix}`
}

// ── shared UI pieces ──────────────────────────────────────────────────────────

const s = {
  wrap: {
    height: '100%',
    overflowY: 'auto',
    WebkitOverflowScrolling: 'touch',
    background: 'linear-gradient(160deg,#0d0521 0%,#0a0a14 50%,#050d1a 100%)',
    fontFamily: '-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif',
    color: '#fff',
    WebkitFontSmoothing: 'antialiased',
  } as React.CSSProperties,
  hdr: {
    display: 'flex', alignItems: 'center', justifyContent: 'space-between',
    padding: '14px var(--g4) var(--g2-5)',
    borderBottom: '.5px solid rgba(255,255,255,.08)',
    position: 'sticky', top: 0, zIndex: 'var(--z-header)',
    background: 'rgba(10,10,20,.88)',
    backdropFilter: 'blur(20px)',
    WebkitBackdropFilter: 'blur(20px)',
  } as React.CSSProperties,
  logo: {
    display: 'flex', alignItems: 'center', gap: 'var(--g2)',
  } as React.CSSProperties,
  logoBox: {
    width: 32, height: 32, borderRadius: 9,
    background: 'linear-gradient(135deg,#7AB3FF 0%,#A87CFF 50%,#FF7AB8 100%)',
    display: 'flex', alignItems: 'center', justifyContent: 'center',
    fontSize: 'var(--fs-call)', fontWeight: 700, color: '#fff',
  } as React.CSSProperties,
  logoName: { fontSize: 'var(--fs-sub)', fontWeight: 700, letterSpacing: '-.02em' } as React.CSSProperties,
  tgBtn: {
    display: 'flex', alignItems: 'center', gap: 'var(--g1-5)',
    padding: '7px 14px', borderRadius: 20,
    background: 'linear-gradient(135deg,#2AABEE,#229ED9)',
    color: '#fff', fontSize: 'var(--fs-foot)', fontWeight: 600,
    textDecoration: 'none', border: 'none', cursor: 'pointer',
    boxShadow: '0 3px 12px rgba(34,158,217,.35)',
    whiteSpace: 'nowrap',
  } as React.CSSProperties,
  // Стрілка галереї. Винесена в стилі, бо тепер двічі однакова, і головне —
  // 44px замість 32: кнопка лежить ПОВЕРХ фото, тобто промах веде до
  // випадкового тапу по знімку, а не в порожнечу.
  galArrow: {
    position: 'absolute' as const, top: '50%', transform: 'translateY(-50%)',
    background: 'rgba(0,0,0,.5)', border: 'none', borderRadius: '50%',
    width: 44, height: 44, color: '#fff', fontSize: 'var(--fs-lead)',
    cursor: 'pointer', alignItems: 'center', justifyContent: 'center',
  },
  tgIconBtn: {
    display: 'flex', alignItems: 'center', justifyContent: 'center',
    // 44px — Apple HIG. Це ЄДИНА дія в шапці публічної сторінки, тобто
    // головний шлях відвідувача до власника; 36px тут коштували б угодою.
    width: 44, height: 44, borderRadius: '50%', flexShrink: 0,
    background: 'linear-gradient(135deg,#2AABEE,#229ED9)',
    color: '#fff',
    textDecoration: 'none', cursor: 'pointer',
    border: '.5px solid rgba(255,255,255,.22)',
    boxShadow: '0 3px 14px rgba(34,158,217,.4), inset 0 1px 0 rgba(255,255,255,.28)',
  } as React.CSSProperties,
  card: {
    margin: 'var(--g3)', borderRadius: 16,
    background: 'rgba(255,255,255,.06)',
    border: '.5px solid rgba(255,255,255,.12)',
    backdropFilter: 'blur(20px)',
    WebkitBackdropFilter: 'blur(20px)',
    overflow: 'hidden',
  } as React.CSSProperties,
  pad: { padding: '14px var(--g4)' } as React.CSSProperties,
  sectionTitle: {
    fontSize: 'var(--fs-cap2)', fontWeight: 700, color: 'rgba(255,255,255,.4)',
    letterSpacing: '.08em', textTransform: 'uppercase',
    marginBottom: 'var(--g2-5)',
  } as React.CSSProperties,
  divider: {
    height: .5, background: 'rgba(255,255,255,.08)', margin: '0 var(--g4)',
  } as React.CSSProperties,
  bottomCta: {
    padding: '12px 16px calc(24px + env(safe-area-inset-bottom))',
    position: 'sticky', bottom: 0,
    background: 'rgba(10,10,20,.92)',
    backdropFilter: 'blur(20px)',
    WebkitBackdropFilter: 'blur(20px)',
    borderTop: '.5px solid rgba(255,255,255,.08)',
  } as React.CSSProperties,
  mainBtn: {
    display: 'block', width: '100%',
    padding: '15px var(--g6)', borderRadius: 15,
    background: 'linear-gradient(135deg,#3BB7F5 0%,#2AABEE 45%,#1E96D2 100%)',
    color: '#fff', fontSize: 'var(--fs-call)', fontWeight: 700,
    textDecoration: 'none', textAlign: 'center',
    border: '.5px solid rgba(255,255,255,.22)',
    boxShadow: '0 8px 28px rgba(34,158,217,.45), 0 2px 6px rgba(0,0,0,.25), inset 0 1px 0 rgba(255,255,255,.3)',
    letterSpacing: '-.01em',
  } as React.CSSProperties,
  contactBtn: {
    flex: 1, padding: 'var(--g3) var(--g4)', borderRadius: 13,
    fontSize: 'var(--fs-note)', fontWeight: 600, textAlign: 'center',
    textDecoration: 'none', display: 'flex',
    alignItems: 'center', justifyContent: 'center', gap: 7,
    boxShadow: 'inset 0 1px 0 rgba(255,255,255,.08)',
  } as React.CSSProperties,
}

// ── global interaction styles (press feedback, loader animation) ──────────────

function GlobalStyles() {
  return (
    <style>{`
      /* ПУБЛІЧНА /v ЛИШАЄТЬСЯ ТЕЛЕФОННОЮ РАМКОЮ, хоч живе всередині того самого
         #app-root, що й застосунок. Причина: це не Mini App, а сторінка, яку
         сторонній відкриває у звичайному браузері — оголошення обʼєкта на
         1100px читалось би як розтягнута верстка, а не як картка. Змінна, а не
         правило з !important: перевизначається лише вхід у формулу ширини.
         Інлайновий тег стилю (а не клас через ефект) — щоб не було кадру з
         широкою рамкою до гідратації.
         У ЦЬОМУ ТЕКСТІ НЕ МОЖНА писати назву тега в кутових дужках: сервер
         екранує її в тексті стилю, клієнт — ні, і гідратація падає (#418). */
      #app-root { --frame-w: 430px; }
      .v-btn { transition: transform .18s cubic-bezier(.2,.8,.3,1), filter .18s ease, box-shadow .18s ease; -webkit-tap-highlight-color: transparent; }
      .v-btn:active { transform: scale(.96); filter: brightness(.92); }
      @media (hover: hover) {
        .v-btn:hover { transform: translateY(-1.5px); filter: brightness(1.07); }
      }

      /* Main CTA: periodic sheen sweep + arrow nudge on hover */
      .v-cta { position: relative; overflow: hidden; }
      /* Блик їде \`transform\`-ом, а не \`left\`: \`left\` — це перерахунок лейауту
         КОЖЕН кадр, безкінечно, поки відкрита сторінка, і саме на головній
         кнопці, яку бачить сторонній. Хід той самий: від -70% до 140% ширини
         кнопки = 210% батька = 210/45 ≈ 466.7% власної ширини блика (відсоток
         у translate береться від самого елемента). */
      .v-cta::after {
        content: ''; position: absolute; top: 0; bottom: 0; left: -70%; width: 45%;
        background: linear-gradient(105deg, transparent, rgba(255,255,255,.32), transparent);
        transform: translateX(0) skewX(-20deg); pointer-events: none;
        animation: vSheen 5s ease-in-out infinite;
      }
      @keyframes vSheen {
        0%, 74% { transform: translateX(0) skewX(-20deg); }
        100% { transform: translateX(466.67%) skewX(-20deg); }
      }
      .v-cta:active { transform: scale(.98); }
      .v-arr { display: inline-block; transition: transform .18s cubic-bezier(.34,1.56,.64,1); }
      @media (hover: hover) { .v-cta:hover .v-arr { transform: translateX(5px); } }

      /* Contact + header buttons: springy icon micro-motion */
      .v-contact svg { transition: transform .2s cubic-bezier(.34,1.56,.64,1); }
      @media (hover: hover) { .v-contact:hover svg { transform: scale(1.18) rotate(-8deg); } }
      .v-tg svg { transition: transform .22s cubic-bezier(.34,1.56,.64,1); }
      @media (hover: hover) { .v-tg:hover svg { transform: rotate(-14deg) scale(1.12) translateX(-1px); } }

      /* Content entrance: cards rise in with a stagger (delay set inline) */
      .v-rise { animation: vRise .38s cubic-bezier(.22,.9,.34,1) backwards; }
      @keyframes vRise { from { opacity: 0; transform: translateY(12px); } }

      /* Gallery: thumb hover (поява знімка — \`.photo-img\` у globals.css) */
      .v-thumb { transition: transform .16s ease, border-color .16s ease, opacity .16s ease; }
      @media (hover: hover) { .v-thumb:hover { transform: scale(1.07); } }
      .v-thumb:active { transform: scale(.94); }

      /* Empty-state / error emoji gently floats */
      .v-float { animation: vFloat 3.2s ease-in-out infinite; }
      @keyframes vFloat { 0%, 100% { transform: translateY(0); } 50% { transform: translateY(-5px); } }

      .v-pulse { animation: vPulse 1.8s ease-in-out infinite; }
      @keyframes vPulse { 0%, 100% { transform: scale(1); opacity: 1; } 50% { transform: scale(1.07); opacity: .82; } }
      .v-spin { animation: vSpin .8s linear infinite; }
      @keyframes vSpin { to { transform: rotate(360deg); } }

      @media (prefers-reduced-motion: reduce) {
        .v-btn, .v-arr, .v-contact svg, .v-tg svg, .v-thumb { transition: none; }
        .v-cta::after, .v-rise, .v-float, .v-pulse { animation: none; }
        .v-rise { opacity: 1; }
      }
    `}</style>
  )
}

// ── PhotoGallery component ────────────────────────────────────────────────────

function PhotoGallery({ paths }: { paths: string[] }) {
  const [active, setActive] = useState(0)
  const touchStartX = useRef<number | null>(null)

  // Prefetch neighbours so swiping/arrowing doesn't flash a blank frame on
  // slow networks.
  useEffect(() => {
    for (const p of [paths[active + 1], paths[active - 1]]) {
      if (p) new window.Image().src = photoUrl(p)
    }
  }, [active, paths])

  // Desktop viewers get arrow-key navigation (buttons stay for touch/mouse).
  useEffect(() => {
    if (paths.length < 2) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'ArrowLeft') setActive(a => Math.max(0, a - 1))
      else if (e.key === 'ArrowRight') setActive(a => Math.min(paths.length - 1, a + 1))
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [paths.length])

  if (paths.length === 0) return null

  function onTouchStart(e: React.TouchEvent) {
    touchStartX.current = e.touches[0].clientX
  }
  function onTouchEnd(e: React.TouchEvent) {
    if (touchStartX.current === null) return
    const dx = e.changedTouches[0].clientX - touchStartX.current
    const SWIPE_THRESHOLD = 40
    if (dx > SWIPE_THRESHOLD) setActive(a => Math.max(0, a - 1))
    else if (dx < -SWIPE_THRESHOLD) setActive(a => Math.min(paths.length - 1, a + 1))
    touchStartX.current = null
  }

  return (
    <div style={{ background: 'rgba(0,0,0,.4)', overflow: 'hidden', borderRadius: '0 0 0 0' }}>
      <div
        style={{ position: 'relative', width: '100%', paddingTop: '62%', overflow: 'hidden', touchAction: 'pan-y' }}
        onTouchStart={onTouchStart}
        onTouchEnd={onTouchEnd}
      >
        {/* `key` перемонтовує знімок на кожне гортання, і новий проявляється,
            коли приїдуть БАЙТИ. Доти тут був фейд при монтуванні: на повільній
            мережі він добігав на порожньому елементі, а фото зʼявлялось ривком. */}
        <Photo
          key={active}
          src={photoUrl(paths[active])}
          alt={tr('Фото обʼєкта {0} з {1}', active + 1, paths.length)}
          eager={active === 0}
          style={{ position: 'absolute', inset: 0, width: '100%', height: '100%', objectFit: 'cover' }}
          fallback={<span className="photo-miss" aria-hidden="true"><IconPhoto size={24} /></span>}
        />
        {paths.length > 1 && (
          <>
            <div style={{
              position: 'absolute', bottom: 10, right: 12,
              background: 'rgba(0,0,0,.55)', backdropFilter: 'blur(8px)', WebkitBackdropFilter: 'blur(8px)',
              borderRadius: 'var(--r-xs)', padding: '3px 9px',
              fontSize: 'var(--fs-cap1)', fontWeight: 600, color: '#fff',
            }}>
              {active + 1}/{paths.length}
            </div>
            {/* `aria-label` обовʼязковий: підпис кнопки — гліф «‹», який читалка
                озвучує як назву пунктуаційного знака, тобто ніяк. */}
            <button
              className="v-btn"
              aria-label={tr('Попереднє фото')}
              onClick={() => setActive(a => Math.max(0, a - 1))}
              style={{ ...s.galArrow, left: 8, display: active === 0 ? 'none' : 'flex' }}
            >‹</button>
            <button
              className="v-btn"
              aria-label={tr('Наступне фото')}
              onClick={() => setActive(a => Math.min(paths.length - 1, a + 1))}
              style={{ ...s.galArrow, right: 8, display: active === paths.length - 1 ? 'none' : 'flex' }}
            >›</button>
          </>
        )}
      </div>
      {paths.length > 1 && (
        <div style={{ display: 'flex', gap: 'var(--g1-5)', padding: 'var(--g2) var(--g3)', overflowX: 'auto' }}>
          {paths.map((p, i) => (
            <button key={i} className="v-thumb" onClick={() => setActive(i)}
              aria-label={tr('Фото {0} з {1}', i + 1, paths.length)}
              aria-current={active === i ? 'true' : undefined}
              style={{
              flexShrink: 0, width: 56, height: 44, borderRadius: 8,
              overflow: 'hidden', border: active === i ? '2px solid #2AABEE' : '2px solid transparent',
              padding: 0, cursor: 'pointer', background: 'none',
              opacity: active === i ? 1 : .7,
            }}>
              <Photo src={photoUrl(p)} alt="" style={{ width: '100%', height: '100%', objectFit: 'cover' }} />
            </button>
          ))}
        </div>
      )}
    </div>
  )
}

// ── page header ───────────────────────────────────────────────────────────────

function PageHeader({ deepLink }: { deepLink: string }) {
  return (
    <header style={s.hdr}>
      <div style={s.logo}>
        <div style={s.logoBox}>P</div>
        <span style={s.logoName}>prostir</span>
      </div>
      <a href={deepLink} style={s.tgIconBtn} className="v-btn v-tg" aria-label={tr('Відкрити в Telegram')}>
        <svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor">
          <path d="M12 0C5.373 0 0 5.373 0 12s5.373 12 12 12 12-5.373 12-12S18.627 0 12 0zm5.894 8.221l-1.97 9.28c-.145.658-.537.818-1.084.508l-3-2.21-1.447 1.394c-.16.16-.295.295-.605.295l.213-3.053 5.56-5.023c.242-.213-.054-.333-.373-.12L6.88 13.47l-2.967-.924c-.643-.204-.657-.643.136-.953l11.57-4.461c.537-.194 1.006.131.275.089z"/>
        </svg>
      </a>
    </header>
  )
}

// ── contact row ───────────────────────────────────────────────────────────────

function ContactRow({ firstName, lastName, phone, tgUsername, label }: {
  firstName: string; lastName?: string | null
  phone?: string | null; tgUsername?: string | null; label: string
}) {
  const fullName = [firstName, lastName].filter(Boolean).join(' ')
  return (
    <div className="v-rise" style={{ ...s.card, ...s.pad, animationDelay: '280ms' }}>
      <div style={s.sectionTitle}>{label}</div>
      <div style={{ fontSize: 'var(--fs-sub)', fontWeight: 600, color: 'rgba(255,255,255,.9)', marginBottom: 'var(--g3)' }}>
        {fullName}
      </div>
      <div style={{ display: 'flex', gap: 'var(--g2)' }}>
        {phone && (
          <a href={`tel:${phone}`} className="v-btn v-contact" style={{
            ...s.contactBtn,
            background: 'linear-gradient(135deg,rgba(74,222,128,.18),rgba(74,222,128,.07))',
            border: '.5px solid rgba(74,222,128,.35)',
            color: 'var(--ok-bright)',
          }}>
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
              <path d="M22 16.92v3a2 2 0 01-2.18 2 19.79 19.79 0 01-8.63-3.07A19.5 19.5 0 013.07 9.8 19.79 19.79 0 01.22 1.22 2 2 0 012.18 0h3a2 2 0 012 1.72c.127.96.361 1.903.7 2.81a2 2 0 01-.45 2.11L6.91 7.91a16 16 0 006.72 6.72l1.06-1.06a2 2 0 012.11-.45c.907.339 1.85.573 2.81.7A2 2 0 0122 16.92z"/>
            </svg>
            {tr('Зателефонувати')}
          </a>
        )}
        {tgUsername && (
          <a href={`https://t.me/${tgUsername}`} target="_blank" rel="noreferrer" className="v-btn v-contact" style={{
            ...s.contactBtn,
            background: 'linear-gradient(135deg,rgba(42,171,238,.18),rgba(42,171,238,.07))',
            border: '.5px solid rgba(42,171,238,.35)',
            color: '#2AABEE',
          }}>
            <svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor">
              <path d="M12 0C5.373 0 0 5.373 0 12s5.373 12 12 12 12-5.373 12-12S18.627 0 12 0zm5.894 8.221l-1.97 9.28c-.145.658-.537.818-1.084.508l-3-2.21-1.447 1.394c-.16.16-.295.295-.605.295l.213-3.053 5.56-5.023c.242-.213-.054-.333-.373-.12L6.88 13.47l-2.967-.924c-.643-.204-.657-.643.136-.953l11.57-4.461c.537-.194 1.006.131.275.089z"/>
            </svg>
            @{tgUsername}
          </a>
        )}
        {!phone && !tgUsername && (
          <span style={{ fontSize: 'var(--fs-foot)', color: 'rgba(255,255,255,.4)' }}>{tr('Контакти не вказані')}</span>
        )}
      </div>
    </div>
  )
}

// ── Property view ─────────────────────────────────────────────────────────────

function PropertyView({ data, token }: { data: PropertyPreview; token: string }) {
  const deepLink = buildDeepLink(`prop_${token}`)
  const status = data.property_status
  const currency = data.owner_currency

  useEffect(() => { document.title = `${data.property_name} — prostir` }, [data.property_name])

  // Use the same helper as the app so the public page shows an identical figure
  // (rounding + rent/expenses keyed off the object's chosen basis area).
  const { total: rentTotal } = calcRentUtils(
    data.property_area_useful,
    data.property_area_total,
    data.property_rent_rate,
    data.property_rent_type,
    data.property_utilities_rate,
    data.property_area_basis,
    data.db_type === 'parking',
  )
  const basisAreaVal = basisArea(data.property_area_useful, data.property_area_total, data.property_area_basis)

  return (
    <div style={s.wrap}>
      <PageHeader deepLink={deepLink} />

      {data.photos.length > 0 && (
        <div className="v-rise" style={{ margin: 'var(--g3)', borderRadius: 16, overflow: 'hidden' }}>
          <PhotoGallery paths={data.photos} />
        </div>
      )}

      {/* Status + title */}
      <div className="v-rise" style={{ ...s.card, ...s.pad, animationDelay: '40ms' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--g2)', marginBottom: 'var(--g2-5)' }}>
          <span style={{
            fontSize: 'var(--fs-cap1)', fontWeight: 700, padding: 'var(--g1) var(--g2-5)', borderRadius: 8,
            background: STATUS_BG[status] ?? STATUS_BG.free,
            color: STATUS_COLOR[status] ?? STATUS_COLOR.free,
          }}>
            {STATUS_LABEL()[status] ?? status}
          </span>
          {data.property_floor && (
            <span style={{ fontSize: 'var(--fs-foot)', color: 'rgba(255,255,255,.55)', display: 'inline-flex', alignItems: 'center', gap: 'var(--g1)' }}>
              <IconBuilding size={12} color="rgba(255,255,255,.55)" />{tr('{0} поверх', data.property_floor)}
            </span>
          )}
        </div>
        <div style={{ fontSize: 'var(--fs-t2)', fontWeight: 700, letterSpacing: '-.02em', marginBottom: 'var(--g1-5)' }}>
          {data.property_name}
        </div>
        <div style={{ fontSize: 'var(--fs-foot)', color: 'rgba(255,255,255,.5)', display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}>
          <IconMapPin size={14} color="rgba(255,255,255,.5)" />
          {[data.db_name, DB_TYPE_LABEL()[data.db_type]].filter(Boolean).join(' • ')}
        </div>
        {data.property_address && (
          <div style={{ fontSize: 'var(--fs-foot)', color: 'rgba(255,255,255,.5)', marginTop: 'var(--g1)' }}>
            {data.property_address}
          </div>
        )}
        {data.property_landlord_name && (
          <div style={{ fontSize: 'var(--fs-foot)', color: 'rgba(255,255,255,.5)', marginTop: 'var(--g1)', display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}>
            <IconBuilding size={14} color="rgba(255,255,255,.5)" />
            <span style={{ minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
              {tr('Орендодавець:')}{' '}{data.property_landlord_name}
            </span>
          </div>
        )}
      </div>

      {/* Area */}
      {(hasArea(data.property_area_useful) || hasArea(data.property_area_total)) && (
        <div className="v-rise" style={{ ...s.card, animationDelay: '80ms' }}>
          <div style={{ display: 'flex' }}>
            {hasArea(data.property_area_useful) && (
              <div style={{ flex: 1, padding: 'var(--g3) var(--g4)', borderRight: '.5px solid rgba(255,255,255,.08)' }}>
                <div style={{ fontSize: 'var(--fs-cap2)', color: 'rgba(255,255,255,.4)', fontWeight: 600, textTransform: 'uppercase', letterSpacing: '.06em', marginBottom: 'var(--g1)' }}>{tr('Корисна площа')}</div>
                <div style={{ fontSize: 'var(--fs-t3)', fontWeight: 700 }}>{data.property_area_useful} <span style={{ fontSize: 'var(--fs-note)' }}>{tr('м²')}</span></div>
              </div>
            )}
            {hasArea(data.property_area_total) && (
              <div style={{ flex: 1, padding: 'var(--g3) var(--g4)' }}>
                <div style={{ fontSize: 'var(--fs-cap2)', color: 'rgba(255,255,255,.4)', fontWeight: 600, textTransform: 'uppercase', letterSpacing: '.06em', marginBottom: 'var(--g1)' }}>{tr('Розрахункова площа')}</div>
                <div style={{ fontSize: 'var(--fs-t3)', fontWeight: 700 }}>{data.property_area_total} <span style={{ fontSize: 'var(--fs-note)' }}>{tr('м²')}</span></div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Price */}
      {status === 'for_sale' && data.property_sale_price ? (
        <div className="v-rise" style={{ ...s.card, ...s.pad, animationDelay: '120ms' }}>
          <div style={s.sectionTitle}>{tr('Ціна продажу')}</div>
          <div className="num" style={{ fontSize: 'var(--fs-t1)', fontWeight: 800, color: '#60a5fa', letterSpacing: '-.03em' }}>
            {fmtPrice(data.property_sale_price, currency)}
          </div>
        </div>
      ) : data.property_rent_rate ? (
        <div className="v-rise" style={{ ...s.card, ...s.pad, animationDelay: '120ms' }}>
          <div style={s.sectionTitle}>{tr('Орендна ставка')}</div>
          <div style={{ fontSize: 'var(--fs-foot)', color: 'rgba(255,255,255,.5)', marginBottom: 'var(--g1-5)' }}>
            {data.property_rent_type === 'fixed' ? tr('Фіксована оплата')
              : data.property_rent_type === 'per_day' ? tr('Подобова оплата') : tr('За м²')}
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--g1-5)' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ fontSize: 'var(--fs-foot)', color: 'rgba(255,255,255,.6)' }}>{tr('Оренда')}</span>
              <span style={{ fontSize: 'var(--fs-head)', fontWeight: 700 }}>
                {fmtPrice(data.property_rent_rate, currency, rentUnitLabel(data.property_rent_type))}
              </span>
            </div>
            {(data.property_utilities_rate ?? 0) > 0 && (
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span style={{ fontSize: 'var(--fs-foot)', color: 'rgba(255,255,255,.6)' }}>{tr('Експлуатаційні')}</span>
                <span style={{ fontSize: 'var(--fs-head)', fontWeight: 700 }}>
                  {fmtPrice(data.property_utilities_rate, currency, basisAreaVal ? tr('/м²') : tr('/міс'))}
                </span>
              </div>
            )}
            {rentTotal > 0 && data.property_rent_type !== 'per_day' && (
              <>
                <div style={{ height: .5, background: 'rgba(255,255,255,.1)', margin: 'var(--g1) 0' }} />
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ fontSize: 'var(--fs-note)', fontWeight: 600, color: 'rgba(255,255,255,.8)' }}>{tr('Разом / місяць')}</span>
                  <span className="num" style={{ fontSize: 'var(--fs-t2)', fontWeight: 800, color: 'var(--ok-bright)', letterSpacing: '-.02em' }}>
                    {fmtPrice(rentTotal, currency)}
                  </span>
                </div>
              </>
            )}
          </div>
        </div>
      ) : null}

      {/* Parking spot attributes */}
      {(parkingTypeLabel(data.property_parking_type) || data.property_ev_charger) && (
        <div className="v-rise" style={{ ...s.card, ...s.pad, animationDelay: '160ms' }}>
          <div style={s.sectionTitle}>{tr('Паркомісце')}</div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--g2)' }}>
            {parkingTypeLabel(data.property_parking_type) && (
              <span style={{ fontSize: 'var(--fs-foot)', fontWeight: 600, padding: '5px 11px', borderRadius: 9, background: 'rgba(168,124,255,.15)', color: 'rgba(168,124,255,.95)' }}>
                {parkingTypeLabel(data.property_parking_type)}
              </span>
            )}
            {data.property_ev_charger && (
              <span style={{ fontSize: 'var(--fs-foot)', fontWeight: 600, padding: '5px 11px', borderRadius: 9, background: 'rgba(74,222,128,.15)', color: 'var(--ok-bright)' }}>
                <IconBolt size={14} /> {tr('Зарядка EV')}
              </span>
            )}
          </div>
        </div>
      )}

      {/* Description */}
      {data.property_description && (
        <div className="v-rise" style={{ ...s.card, ...s.pad, animationDelay: '200ms' }}>
          <div style={s.sectionTitle}>{tr('Опис')}</div>
          <div style={{ fontSize: 'var(--fs-note)', color: 'rgba(255,255,255,.75)', lineHeight: 1.55, whiteSpace: 'pre-wrap' }}>
            {data.property_description}
          </div>
        </div>
      )}

      {/* Комунікації (081) — тими самими гліфами, підписами Й чипами
          (`.ps-chips`), що на екрані обʼєкта в застосунку (`UTILITY_META`): власник бачить те саме, що й
          той, кому він надіслав посилання. Невідомий ідентифікатор пропускаємо. */}
      {(() => {
        const utils = (data.property_utilities ?? [])
          .map((id) => UTILITY_META().find((m) => m.id === id))
          .filter((m): m is NonNullable<typeof m> => !!m)
        if (utils.length === 0) return null
        return (
          <div className="v-rise" style={{ ...s.card, ...s.pad, animationDelay: '220ms' }}>
            <div style={s.sectionTitle}>{tr('Комунікації')}</div>
            <div className="ps-chips v-utils" aria-label={tr('Комунікації')}>
              {utils.map((m) => (
                <span key={m.id}>
                  <m.Icon size={14} color={m.color} />{m.label}
                </span>
              ))}
            </div>
          </div>
        )
      })()}

      {/* Parking */}
      {data.property_has_parking && data.property_parking_spaces > 0 && (
        <div className="v-rise" style={{ ...s.card, ...s.pad, animationDelay: '240ms' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--g2)', fontSize: 'var(--fs-note)', color: 'rgba(255,255,255,.75)' }}>
            <span style={{ fontSize: 'var(--fs-lead)' }}>🅟</span>
            {tr('Паркінг:')}{' '}{data.property_parking_spaces} {pluralUk(data.property_parking_spaces, tr('місце'), tr('місця'), tr('місць'))}
          </div>
        </div>
      )}

      <ContactRow
        firstName={data.owner_first_name}
        lastName={data.owner_last_name}
        phone={data.owner_phone}
        tgUsername={data.owner_tg_username}
        label={tr('Власник')}
      />

      {/* Bottom CTA */}
      <div style={s.bottomCta}>
        <a href={deepLink} className="v-btn v-cta" style={s.mainBtn}>
          {tr('Відкрити в Telegram')}{' '}<span className="v-arr">→</span>
        </a>
      </div>

      <div style={{ height: 8 }} />
    </div>
  )
}

// ── Database view ─────────────────────────────────────────────────────────────

function DatabaseView({ rows, token }: { rows: DbRow[]; token: string }) {
  const deepLink = buildDeepLink(`db_${token}`)
  const info = rows[0]

  useEffect(() => {
    if (info) document.title = `${info.db_name} — prostir`
  }, [info])

  if (!info) return null
  const properties = rows.filter(r => r.property_id !== null)

  return (
    <div style={s.wrap}>
      <PageHeader deepLink={deepLink} />

      <div className="v-rise" style={{ ...s.card, ...s.pad }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--g3)', marginBottom: 'var(--g1)' }}>
          {/* db_color is a named token ('purple', 'pink', …) — resolve through
              DB_COLORS; interpolating it into a gradient produces invalid CSS
              ('pink88') and the whole background silently drops. */}
          <div style={{
            width: 40, height: 40, borderRadius: 11, flexShrink: 0,
            background: DB_COLORS[info.db_color] ?? DB_COLORS.purple,
          }} />
          <div>
            <div style={{ fontSize: 'var(--fs-lead)', fontWeight: 700, letterSpacing: '-.02em' }}>{info.db_name}</div>
            <div style={{ fontSize: 'var(--fs-cap1)', color: 'rgba(255,255,255,.5)', marginTop: 2 }}>
              {DB_TYPE_LABEL()[info.db_type] ?? info.db_type}
              {properties.length > 0 && ` • ${properties.length} ${objectsWord(properties.length)}`}
            </div>
          </div>
          <span style={{
            marginLeft: 'auto', fontSize: 'var(--fs-cap2)', fontWeight: 700,
            color: 'rgba(168,124,255,.9)', background: 'rgba(168,124,255,.15)',
            borderRadius: 8, padding: '3px 9px', letterSpacing: '.04em',
          }}>{tr('Публічний перегляд')}</span>
        </div>
      </div>

      {properties.length > 0 ? (
        <div style={{ margin: '0 var(--g3) var(--g3)', display: 'flex', flexDirection: 'column', gap: 'var(--g2)' }}>
          {/* Per-property share tokens are deliberately NOT exposed here — the
              card leads into Telegram, where access is subscription-gated. */}
          {properties.map((p, i) => (
            <a key={p.property_id} href={deepLink} className="v-btn v-rise" style={{ ...s.card, display: 'block', textDecoration: 'none', color: 'inherit', animationDelay: `${Math.min(40 + i * 45, 320)}ms` }}>
              <div style={{ display: 'flex', gap: 0, overflow: 'hidden' }}>
                {p.first_photo && (
                  <div style={{ width: 90, flexShrink: 0, position: 'relative', background: 'var(--glass-2)' }}>
                    <Photo
                      src={photoUrl(p.first_photo)}
                      alt=""
                      style={{ width: 90, height: '100%', minHeight: 90, objectFit: 'cover', display: 'block' }}
                      fallback={<span className="photo-miss" aria-hidden="true"><IconPhoto size={18} /></span>}
                    />
                  </div>
                )}
                <div style={{ flex: 1, padding: 'var(--g3) var(--g4)' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 'var(--g2)' }}>
                    <div style={{ fontSize: 'var(--fs-sub)', fontWeight: 600, flex: 1 }}>{p.property_name}</div>
                    {p.property_status && (
                      <span style={{
                        fontSize: 'var(--fs-cap2)', fontWeight: 700, padding: '3px var(--g2)', borderRadius: 'var(--r-xs)', flexShrink: 0,
                        background: STATUS_BG[p.property_status] ?? STATUS_BG.free,
                        color: STATUS_COLOR[p.property_status] ?? STATUS_COLOR.free,
                      }}>
                        {STATUS_LABEL()[p.property_status] ?? p.property_status}
                      </span>
                    )}
                  </div>
                  <div style={{ display: 'flex', gap: 'var(--g3)', marginTop: 'var(--g1-5)', flexWrap: 'wrap' }}>
                    {p.property_floor && <span style={{ fontSize: 'var(--fs-cap1)', color: 'rgba(255,255,255,.5)', display: 'inline-flex', alignItems: 'center', gap: 3 }}><IconBuilding size={12} color="rgba(255,255,255,.5)" />{tr('{0} пов.', p.property_floor)}</span>}
                    {areaPair(p.property_area_useful, p.property_area_total) && <span style={{ fontSize: 'var(--fs-cap1)', color: 'rgba(255,255,255,.5)', display: 'inline-flex', alignItems: 'center', gap: 3 }}><IconRuler size={12} color="rgba(255,255,255,.5)" />{areaPair(p.property_area_useful, p.property_area_total)} {tr('м²')}</span>}
                    {p.property_status === 'for_sale' && p.property_sale_price ? (
                      <span className="num" style={{ fontSize: 'var(--fs-cap1)', fontWeight: 700, color: '#60a5fa' }}>
                        {fmtPrice(p.property_sale_price, p.owner_currency)}
                      </span>
                    ) : p.property_rent_rate ? (
                      <span className="num" style={{ fontSize: 'var(--fs-cap1)', fontWeight: 700, color: 'var(--ok-bright)' }}>
                        {fmtPrice(p.property_rent_rate, p.owner_currency, rentUnitLabel(p.property_rent_type))}
                      </span>
                    ) : null}
                  </div>
                  {p.property_description && (
                    <div style={{
                      fontSize: 'var(--fs-cap1)', color: 'rgba(255,255,255,.45)', marginTop: 'var(--g1-5)', lineHeight: 1.4,
                      display: '-webkit-box', WebkitLineClamp: 2, WebkitBoxOrient: 'vertical', overflow: 'hidden',
                    }}>
                      {p.property_description}
                    </div>
                  )}
                </div>
              </div>
            </a>
          ))}
        </div>
      ) : (
        <div className="v-rise" style={{ ...s.card, ...s.pad, textAlign: 'center', animationDelay: '60ms' }}>
          <div className="v-float" style={{ color: 'var(--t3)', marginBottom: 'var(--g2)' }}><IconBuilding size={32} /></div>
          <div style={{ fontSize: 'var(--fs-note)', color: 'rgba(255,255,255,.6)' }}>{tr('У базі поки немає обʼєктів')}</div>
        </div>
      )}

      <ContactRow
        firstName={info.owner_first_name}
        lastName={info.owner_last_name}
        phone={info.owner_phone}
        tgUsername={info.owner_tg_username}
        label={tr('Власник')}
      />

      <div style={s.bottomCta}>
        <a href={deepLink} className="v-btn v-cta" style={s.mainBtn}>
          {tr('Підключити базу в Telegram')}{' '}<span className="v-arr">→</span>
        </a>
      </div>
      <div style={{ height: 8 }} />
    </div>
  )
}

// ── Collection view ───────────────────────────────────────────────────────────

function CollectionView({ rows, token }: { rows: ColRow[]; token: string }) {
  const deepLink = buildDeepLink(`col_${token}`)
  const info = rows[0]

  useEffect(() => {
    if (info) document.title = `${info.collection_name} — prostir`
  }, [info])

  if (!info) return null
  const properties = rows.filter(r => r.property_id !== null)

  return (
    <div style={s.wrap}>
      <PageHeader deepLink={deepLink} />

      <div className="v-rise" style={{ ...s.card, ...s.pad }}>
        <div style={{ fontSize: 'var(--fs-cap2)', fontWeight: 700, color: 'rgba(255,255,255,.4)', letterSpacing: '.08em', textTransform: 'uppercase', marginBottom: 'var(--g1-5)' }}>{tr('Підбірка')}</div>
        <div style={{ fontSize: 'var(--fs-t3)', fontWeight: 700, letterSpacing: '-.02em', marginBottom: 'var(--g1-5)' }}>{info.collection_name}</div>
        <div style={{ fontSize: 'var(--fs-foot)', color: 'rgba(255,255,255,.5)' }}>
          {[info.realtor_first_name, info.realtor_last_name].filter(Boolean).join(' ')} •{' '}
          {properties.length} {objectsWord(properties.length)}
        </div>
      </div>

      {properties.length > 0 ? (
        <div style={{ margin: '0 var(--g3) var(--g3)', display: 'flex', flexDirection: 'column', gap: 'var(--g2)' }}>
          {properties.map((p, i) => (
            <a key={p.property_id} href={deepLink} className="v-btn v-rise" style={{ ...s.card, display: 'block', textDecoration: 'none', color: 'inherit', animationDelay: `${Math.min(40 + i * 45, 320)}ms` }}>
              <div style={{ display: 'flex', gap: 0, overflow: 'hidden' }}>
                {p.first_photo && (
                  <div style={{ width: 90, flexShrink: 0, position: 'relative', background: 'var(--glass-2)' }}>
                    <Photo
                      src={photoUrl(p.first_photo)}
                      alt=""
                      style={{ width: 90, height: 90, objectFit: 'cover', display: 'block' }}
                      fallback={<span className="photo-miss" aria-hidden="true"><IconPhoto size={18} /></span>}
                    />
                  </div>
                )}
                <div style={{ flex: 1, padding: 'var(--g2-5) var(--g3)' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 'var(--g1-5)', marginBottom: 'var(--g1)' }}>
                    <div style={{ fontSize: 'var(--fs-note)', fontWeight: 600 }}>{p.property_name}</div>
                    {p.property_status && (
                      <span style={{
                        fontSize: 'var(--fs-cap3)', fontWeight: 700, padding: '2px 7px', borderRadius: 6, flexShrink: 0,
                        background: STATUS_BG[p.property_status] ?? STATUS_BG.free,
                        color: STATUS_COLOR[p.property_status] ?? STATUS_COLOR.free,
                      }}>
                        {STATUS_LABEL()[p.property_status] ?? p.property_status}
                      </span>
                    )}
                  </div>
                  <div style={{ fontSize: 'var(--fs-cap1)', color: 'rgba(255,255,255,.5)' }}>
                    {[
                      p.property_floor ? tr('{0} пов.', p.property_floor) : null,
                      fmtArea(p.property_area_useful, p.property_area_total),
                      p.property_status === 'for_sale' && p.property_sale_price
                        ? fmtPrice(p.property_sale_price, p.owner_currency)
                        : p.property_rent_rate
                          ? fmtPrice(p.property_rent_rate, p.owner_currency, rentUnitLabel(p.property_rent_type))
                          : null,
                    ].filter(Boolean).join(' • ')}
                  </div>
                  {p.property_description && (
                    <div style={{
                      fontSize: 'var(--fs-cap2)', color: 'rgba(255,255,255,.4)', marginTop: 'var(--g1)', lineHeight: 1.4,
                      display: '-webkit-box', WebkitLineClamp: 2, WebkitBoxOrient: 'vertical', overflow: 'hidden',
                    }}>
                      {p.property_description}
                    </div>
                  )}
                  {p.db_name && (
                    <div style={{ fontSize: 'var(--fs-cap2)', color: 'rgba(255,255,255,.35)', marginTop: 'var(--g1)' }}>{p.db_name}</div>
                  )}
                </div>
              </div>
            </a>
          ))}
        </div>
      ) : (
        <div className="v-rise" style={{ ...s.card, ...s.pad, textAlign: 'center', animationDelay: '60ms' }}>
          <div className="v-float" style={{ color: 'var(--t3)', marginBottom: 'var(--g2)' }}><IconTabBookmark size={32} /></div>
          <div style={{ fontSize: 'var(--fs-note)', color: 'rgba(255,255,255,.6)' }}>{tr('У підбірці поки немає обʼєктів')}</div>
        </div>
      )}

      <ContactRow
        firstName={info.realtor_first_name}
        lastName={info.realtor_last_name}
        phone={info.realtor_phone}
        tgUsername={info.realtor_tg_username}
        label={tr('Рієлтор')}
      />

      <div style={s.bottomCta}>
        <a href={deepLink} className="v-btn v-cta" style={s.mainBtn}>
          {tr('Відкрити підбірку в Telegram')}{' '}<span className="v-arr">→</span>
        </a>
      </div>
      <div style={{ height: 8 }} />
    </div>
  )
}

// ── Error / Loading states ────────────────────────────────────────────────────

function Loader() {
  return (
    <div style={{ ...s.wrap, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', minHeight: '100vh' }}>
      <div className="v-pulse" style={{ width: 44, height: 44, borderRadius: 14, background: 'linear-gradient(135deg,#7AB3FF,#A87CFF,#FF7AB8)', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 'var(--fs-t2)', fontWeight: 700, marginBottom: 'var(--g5)' }}>P</div>
      <div className="v-spin" style={{ width: 22, height: 22, borderRadius: '50%', border: '2.5px solid rgba(255,255,255,.15)', borderTopColor: '#A87CFF', marginBottom: 14 }} />
      <div style={{ fontSize: 'var(--fs-note)', color: 'rgba(255,255,255,.5)' }}>{tr('Завантаження...')}</div>
    </div>
  )
}

function ErrorView({ msg, icon, title, onRetry }: { msg: string; icon?: React.ReactNode; title?: string; onRetry?: () => void }) {
  return (
    <div style={{ ...s.wrap, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', minHeight: '100vh', padding: 'var(--g6)', textAlign: 'center' }}>
      <div className="v-float" style={{ color: 'var(--t3)', marginBottom: 'var(--g4)' }}>{icon ?? <IconLink size={40} />}</div>
      <div style={{ fontSize: 'var(--fs-lead)', fontWeight: 700, marginBottom: 'var(--g2)' }}>{title ?? tr('Посилання недійсне')}</div>
      <div style={{ fontSize: 'var(--fs-note)', color: 'rgba(255,255,255,.5)', lineHeight: 1.5 }}>{msg}</div>
      {onRetry && (
        <button className="v-btn v-cta" onClick={onRetry} style={{ ...s.mainBtn, marginTop: 'var(--g6)', cursor: 'pointer' }}>
          {tr('Спробувати ще раз')}
        </button>
      )}
      {TG_BOT && (
        <a href={`https://t.me/${TG_BOT}`} className="v-btn" style={{ ...s.tgBtn, marginTop: 'var(--g3)' }}>
          {tr('Відкрити prostir')}
        </a>
      )}
    </div>
  )
}

// ── Root page ─────────────────────────────────────────────────────────────────

export default function ViewerPage() {
  const [state, setState] = useState<
    | { status: 'loading' }
    | { status: 'error'; msg: string; retry?: boolean }
    | { status: 'prop'; data: PropertyPreview; token: string }
    | { status: 'db'; rows: DbRow[]; token: string }
    | { status: 'col'; rows: ColRow[]; token: string }
  >({ status: 'loading' })
  const [retryNonce, setRetryNonce] = useState(0)

  useEffect(() => {
    const params = new URLSearchParams(window.location.search)
    const prop = params.get('prop')
    const db = params.get('db')
    const col = params.get('col')

    if (!prop && !db && !col) {
      setState({ status: 'error', msg: tr('Параметри перегляду не вказані. Перевірте посилання.') })
      return
    }

    const TOKEN_RE = /^[a-zA-Z0-9_-]{6,100}$/
    if ((prop && !TOKEN_RE.test(prop)) || (db && !TOKEN_RE.test(db)) || (col && !TOKEN_RE.test(col))) {
      setState({ status: 'error', msg: tr('Посилання невалідне. Перевірте QR-код або URL.') })
      return
    }

    setState({ status: 'loading' })

    // PostgREST resolves (never rejects) on a network failure — it returns
    // status: 0 instead of throwing (see postgrest-js PostgrestBuilder). A
    // real "token not found" response is status 200 with an empty array, so
    // status 0 is the reliable signal to show a retryable network message
    // instead of the (non-retryable) "link expired" message.
    function networkErrorState(): { status: 'error'; msg: string; retry: true } {
      return {
        status: 'error',
        retry: true,
        msg: typeof navigator !== 'undefined' && !navigator.onLine
          ? tr('Немає зʼєднання з інтернетом. Перевірте мережу і спробуйте ще раз.')
          : tr('Не вдалося завантажити. Перевірте зʼєднання та спробуйте ще раз.'),
      }
    }

    async function load() {
      if (prop) {
        const { data, error, status } = await supabase.rpc('get_public_property_preview', { p_token: prop })
        if (status === 0) { setState(networkErrorState()); return }
        if (error || !data?.length) {
          setState({ status: 'error', msg: tr('Обʼєкт не знайдено або посилання застаріло.') })
          return
        }
        setState({ status: 'prop', data: (data as PropertyPreview[])[0], token: prop })

        // Record view (fire-and-forget, best-effort). Goes through the
        // token-validated record_public_view RPC — anon can no longer INSERT
        // into property_views directly (migration 036), and the RPC dedupes
        // to one web view per property per minute.
        supabase.rpc('record_public_view', { p_token: prop }).then(() => {/* ignore */}, () => {/* ignore */})
        return
      }

      if (db) {
        const { data, error, status } = await supabase.rpc('get_public_db_preview', { p_token: db })
        if (status === 0) { setState(networkErrorState()); return }
        if (error || !data?.length) {
          setState({ status: 'error', msg: tr('Базу не знайдено або посилання застаріло.') })
          return
        }
        setState({ status: 'db', rows: data as DbRow[], token: db })

        // Fire-and-forget, like the property branch. Requires migration 040
        // (record_public_view with p_kind); on an older backend the call just
        // errors and is ignored.
        supabase.rpc('record_public_view', { p_token: db, p_kind: 'db' }).then(() => {/* ignore */}, () => {/* ignore */})
        return
      }

      if (col) {
        const { data, error, status } = await supabase.rpc('get_public_collection_preview', { p_token: col })
        if (status === 0) { setState(networkErrorState()); return }
        if (error || !data?.length) {
          setState({ status: 'error', msg: tr('Підбірку не знайдено або посилання застаріло.') })
          return
        }
        setState({ status: 'col', rows: data as ColRow[], token: col })
        supabase.rpc('record_public_view', { p_token: col, p_kind: 'col' }).then(() => {/* ignore */}, () => {/* ignore */})
      }
    }

    load().catch(() => setState(networkErrorState()))
  }, [retryNonce])

  let content: React.ReactNode = null
  if (state.status === 'loading') content = <Loader />
  else if (state.status === 'error') content = (
    <ErrorView
      msg={state.msg}
      icon={state.retry ? <IconWifiOff size={40} /> : undefined}
      title={state.retry ? tr('Не вдалося завантажити') : undefined}
      onRetry={state.retry ? () => setRetryNonce(n => n + 1) : undefined}
    />
  )
  else if (state.status === 'prop') content = <PropertyView data={state.data} token={state.token} />
  else if (state.status === 'db') content = <DatabaseView rows={state.rows} token={state.token} />
  else if (state.status === 'col') content = <CollectionView rows={state.rows} token={state.token} />

  return (
    <>
      <GlobalStyles />
      {content}
    </>
  )
}
