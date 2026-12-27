'use client'

import { useState, useRef, useEffect } from 'react'
import { useAppSlice } from '@/store/appStore'
import { hapticImpact } from '@/lib/telegram'
import { IconX, IconShare, IconDownload, IconChevronLeft, IconChevronRight, IconAlertTriangle, IconPhoto } from '@/components/Icons'
import { Photo } from '@/components/ui/Photo'
import type { PropertyPhoto } from '@/types'
import { photoUrl } from '@/lib/utils'
import { tr } from '@/lib/i18n'

export default function PhotoGalleryScreen() {
  const { back, screenParams } = useAppSlice('back', 'screenParams')
  const photos = (screenParams.photos as PropertyPhoto[]) ?? []
  const initialIndex = (screenParams.initialIndex as number) ?? 0
  const [current, setCurrent] = useState(initialIndex)

  const touchStartX = useRef(0)
  const touchStartY = useRef(0)
  const thumbStripRef = useRef<HTMLDivElement>(null)
  const thumbRefs = useRef<(HTMLButtonElement | null)[]>([])

  // Auto-scroll thumbnail strip to keep active thumb visible
  useEffect(() => {
    const el = thumbRefs.current[current]
    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'nearest', inline: 'center' })
  }, [current])

  // Сусіди тягнуться заздалегідь, тож гортання не показує порожній кадр, поки
  // їде наступний знімок. Той самий прийом уже стоїть у галереї `/v`.
  useEffect(() => {
    for (const p of [photos[current + 1], photos[current - 1]]) {
      if (p) new window.Image().src = photoUrl(p.storage_path)
    }
    // `photos` — новий масив-фолбек щорендеру; знімки визначає `current`.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [current, photos.length])

  function prev() { setCurrent((i) => (i > 0 ? i - 1 : photos.length - 1)) }
  function next() { setCurrent((i) => (i < photos.length - 1 ? i + 1 : 0)) }

  function handleTouchStart(e: React.TouchEvent) {
    touchStartX.current = e.touches[0].clientX
    touchStartY.current = e.touches[0].clientY
  }

  function handleTouchEnd(e: React.TouchEvent) {
    const dx = e.changedTouches[0].clientX - touchStartX.current
    const dy = Math.abs(e.changedTouches[0].clientY - touchStartY.current)
    if (dy > 60) return // vertical scroll, ignore
    if (dx < -50) {
      // swipe left → next
      hapticImpact('light')
      setCurrent((i) => Math.min(i + 1, photos.length - 1))
    } else if (dx > 50) {
      // swipe right → prev
      hapticImpact('light')
      setCurrent((i) => Math.max(i - 1, 0))
    }
  }

  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      if (e.key === 'ArrowRight') setCurrent((i) => Math.min(i + 1, photos.length - 1))
      if (e.key === 'ArrowLeft') setCurrent((i) => Math.max(i - 1, 0))
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [photos.length])

  const photo = photos[current]
  const url = photo ? photoUrl(photo.storage_path) : null

  function handleShare() {
    if (!photo) return
    const imageUrl = photoUrl(photo.storage_path)
    const shareText = tr('Фото нерухомості {0}/{1}', current + 1, photos.length)
    const shareUrl = `https://t.me/share/url?url=${encodeURIComponent(imageUrl)}&text=${encodeURIComponent(shareText)}`
    if (typeof window !== 'undefined' && window.Telegram?.WebApp) {
      window.Telegram.WebApp.openTelegramLink(shareUrl)
    }
  }

  function handleDownload() {
    if (!url || !photo) return
    const tg = window.Telegram?.WebApp
    const fileName = photo.storage_path.split('/').pop() ?? 'photo.jpg'
    // Bot API 7.10 types not yet in SDK typedefs — cast to access newer methods
    const tgExt = tg as unknown as { isVersionAtLeast?: (v: string) => boolean; downloadFile?: (p: { url: string; file_name: string }) => void }
    if (tgExt.isVersionAtLeast?.('7.10')) {
      tgExt.downloadFile?.({ url, file_name: fileName })
    } else if (tg?.openLink) {
      tg.openLink(url)
    } else {
      // noopener: без нього нова вкладка отримує window.opener і може
      // перенаправити нашу (reverse tabnabbing)
      window.open(url, '_blank', 'noopener')
    }
  }

  return (
    <div style={{
      position: 'fixed', inset: 0,
      background: '#000',
      display: 'flex', flexDirection: 'column',
      zIndex: 'var(--z-viewer)',
    }}>
      {/* Top bar */}
      <div style={{
        display: 'flex', alignItems: 'center', justifyContent: 'space-between',
        padding: 'var(--g3) var(--g4)',
        paddingTop: 'calc(12px + var(--safe-top))',
        // Бокові врізи: фото дивляться саме в альбомі, а там виріз камери збоку
        // і «Закрити» в куті лягало під нього.
        paddingLeft: 'calc(var(--g4) + var(--safe-left))',
        paddingRight: 'calc(var(--g4) + var(--safe-right))',
        background: 'linear-gradient(to bottom, rgba(0,0,0,.8), transparent)',
        position: 'absolute', top: 0, left: 0, right: 0, zIndex: 'var(--z-content)',
      }}>
        <button
          aria-label={tr('Закрити')}
          onClick={back}
          style={{
            width: 44, height: 44, borderRadius: '50%',
            background: 'var(--glass-3)',
            border: 'none', boxShadow: 'var(--shadow-rim)',
            display: 'flex', alignItems: 'center', justifyContent: 'center',
            color: 'var(--t1)',
          }}
        >
          <IconX size={18} />
        </button>
        <div style={{ color: 'var(--t2)', fontSize: 'var(--fs-note)' }}>
          {current + 1} / {photos.length}
        </div>
        <div style={{ display: 'flex', gap: 'var(--g2)' }}>
          <button
            aria-label={tr('Завантажити фото')}
            onClick={handleDownload}
            style={{
              width: 44, height: 44, borderRadius: '50%',
              background: 'var(--glass-3)',
              border: 'none', boxShadow: 'var(--shadow-rim)',
              display: 'flex', alignItems: 'center', justifyContent: 'center',
              color: 'var(--t1)',
            }}
          >
            <IconDownload size={18} />
          </button>
          <button
            aria-label={tr('Поділитись фото')}
            onClick={handleShare}
            style={{
              width: 44, height: 44, borderRadius: '50%',
              background: 'var(--glass-3)',
              border: 'none', boxShadow: 'var(--shadow-rim)',
              display: 'flex', alignItems: 'center', justifyContent: 'center',
              color: 'var(--t1)',
            }}
          >
            <IconShare size={18} />
          </button>
        </div>
      </div>

      {/* Main image */}
      <div
        style={{ flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center', position: 'relative' }}
        onTouchStart={handleTouchStart}
        onTouchEnd={handleTouchEnd}
      >
        {/* Лічильника тут НЕМА, і це фікс, а не спрощення: бейдж стояв на
            `top:16; right:16` із `--z-above` (5), тобто ПОВЕРХ хедера
            (`--z-content`, 2), і накривав кнопку «Поділитись фото» рівно на
            36×36 — тобто цілком. Заміряно: `elementFromPoint` у центрі кнопки
            віддавав цей `<div>`, отже поділитись фото з галереї було
            НЕМОЖЛИВО. Той самий «1 / 3» і так стоїть у хедері, тож це був ще
            й другий лічильник на одному екрані. */}
        {url ? (
          // `key` перемонтовує знімок на кожне гортання, тож новий проявляється
          // з нуля, коли приїде, а не показується поверх старого наполовину.
          <Photo
            key={url}
            src={url}
            alt={tr('Фото {0} з {1}', current + 1, photos.length)}
            eager
            zoom
            style={{ maxWidth: '100%', maxHeight: '100%', objectFit: 'contain' }}
            fallback={
              // Порожня чорна сцена без слова читається як «зависло».
              <div role="status" style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 'var(--g2-5)', color: 'var(--t3)', fontSize: 'var(--fs-foot)', padding: '0 var(--g8)', textAlign: 'center' }}>
                <IconAlertTriangle size={24} />
                {tr('Не вдалося завантажити фото')}
              </div>
            }
          />
        ) : null}

        {photos.length > 1 && (
          <>
            <button
              aria-label={tr('Попереднє фото')}
              onClick={prev}
              style={{
                position: 'absolute', left: 'calc(16px + var(--safe-left))',
                width: 44, height: 44, borderRadius: '50%',
                background: 'var(--glass-3)',
                border: 'none', boxShadow: 'var(--shadow-rim)',
                display: 'flex', alignItems: 'center', justifyContent: 'center',
                color: 'var(--t1)',
              }}
            >
              <IconChevronLeft size={20} />
            </button>
            <button
              aria-label={tr('Наступне фото')}
              onClick={next}
              style={{
                position: 'absolute', right: 'calc(16px + var(--safe-right))',
                width: 44, height: 44, borderRadius: '50%',
                background: 'var(--glass-3)',
                border: 'none', boxShadow: 'var(--shadow-rim)',
                display: 'flex', alignItems: 'center', justifyContent: 'center',
                color: 'var(--t1)',
              }}
            >
              <IconChevronRight size={20} />
            </button>
          </>
        )}
      </div>

      {/* Thumbnail strip */}
      {photos.length > 1 && (
        <div
          ref={thumbStripRef}
          style={{
            display: 'flex', gap: 'var(--g1-5)',
            padding: 'var(--g3) var(--g4)',
            paddingBottom: 'calc(12px + var(--safe-bottom))',
            paddingLeft: 'calc(var(--g4) + var(--safe-left))',
            paddingRight: 'calc(var(--g4) + var(--safe-right))',
            overflowX: 'auto',
            scrollbarWidth: 'none',
            background: 'linear-gradient(to top, rgba(0,0,0,.8), transparent)',
          }}
        >
          {photos.map((p, i) => {
            const thumbUrl = photoUrl(p.storage_path)
            return (
              <button
                type="button"
                key={p.id}
                ref={(el) => { thumbRefs.current[i] = el }}
                onClick={() => setCurrent(i)}
                aria-label={tr('Фото {0} з {1}', i + 1, photos.length)}
                aria-current={i === current ? 'true' : undefined}
                style={{
                  position: 'relative', padding: 0, font: 'inherit', color: 'inherit',
                  width: 56, height: 56, flexShrink: 0,
                  borderRadius: 8,
                  overflow: 'hidden',
                  border: i === current ? '2px solid var(--violet)' : '2px solid transparent',
                  cursor: 'pointer',
                  background: 'var(--glass-2)',
                  display: 'flex', alignItems: 'center', justifyContent: 'center',
                  transition: 'border-color .2s ease',
                }}
              >
                <Photo
                  src={thumbUrl}
                  alt=""
                  style={{ width: '100%', height: '100%', objectFit: 'cover' }}
                  fallback={<span className="photo-miss" aria-hidden="true"><IconPhoto size={14} /></span>}
                />
              </button>
            )
          })}
        </div>
      )}
    </div>
  )
}
