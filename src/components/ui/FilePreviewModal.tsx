'use client'

import { useEffect, useRef } from 'react'
import { createPortal } from 'react-dom'
import { IconX, IconDownload, IconExternalLink, IconFile, IconAlertTriangle } from '@/components/Icons'
import { Photo } from '@/components/ui/Photo'
import { tr } from '@/lib/i18n'
import { downloadViaTelegram } from '@/lib/telegram'

interface FilePreviewModalProps {
  url: string
  mime: string
  name: string
  onClose: () => void
}

export default function FilePreviewModal({ url, mime, name, onClose }: FilePreviewModalProps) {
  const isPdf   = mime === 'application/pdf'
  const isImage = mime.startsWith('image/')

  // Lock scroll on the inner .body div (real scroll container) while open.
  useEffect(() => {
    const appRoot = document.getElementById('app-root')
    const bodyDiv = appRoot?.querySelector<HTMLElement>('.body')
    if (bodyDiv) {
      const prev = bodyDiv.style.overflow
      bodyDiv.style.overflow = 'hidden'
      return () => { bodyDiv.style.overflow = prev }
    }
  }, [])

  // Фокус — у діалог (на «Закрити») і назад на опенер: інакше Tab і читалка
  // лишались на екрані ПІД переглядачем, тобто на кнопках, яких не видно.
  const closeRef = useRef<HTMLButtonElement>(null)
  useEffect(() => {
    const opener = document.activeElement as HTMLElement | null
    closeRef.current?.focus({ preventScroll: true })
    return () => { opener?.focus?.({ preventScroll: true }) }
  }, [])

  useEffect(() => {
    function onKey(e: KeyboardEvent) { if (e.key === 'Escape') onClose() }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [onClose])

  function handleOpen() {
    try {
      const tg = window.Telegram?.WebApp
      if (tg?.openLink) {
        tg.openLink(url)
      } else {
        window.open(url, '_blank', 'noopener')
      }
    } catch {
      window.open(url, '_blank', 'noopener')
    }
  }

  function handleDownload() {
    downloadViaTelegram(url, name)
  }

  // Button style reused for top-bar icon buttons — 44×44 minimum touch target (Apple HIG)
  const iconBtnStyle: React.CSSProperties = {
    width: 44, height: 44, borderRadius: '50%',
    background: 'var(--glass-3)',
    border: '1px solid rgba(255,255,255,.2)',
    display: 'flex', alignItems: 'center', justifyContent: 'center',
    color: 'var(--t1)', cursor: 'pointer', flexShrink: 0,
    WebkitTapHighlightColor: 'transparent',
  }

  const content = (
    // Portal target is #app-root (position:fixed, covers exactly the TG viewport).
    // Using position:absolute + explicit top/right/bottom/left (not inset shorthand)
    // for iOS 14.4 and earlier compatibility.
    // touchAction:none prevents background scroll bleed on mobile WebKit.
    <div
      style={{
        position: 'absolute',
        top: 0, right: 0, bottom: 0, left: 0,
        zIndex: 'var(--z-viewer)',
        background: '#000',
        display: 'flex',
        flexDirection: 'column',
        touchAction: 'none',
        animation: 'fpmSlideUp .22s cubic-bezier(.16,1,.3,1) both',
      }}
      onClick={e => e.stopPropagation()}
      role="dialog"
      aria-modal="true"
      aria-label={name}
    >
      {/* Top bar */}
      <div style={{
        display: 'flex', alignItems: 'center', gap: 'var(--g2-5)', flexShrink: 0,
        padding: 'calc(var(--g3) + var(--safe-top)) var(--g3) var(--g3)',
        background: 'linear-gradient(to bottom, rgba(0,0,0,.9), transparent)',
      }}>
        <button ref={closeRef} onClick={onClose} aria-label={tr('Закрити')} style={iconBtnStyle}>
          <IconX size={20} />
        </button>
        <div style={{
          flex: 1, fontSize: 'var(--fs-note)', fontWeight: 'var(--fw-semi)', color: 'var(--t1)',
          overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
          paddingLeft: 2,
        }}>
          {name}
        </div>
        <button onClick={handleDownload} aria-label={tr('Завантажити файл')} style={iconBtnStyle}>
          <IconDownload size={20} />
        </button>
      </div>

      {isImage ? (
        // Image: tap backdrop to close
        <div
          onClick={onClose}
          style={{
            flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center',
            overflow: 'hidden', cursor: 'zoom-out',
          }}
        >
          <span onClick={e => e.stopPropagation()} style={{ display: 'contents' }}>
            <Photo
              src={url}
              alt={name}
              eager
              zoom
              style={{ maxWidth: '100%', maxHeight: '100%', objectFit: 'contain' }}
              fallback={
                <div role="status" style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 'var(--g2-5)', color: 'var(--t3)', fontSize: 'var(--fs-foot)' }}>
                  <IconAlertTriangle size={24} />
                  {tr('Не вдалося завантажити фото')}
                </div>
              }
            />
          </span>
        </div>
      ) : (
        // PDF / DOC — card with open + download. Tap backdrop to close.
        <div
          onClick={onClose}
          style={{
            flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center',
            padding: 'var(--g6) var(--g6) calc(var(--g6) + var(--safe-bottom))',
            cursor: 'default',
          }}
        >
          <div
            onClick={e => e.stopPropagation()}
            style={{
              width: '100%', maxWidth: 320,
              background: 'var(--glass-2)',
              backdropFilter: 'blur(20px)',
              WebkitBackdropFilter: 'blur(20px)',
              borderRadius: 'var(--r-lg)', padding: '28px var(--g6)',
              border: '.5px solid rgba(255,255,255,.15)',
              display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 'var(--g4)',
            }}
          >
            <div style={{
              width: 64, height: 64, borderRadius: 'var(--r-md)',
              background: isPdf ? 'var(--file-pdf-bg)' : 'var(--info-bg)',
              border: `.5px solid ${isPdf ? 'var(--file-pdf-bd)' : 'var(--info-bd)'}`,
              display: 'flex', alignItems: 'center', justifyContent: 'center',
              fontSize: 'var(--fs-t1)',
            }}>
              <IconFile size={32} color={isPdf ? 'var(--err)' : 'var(--info)'} />
            </div>
            <div style={{ textAlign: 'center' }}>
              <div style={{
                fontSize: 'var(--fs-sub)', fontWeight: 'var(--fw-bold)', color: 'var(--t1)', marginBottom: 'var(--g1-5)',
                wordBreak: 'break-all', lineHeight: 1.4,
              }}>
                {name}
              </div>
              <div style={{ fontSize: 'var(--fs-cap1)', color: 'var(--t4)' }}>
                {isPdf ? tr('PDF документ') : tr('Word документ')}
              </div>
            </div>
            <div style={{ width: '100%', display: 'flex', flexDirection: 'column', gap: 'var(--g2-5)' }}>
              <button
                onClick={handleOpen}
                style={{
                  display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 'var(--g2)',
                  width: '100%', padding: '14px var(--g5)', borderRadius: 'var(--r-pill)',
                  background: 'linear-gradient(135deg,rgba(122,179,255,.25),rgba(167,139,250,.25))',
                  border: '.5px solid rgba(122,179,255,.4)',
                  color: 'var(--info)', fontSize: 'var(--fs-sub)', fontWeight: 'var(--fw-semi)', cursor: 'pointer',
                  WebkitTapHighlightColor: 'transparent',
                }}
              >
                <IconExternalLink size={16} />
                {tr('Відкрити')}
              </button>
              <button
                onClick={handleDownload}
                style={{
                  display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 'var(--g2)',
                  width: '100%', padding: '13px var(--g5)', borderRadius: 'var(--r-pill)',
                  background: 'var(--glass-0)',
                  border: '.5px solid rgba(255,255,255,.18)',
                  color: 'var(--t2)', fontSize: 'var(--fs-note)', fontWeight: 'var(--fw-med)', cursor: 'pointer',
                  WebkitTapHighlightColor: 'transparent',
                }}
              >
                <IconDownload size={16} />
                {tr('Завантажити')}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )

  if (typeof document === 'undefined') return null
  const appRoot = document.getElementById('app-root')
  if (!appRoot) return null
  return createPortal(content, appRoot)
}
