'use client'

import type { ReactNode } from 'react'
import { tr } from '@/lib/i18n'
import { IconWifiOff } from '@/components/Icons'

interface RetryStateProps {
  onRetry: () => void
  /** Heading — defaults to the common "Не вдалося завантажити". */
  title?: string
  /** Optional detail line (e.g. the humanized error). */
  subtitle?: ReactNode
  /** Іконка з бібліотеки — за замовчуванням «немає мережі». Емодзі тут
   *  були ознакою шаблонного інтерфейсу й іншого стилю, ніж решта іконок. */
  icon?: ReactNode
}

/**
 * The shared network-error / retry panel. Replaces the identical
 * `<div className="retry-wrap">…<button className="retry-btn">Спробувати ще
 * раз</button></div>` block that was copy-pasted across 8 screens. CSS lives in
 * globals.css (.retry-wrap/.retry-ic/.retry-h/.retry-s/.retry-btn).
 */
export default function RetryState({ onRetry, title = tr('Не вдалося завантажити'), subtitle, icon = <IconWifiOff size={32} /> }: RetryStateProps) {
  return (
    <div className="retry-wrap">
      <div className="retry-ic">{icon}</div>
      <div className="retry-h">{title}</div>
      {subtitle != null && subtitle !== '' && <div className="retry-s">{subtitle}</div>}
      <button className="retry-btn" onClick={onRetry}>{tr('Спробувати ще раз')}</button>
    </div>
  )
}
