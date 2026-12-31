'use client'

import { useEffect } from 'react'
import Toast from '@/components/ui/Toast'
import ConfirmHost from '@/components/ui/ConfirmHost'
import { initErrorReporting, reportError } from '@/lib/errorReporting'
import { onTelegram } from '@/lib/telegram'
import { paintTelegramChrome } from '@/lib/viewport'

/**
 * Рамка застосунку: `#app-root`, тости, підтвердження, хром Telegram і ловець збоїв поза React.
 * Окремо від `app/layout.tsx`, бо той мусить лишатись серверним — інакше теги <head> двояться.
 */
export default function AppFrame({ children }: { children: React.ReactNode }) {
  useEffect(() => {
    // `onTelegram`: SDK вантажиться окремим скриптом і буває пізніше за наш код — див. lib/telegram.ts.
    const offTelegram = onTelegram((tg) => {
      // The app is dark-only: the native chrome must match regardless of the
      // user's Telegram theme (a light theme used to paint the header WHITE
      // above the dark gradient). #06050e ≈ the near-black top every .bg-*
      // gradient starts from.
      const dark = '#06050e'
      // try/catch, а не лише `?.`: нижня смуга Telegram кидає СИНХРОННО на
      // невалідному параметрі чи непідтримуваній версії API, а вище
      // ErrorBoundary немає — виняток тут забрав би весь застосунок, не екран.
      try {
        tg.setHeaderColor?.(dark)
        // Низ — темний лише там, де екрана застосунку немає (сторінки /v, /privacy). Де він є, колір бере
        // `paintTelegramChrome`: цей ефект біжить ПІСЛЯ ефектів page.tsx, тож без виклику нижче він
        // перефарбував би низ у чорний поверх уже намальованого екрана.
        tg.setBackgroundColor?.(dark)
        tg.setBottomBarColor?.(dark)
        paintTelegramChrome()
      } catch { /* старий клієнт / відкинутий параметр — хром лишається типовим */ }
    })

    // Глобальні збої поза React — той самий шлях звітів, що й ErrorBoundary.
    // У консоль іде лише структура, без даних; назовні — лише з DSN і після
    // `scrubEvent` (див. lib/errorReporting.ts).
    initErrorReporting()
    const handleError = (event: ErrorEvent) => {
      console.error('[GlobalError]', {
        message: event.message,
        filename: event.filename,
        line: event.lineno,
        col: event.colno,
      })
      reportError(event.error ?? new Error(event.message), { tags: { source: 'window.error' } })
    }
    const handleRejection = (event: PromiseRejectionEvent) => {
      console.error('[UnhandledRejection]', String(event.reason))
      reportError(event.reason, { tags: { source: 'unhandledrejection' } })
    }
    window.addEventListener('error', handleError)
    window.addEventListener('unhandledrejection', handleRejection)
    return () => {
      offTelegram()
      window.removeEventListener('error', handleError)
      window.removeEventListener('unhandledrejection', handleRejection)
    }
  }, [])

  return (
    <div id="app-root">
      {children}
      <Toast />
      <ConfirmHost />
      <div className="kb-fade" aria-hidden="true" />
    </div>
  )
}
