'use client'

import './globals.css'
import { useEffect } from 'react'
import Toast from '@/components/ui/Toast'
import ConfirmHost from '@/components/ui/ConfirmHost'
import { tr } from '@/lib/i18n'
import { initErrorReporting, reportError } from '@/lib/errorReporting'
import { onTelegram } from '@/lib/telegram'
import { paintTelegramChrome } from '@/lib/viewport'

export default function RootLayout({ children }: { children: React.ReactNode }) {
  useEffect(() => {
    // `onTelegram`: SDK вантажиться окремим скриптом і буває пізніше за наш код — див. lib/telegram.ts.
    const offTelegram = onTelegram((tg) => {
      // The app is dark-only: the native chrome must match regardless of the
      // user's Telegram theme (a light theme used to paint the header WHITE
      // above the dark gradient). #06050e ≈ the near-black top every .bg-*
      // gradient starts from.
      const dark = '#06050e'
      // try/catch, а не лише `?.`: нижня смуга Telegram кидає СИНХРОННО на
      // невалідному параметрі чи непідтримуваній версії API, а вище layout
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
    <html lang="uk">
      <head>
        {process.env.NEXT_PUBLIC_SUPABASE_URL && (
          <>
            <link rel="preconnect" href={process.env.NEXT_PUBLIC_SUPABASE_URL} />
            <link rel="dns-prefetch" href={process.env.NEXT_PUBLIC_SUPABASE_URL} />
          </>
        )}
        <link rel="preconnect" href="https://telegram.org" />
        <script src="https://telegram.org/js/telegram-web-app.js" defer></script>
        {/* БЕЗ `interactive-widget`: висоту під клавіатуру віднімає сам Telegram, стискаючи вебвʼю. Новіший
            WebKit (iOS 27) цей ключ уже читає і з `resizes-content` відняв би клавіатуру ВДРУГЕ. */}
        <meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no, viewport-fit=cover" />
        <meta name="theme-color" content="#1a0533" />
        {/* Не індексувати НІЧОГО. Публічна `/v` несе share-токен у query — це її
            креденшл, — а сторінка показує назви, ціни, фото й контакт власника.
            Посилання, опубліковане хоч раз на відкритій сторінці, інакше
            потрапило б у пошук разом із токеном, і знайти його міг би будь-хто.
            Дублює `X-Robots-Tag` із vercel.json — на хостингу без нього
            (превʼю, `serve out`) лишається хоча б цей шар. robots.txt із
            Disallow тут НЕ годиться: заборонену до обходу сторінку пошуковик
            не читає, тобто не бачить і noindex, і може проіндексувати саме URL. */}
        <meta name="robots" content="noindex, nofollow, noarchive" />
        <title>prostir</title>
        <meta name="description" content={tr('prostir — платформа управління нерухомістю в Telegram. Бази обʼєктів, аналітика переглядів, підбірки для рієлторів.')} />
        <meta property="og:title" content="prostir" />
        <meta property="og:description" content={tr('Платформа управління нерухомістю в Telegram')} />
        <meta property="og:type" content="website" />
      </head>
      <body>
        <div id="app-root">
          {children}
          <Toast />
          <ConfirmHost />
          <div className="kb-fade" aria-hidden="true" />
        </div>
      </body>
    </html>
  )
}
