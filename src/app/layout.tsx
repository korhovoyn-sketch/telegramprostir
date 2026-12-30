'use client'

import './globals.css'
import { useEffect } from 'react'
import Toast from '@/components/ui/Toast'
import ConfirmHost from '@/components/ui/ConfirmHost'
import { tr } from '@/lib/i18n'
import { initErrorReporting, reportError } from '@/lib/errorReporting'

export default function RootLayout({ children }: { children: React.ReactNode }) {
  useEffect(() => {
    if (typeof window !== 'undefined' && window.Telegram?.WebApp) {
      const tg = window.Telegram.WebApp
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
        // Лише СТАРТОВЕ значення (сплеш ще не змонтований). Далі низ веде
        // `page.tsx`: він бере колір кінця градієнта поточного екрана, бо
        // чорна смуга під світлим низом градієнта — це та сама рамка навколо
        // клавіатури, на яку скаржився власник.
        tg.setBackgroundColor?.(dark)
        tg.setBottomBarColor?.(dark)
      } catch { /* старий клієнт / відкинутий параметр — хром лишається типовим */ }
    }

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
        <meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no, viewport-fit=cover, interactive-widget=resizes-content, content-safe-area-inset=128" />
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
          <div className="kb-veil" aria-hidden="true" />
        </div>
      </body>
    </html>
  )
}
