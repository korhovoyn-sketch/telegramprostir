import type { Metadata, Viewport } from 'next'
import './globals.css'
import AppFrame from '@/components/AppFrame'
import { tr } from '@/lib/i18n'

/**
 * Теги <head> — ЛИШЕ через `metadata` і `viewport`, не розміткою нижче.
 *
 * Поки layout був клієнтським, вони стояли в ньому вручну, а Next дописував ПІСЛЯ них свої. Для viewport діє
 * останній — тож масштаб двома пальцями не був вимкнений ніколи; для title — перший, і правові сторінки
 * звались просто «prostir». Тому цей файл серверний, а все живе — в `AppFrame`. Гард — `head-tags.spec.ts`.
 */
export const metadata: Metadata = {
  title: 'prostir',
  description: tr('prostir — платформа управління нерухомістю в Telegram. Бази обʼєктів, аналітика переглядів, підбірки для рієлторів.'),
  openGraph: { title: 'prostir', description: tr('Платформа управління нерухомістю в Telegram'), type: 'website' },
  // Не індексувати НІЧОГО. Публічна `/v` несе share-токен у query — це її креденшл, — а сторінка показує назви,
  // ціни, фото й контакт власника. Посилання, опубліковане хоч раз на відкритій сторінці, інакше потрапило б у
  // пошук разом із токеном, і знайти його міг би будь-хто. Дублює `X-Robots-Tag` із vercel.json — на хостингу без
  // нього (превʼю, `serve out`) лишається хоча б цей шар. robots.txt із Disallow тут НЕ годиться: заборонену до
  // обходу сторінку пошуковик не читає, тобто не бачить і noindex, і може проіндексувати саме URL.
  robots: 'noindex, nofollow, noarchive',
}

export const viewport: Viewport = {
  width: 'device-width',
  initialScale: 1,
  // Застосунок двома пальцями не збільшується, як і будь-який нативний. Випадковий щипок посеред набору інакше
  // лишав екран збільшеним, а на iOS ще й міняв `innerWidth`/`innerHeight`, за якими рахується клавіатура.
  // Сторінки, які відкривають у звичайному браузері (/v, правові), масштаб лишають — `lib/publicViewport.ts`.
  maximumScale: 1,
  userScalable: false,
  viewportFit: 'cover',
  // БЕЗ `interactiveWidget`: висоту під клавіатуру віднімає сам Telegram, стискаючи вебвʼю. Новіший WebKit
  // (iOS 27) цей ключ уже читає і з `resizes-content` відняв би клавіатуру ВДРУГЕ.
  themeColor: '#1a0533',
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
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
      </head>
      <body>
        <AppFrame>{children}</AppFrame>
      </body>
    </html>
  )
}
