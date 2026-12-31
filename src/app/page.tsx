'use client'

import { useEffect, useMemo, useState } from 'react'
import dynamic from 'next/dynamic'
import { useAppStore } from '@/store/appStore'
import { hapticNotify, onTelegram, telegramSafeArea } from '@/lib/telegram'
import { installViewport, paintTelegramChrome } from '@/lib/viewport'
import { useAuth, silentReauth } from '@/hooks/useAuth'
import { setReauthHandler } from '@/lib/supabase'
import { useDeepLink } from '@/hooks/useDeepLink'
import { useGlobalDropGuard } from '@/hooks/useFileDrop'
import { useNotifications } from '@/hooks/useNotifications'
import { ErrorBoundary } from '@/components/ErrorBoundary'
import { whenOnline } from '@/lib/chunkRetry'
import { guardedLeave } from '@/lib/leaveGuard'
import { logDailyOpen } from '@/lib/appEvents'
import { IconWifiOff } from '@/components/Icons'
import SplashScreen from '@/screens/SplashScreen'
import { tr } from '@/lib/i18n'
import { installLiquidLens } from '@/lib/liquidLens'
import { installHeaderAutoHide } from '@/lib/scrollHide'
import { installKeyboardAssist } from '@/lib/keyboardAssist'
import { installKeepWarm } from '@/lib/keepWarm'
import { loadPropertyDetail, loadPropertyForm, loadRentProperty, loadPaymentCalendar, loadPhotoUpload, readyScreen, type ScreenLoader } from '@/lib/screenLoaders'
import type { ScreenName } from '@/types'

// Прострочений JWT посеред роботи → тихий вхід через initData і повтор запиту.
setReauthHandler(silentReauth)

const screenFallback = (
  <div className="scr scr-wait" style={{ alignItems: 'center', justifyContent: 'center' }}>
    <div className="loader" />
  </div>
)

/**
 * Лінивий екран, якого код могли підвантажити НАПЕРЕД (`lib/screenLoaders.ts`): готовий рендериться
 * напряму, повз лінивий компонент — той призупиняється на першому рендері навіть із готовим кодом, а
 * показану заглушку React тримає щонайменше 300 мс. Вибір — РАЗ на монтування (`useState`), інакше
 * екран перемонтувався б посеред роботи, щойно лінивий доїде.
 */
function prefetchableScreen(load: ScreenLoader) {
  const Lazy = dynamic(() => whenOnline(load), { loading: () => screenFallback })
  function Screen() {
    const [Ready] = useState(() => readyScreen(load.key))
    return Ready ? <Ready /> : <Lazy />
  }
  return Screen
}

const WelcomeScreen = dynamic(() => whenOnline(() => import('@/screens/WelcomeScreen')), { loading: () => screenFallback })
const RoleSelectScreen = dynamic(() => whenOnline(() => import('@/screens/RoleSelectScreen')), { loading: () => screenFallback })
const ProfileSetupScreen = dynamic(() => whenOnline(() => import('@/screens/ProfileSetupScreen')), { loading: () => screenFallback })
const EmptyStateScreen = dynamic(() => whenOnline(() => import('@/screens/EmptyStateScreen')), { loading: () => screenFallback })
const DatabaseListScreen = dynamic(() => whenOnline(() => import('@/screens/DatabaseListScreen')), { loading: () => screenFallback })
const CreateDatabaseScreen = dynamic(() => whenOnline(() => import('@/screens/CreateDatabaseScreen')), { loading: () => screenFallback })
const DatabaseObjectsScreen = dynamic(() => whenOnline(() => import('@/screens/DatabaseObjectsScreen')), { loading: () => screenFallback })
const PropertyFormScreen = prefetchableScreen(loadPropertyForm)
const PropertyDetailScreen = prefetchableScreen(loadPropertyDetail)
const SharingAnalyticsScreen = dynamic(() => whenOnline(() => import('@/screens/SharingAnalyticsScreen')), { loading: () => screenFallback })
const ExportScreen = dynamic(() => whenOnline(() => import('@/screens/ExportScreen')), { loading: () => screenFallback })
const ImportObjectsScreen = dynamic(() => whenOnline(() => import('@/screens/ImportObjectsScreen')), { loading: () => screenFallback })
const RealtorDashboardScreen = dynamic(() => whenOnline(() => import('@/screens/RealtorDashboardScreen')), { loading: () => screenFallback })
const RealtorDatabaseScreen = dynamic(() => whenOnline(() => import('@/screens/RealtorDatabaseScreen')), { loading: () => screenFallback })
const CollectionsScreen = dynamic(() => whenOnline(() => import('@/screens/CollectionsScreen')), { loading: () => screenFallback })
const ProfileScreen = dynamic(() => whenOnline(() => import('@/screens/ProfileScreen')), { loading: () => screenFallback })
const NotificationsScreen = dynamic(() => whenOnline(() => import('@/screens/NotificationsScreen')), { loading: () => screenFallback })
const PhotoUploadScreen = prefetchableScreen(loadPhotoUpload)
const PhotoGalleryScreen = dynamic(() => whenOnline(() => import('@/screens/PhotoGalleryScreen')), { loading: () => screenFallback })
const QRScannerScreen = dynamic(() => whenOnline(() => import('@/screens/QRScannerScreen')), { loading: () => screenFallback })
const GuestDatabaseScreen = dynamic(() => whenOnline(() => import('@/screens/GuestDatabaseScreen')), { loading: () => screenFallback })
const GuestHomeScreen = dynamic(() => whenOnline(() => import('@/screens/GuestHomeScreen')), { loading: () => screenFallback })
const ManageGuestsScreen = dynamic(() => whenOnline(() => import('@/screens/ManageGuestsScreen')), { loading: () => screenFallback })
const TeamScreen = dynamic(() => whenOnline(() => import('@/screens/TeamScreen')), { loading: () => screenFallback })
const SharedCollectionScreen = dynamic(() => whenOnline(() => import('@/screens/SharedCollectionScreen')), { loading: () => screenFallback })
const PaymentCalendarScreen = prefetchableScreen(loadPaymentCalendar)
const PaymentScheduleScreen = dynamic(() => whenOnline(() => import('@/screens/PaymentScheduleScreen')), { loading: () => screenFallback })
const PaymentConfirmScreen = dynamic(() => whenOnline(() => import('@/screens/PaymentConfirmScreen')), { loading: () => screenFallback })
const PaymentDueScreen = dynamic(() => whenOnline(() => import('@/screens/PaymentDueScreen')), { loading: () => screenFallback })
const CreateInviteScreen = dynamic(() => whenOnline(() => import('@/screens/CreateInviteScreen')), { loading: () => screenFallback })
const FolderManageScreen = dynamic(() => whenOnline(() => import('@/screens/FolderManageScreen')), { loading: () => screenFallback })
const DbPickerScreen = dynamic(() => whenOnline(() => import('@/screens/DbPickerScreen')), { loading: () => screenFallback })
const FolderPickerScreen = dynamic(() => whenOnline(() => import('@/screens/FolderPickerScreen')), { loading: () => screenFallback })
const RentPropertyScreen = prefetchableScreen(loadRentProperty)
const TenancyArchiveScreen = dynamic(() => whenOnline(() => import('@/screens/TenancyArchiveScreen')), { loading: () => screenFallback })
const DbActivityScreen = dynamic(() => whenOnline(() => import('@/screens/DbActivityScreen')), { loading: () => screenFallback })
const DeleteAccountScreen = dynamic(() => whenOnline(() => import('@/screens/DeleteAccountScreen')), { loading: () => screenFallback })
const FeedbackScreen = dynamic(() => whenOnline(() => import('@/screens/FeedbackScreen')), { loading: () => screenFallback })

/**
 * Екран — ЧИСТА функція від `screen`, і це не стиль, а межа ре-рендерів.
 *
 * Корінь підписаний на `isOnline`, `userId`, глибину історії. Поки елемент
 * екрана створювався в тілі кореня, КОЖНА така зміна перемальовувала весь
 * поточний екран: тост «Зʼєднання відновлено» перебудовував список на 200
 * обʼєктів, хоч у ньому не мінялось нічого. Мемоізований елемент має ту саму
 * ідентичність між рендерами кореня, і React пропускає піддерево цілком.
 */
function screenFor(screen: ScreenName) {
  switch (screen) {
    case 'splash': return <SplashScreen />
    case 'welcome': return <WelcomeScreen />
    case 'role-select': return <RoleSelectScreen />
    case 'profile-setup': return <ProfileSetupScreen />
    case 'empty-state': return <EmptyStateScreen />
    case 'db-list': return <DatabaseListScreen />
    case 'create-db': return <CreateDatabaseScreen />
    case 'edit-db': return <CreateDatabaseScreen />
    case 'db-objects': return <DatabaseObjectsScreen />
    case 'property-form': return <PropertyFormScreen />
    case 'property-detail': return <PropertyDetailScreen />
    case 'sharing-analytics': return <SharingAnalyticsScreen />
    case 'export': return <ExportScreen />
    case 'import-objects': return <ImportObjectsScreen />
    case 'realtor-dashboard': return <RealtorDashboardScreen />
    case 'realtor-database': return <RealtorDatabaseScreen />
    case 'collections': return <CollectionsScreen />
    case 'profile': return <ProfileScreen />
    case 'notifications': return <NotificationsScreen />
    case 'photo-upload': return <PhotoUploadScreen />
    case 'photo-gallery': return <PhotoGalleryScreen />
    case 'qr-scanner': return <QRScannerScreen />
    case 'guest-database': return <GuestDatabaseScreen />
    case 'guest-home': return <GuestHomeScreen />
    case 'manage-guests': return <ManageGuestsScreen />
    case 'team': return <TeamScreen />
    case 'shared-collection': return <SharedCollectionScreen />
    case 'payment-calendar': return <PaymentCalendarScreen />
    case 'payment-schedule': return <PaymentScheduleScreen />
    case 'payment-confirm': return <PaymentConfirmScreen />
    case 'payment-due': return <PaymentDueScreen />
    case 'create-invite': return <CreateInviteScreen />
    case 'folder-manage': return <FolderManageScreen />
    case 'db-picker': return <DbPickerScreen />
    case 'folder-picker': return <FolderPickerScreen />
    case 'rent-property': return <RentPropertyScreen />
    case 'tenancy-archive': return <TenancyArchiveScreen />
    case 'db-activity': return <DbActivityScreen />
    case 'delete-account': return <DeleteAccountScreen />
    case 'feedback': return <FeedbackScreen />
    default: return <SplashScreen />
  }
}

export default function Page() {
  const screen = useAppStore((s) => s.screen)
  const navKey = useAppStore((s) => s.navKey)
  const navDirection = useAppStore((s) => s.navDirection)
  const historyLength = useAppStore((s) => s.history.length)
  const back = useAppStore((s) => s.back)
  const isOnline = useAppStore((s) => s.isOnline)
  const setOnline = useAppStore((s) => s.setOnline)
  const showToast = useAppStore((s) => s.showToast)
  const userId = useAppStore((s) => s.user?.id)
  const { setupAuthListener } = useAuth()
  const { loadNotifications } = useNotifications()
  useDeepLink()
  // Дроп повз зону прийому інакше ВІДКРИВАЄ файл замість застосунку — на
  // компʼютері це втрата незбереженого стану, тож глушник глобальний.
  useGlobalDropGuard()

  // Лінза Liquid Glass на кнопках — лише Chromium (див. lib/liquidLens.ts).
  useEffect(() => installLiquidLens(), [])

  // Налаштування під Telegram. `onTelegram`, а не `window.Telegram` напряму: SDK вантажиться з telegram.org
  // окремим скриптом і буває ПІЗНІШЕ за наш код. Доти ефект у такому сеансі мовчки не робив НІЧОГО — ні
  // висоти, ні клавіатури, ні захисту від свайпу; кнопка «Назад» нижче — те саме (tests/ios: 1 сеанс із 4).
  useEffect(() => onTelegram((tg) => {
    tg.ready()
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const tgAny = tg as any
    try { tgAny.disableVerticalSwipes?.() } catch { /* older TMA versions may not support this API */ }
    // Застосунок ТЕМНИЙ незалежно від теми Telegram (світла давала білі смуги
    // під нативним хромом). Атрибут лишається як діагностичний слід — «яку тему
    // повідомив клієнт»; жоден CSS його НЕ читає і не має читати: скоупнутий
    // світлий блок уже колись перефарбовував текст у чорний.
    if (tg.colorScheme) {
      document.documentElement.dataset.tgTheme = tg.colorScheme
    }

    // ЯКИЙ ЦЕ КЛІЄНТ — і цей атрибут CSS читає, на відміну від теми вище.
    // Десктопна рамка (плаваюча картка з полями) вмикалась по самій ширині
    // ≥680px, а iPad у портреті це 744px — тобто планшет, де вебвʼю і так на
    // весь екран, діставав чорні поля по краях і зрізані картки в ландшафті.
    // Дефолт — БЕЗ атрибута, тобто десктопний: так вікно не блимає рамкою на
    // старті, а платить за пізню появу лише планшет.
    const MOBILE = ['ios', 'android', 'android_x']
    if (MOBILE.includes((tg.platform ?? '').toLowerCase())) {
      document.documentElement.dataset.tgClient = 'mobile'
    }

    // Врізи від Telegram: на сам env(safe-area-inset-*) у його iOS-webview
    // покладатись не можна (див. telegramSafeArea), а на врізах стоїть увесь наш
    // хром — таббар, CTA, панель обраних. CSS бере max(env, --tg-safe-*), тобто це
    // підсилення, а не заміна: де env працює, нічого не змінюється.
    function applySafeArea() {
      const { top, bottom, left, right } = telegramSafeArea()
      const root = document.documentElement.style
      root.setProperty('--tg-safe-top', `${top}px`)
      root.setProperty('--tg-safe-bottom', `${bottom}px`)
      root.setProperty('--tg-safe-left', `${left}px`)
      root.setProperty('--tg-safe-right', `${right}px`)
    }
    applySafeArea()
    // Fullscreen міняє саме contentSafeArea — старі клієнти події не надсилають,
    // тож перечитуємо ще й на зміні вʼюпорта.
    const SAFE_EVENTS = ['safeAreaChanged', 'contentSafeAreaChanged', 'fullscreenChanged', 'viewportChanged']
    for (const e of SAFE_EVENTS) tgAny.onEvent?.(e, applySafeArea)

    // Висота екрана й клавіатура — цілком у lib/viewport.ts.
    const uninstallViewport = installViewport(tgAny)
    paintTelegramChrome()

    return () => {
      for (const e of SAFE_EVENTS) tgAny.offEvent?.(e, applySafeArea)
      uninstallViewport()
    }
  }), [])

  // ПОВОРОТ посеред введення: прокрутка `.body` лишається тим самим числом
  // пікселів, а вміст перебудовується під нову ширину — і поле, в яке людина
  // друкує, опинялось за краєм (заміряно: ставка оренди на y=454 у вікні 390).
  // Показ поля (lib/viewport.ts) привʼязаний до клавіатури, а поворот — ні, тож він тут окремо.
  // Ширина, а не висота: висоту міняє й клавіатура. Гард — `orientation.spec.ts`.
  useEffect(() => {
    let lastW = window.innerWidth
    let t: ReturnType<typeof setTimeout> | undefined
    const onResize = () => {
      if (window.innerWidth === lastW) return
      lastW = window.innerWidth
      const el = document.activeElement as HTMLElement | null
      if (!el || !['INPUT', 'TEXTAREA', 'SELECT'].includes(el.tagName)) return
      clearTimeout(t)
      t = setTimeout(() => el.scrollIntoView({ behavior: 'instant' as ScrollBehavior, block: 'center' }), 150)
    }
    window.addEventListener('resize', onResize)
    return () => { window.removeEventListener('resize', onResize); clearTimeout(t) }
  }, [])

  // Шапка ховається на гортанні вниз і повертається на гортанні вгору — див. lib/scrollHide.ts.
  useEffect(() => installHeaderAutoHide(), [])

  // Закрити клавіатуру тапом повз поле чи клавішею «Готово», фокус поля тапом по його
  // рядку — див. lib/keyboardAssist.ts. Гард — `keyboard-assist.spec.ts`.
  useEffect(() => installKeyboardAssist(), [])
  // Зʼєднання з базою не встигають охолонути, поки застосунок відкритий — див. `lib/keepWarm.ts`.
  useEffect(() => (userId ? installKeepWarm(userId) : undefined), [userId])

  // BackButton: register handler once (back is a stable Zustand function)
  useEffect(() => onTelegram((tg) => {
    const onBack = () => guardedLeave(back)
    tg.BackButton.onClick(onBack)
    return () => tg.BackButton.offClick(onBack)
  }), [back])

  /**
   * Нижня смуга і фон Telegram беруть колір поточного екрана (`paintTelegramChrome`).
   *
   * Було `#06050e` на все — і це видно на записі з пристрою: довкола нижньої смуги лишалась ЧОРНА
   * рамка. Верх (`setHeaderColor`) НЕ чіпаємо: там градієнт справді майже чорний, і саме тому
   * константа колись і зʼявилась. Помилкою було поширити її на НИЗ, де кожен градієнт світлий.
   *
   * Екрани ліниві, тож поки вантажиться чанк, у дереві стоїть заглушка без
   * фону — і колір треба взяти, коли ЗʼЯВИТЬСЯ справжній екран, а не за
   * фіксовану кількість кадрів. Доти тут було 12 спроб на rAF, і працювало це
   * лише тому, що заглушка була фіолетовою й відповідала САМА: будь-який
   * ледачий екран діставав колір смуги ЗАГЛУШКИ (синій екран — фіолетову
   * смугу), а на повільному чанку без неї смуга лишалась чорною.
   */
  useEffect(() => {
    if (paintTelegramChrome()) return
    const mo = new MutationObserver(() => { if (paintTelegramChrome()) mo.disconnect() })
    mo.observe(document.getElementById('app-root') ?? document.body, { childList: true, subtree: true })
    return () => mo.disconnect()
  }, [screen, navKey])

  // BackButton: show/hide independently of handler registration
  useEffect(() => onTelegram((tg) => {
    if (historyLength > 0) tg.BackButton.show()
    else tg.BackButton.hide()
  }), [historyLength])

  // Wire JWT auto-refresh and SIGNED_OUT redirect
  useEffect(() => {
    const subscription = setupAuthListener()
    return () => subscription.unsubscribe()
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  // Лічильник непрочитаних — щоб бейдж у таббарі не лишався нулем до того, як
  // користувач сам відкриє екран сповіщень.
  //
  // Але НЕ на критичному шляху: цей запит спрацьовував одразу на встановлення
  // user, тобто вилітав РАНІШЕ за запит даних екрана і конкурував з ним за
  // зʼєднання. Малює він при цьому лише бейдж. Тож чекаємо, поки головний потік
  // звільниться — контент має виграти гонку.
  useEffect(() => {
    if (!userId) return
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const ric = (window as any).requestIdleCallback as
      | ((cb: () => void, o?: { timeout: number }) => number)
      | undefined
    // Тим самим idle-слотом — щоденне «відкриття» (083, DAU/WAU): воно теж не
    // малює нічого й не сміє конкурувати з даними екрана.
    const idle = () => { loadNotifications({ silent: true }); logDailyOpen(userId) }
    const id = ric ? ric(idle, { timeout: 2000 }) : window.setTimeout(idle, 500)
    return () => {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const cancel = (window as any).cancelIdleCallback as ((h: number) => void) | undefined
      if (ric && cancel) cancel(id)
      else clearTimeout(id)
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [userId])

  // Лічильник непрочитаних інакше читався РІВНО ОДИН РАЗ за сесію (ефект вище),
  // а realtime-канал живе лише поки відкритий екран сповіщень. Тобто застосунок,
  // який пролежав у фоні добу, показував учорашній бейдж. Webview Telegram
  // ховається щоразу, коли користувач перемикає чат, тож повернення на видимість
  // — найчастіша і найдешевша точка оновлення.
  useEffect(() => {
    if (!userId) return
    function onVisible() {
      if (document.visibilityState === 'visible') void loadNotifications({ silent: true })
    }
    document.addEventListener('visibilitychange', onVisible)
    return () => document.removeEventListener('visibilitychange', onVisible)
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [userId])

  // Network status monitoring
  useEffect(() => {
    const handleOffline = () => {
      setOnline(false)
      hapticNotify('warning')
    }
    const handleOnline = () => {
      setOnline(true)
      showToast({ type: 'success', title: tr('Зʼєднання відновлено') })
    }
    window.addEventListener('offline', handleOffline)
    window.addEventListener('online', handleOnline)
    return () => {
      window.removeEventListener('offline', handleOffline)
      window.removeEventListener('online', handleOnline)
    }
  }, [setOnline, showToast])

  const screenEl = useMemo(() => screenFor(screen), [screen])

  return (
    <ErrorBoundary>
      {!isOnline && (
        <div className="offline-banner">
          <IconWifiOff size={14} />
          {tr('Немає інтернету — дані можуть бути застарілими')}
        </div>
      )}
      <div key={navKey} className={`nav-wrap nav-${navDirection}`}>
        {screenEl}
      </div>
    </ErrorBoundary>
  )
}
