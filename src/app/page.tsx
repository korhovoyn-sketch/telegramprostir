'use client'

import { useEffect, useMemo, useState } from 'react'
import dynamic from 'next/dynamic'
import { useAppStore } from '@/store/appStore'
import { hapticNotify, layoutShrunkByKeyboard, telegramSafeArea } from '@/lib/telegram'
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
import { installKeyboardAssist } from '@/lib/keyboardAssist'
import { installKeepWarm } from '@/lib/keepWarm'
import { loadPropertyDetail, loadPropertyForm, loadRentProperty, loadPaymentCalendar, loadPhotoUpload, readyScreen, type ScreenLoader } from '@/lib/screenLoaders'
import type { ScreenName } from '@/types'

// Прострочений JWT посеред роботи → тихий вхід через initData і повтор запиту.
setReauthHandler(silentReauth)

/** Мусить дорівнювати --bg у globals.css (нативний хром Telegram — не CSS). */
const TG_CHROME_BG = '#040408'
// Клавіатура відкрита в режимі стиснення webview (див. `applyKeyboardHeight`) — сигнал для
// кольору фону Telegram під її заокругленими кутами.
const KB_SHRUNK_EVENT = 'ps-kb-shrunk'
const KB_EDGE_BG = '#06050e'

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

  // TG SDK setup — runs once on mount
  useEffect(() => {
    const tg = window.Telegram?.WebApp
    if (!tg) return
    tg.ready()
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const tgAny = tg as any
    try {
      // Telegram API приймає лише hex — var(--bg) тут не працює, тож тримаємо
      // одну константу поряд із токеном (значення мусять збігатись).
      tgAny.setHeaderColor?.(TG_CHROME_BG)
      tgAny.setBackgroundColor?.(TG_CHROME_BG)
      tgAny.disableVerticalSwipes?.()
    } catch { /* older TMA versions may not support these APIs */ }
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

    // Врізи від Telegram: у його iOS-webview env(safe-area-inset-*) не
    // наповнюється, тож весь наш хром (таббар, CTA, панель обраних) сідав би під
    // home-індикатор. CSS бере max(env, --tg-safe-*), тобто це підсилення, а не
    // заміна: де env працює, нічого не змінюється.
    function applySafeArea() {
      const { top, bottom, left, right } = telegramSafeArea()
      const root = document.documentElement.style
      root.setProperty('--tg-safe-top', `${top}px`)
      root.setProperty('--tg-safe-bottom', `${bottom}px`)
      root.setProperty('--tg-safe-left', `${left}px`)
      root.setProperty('--tg-safe-right', `${right}px`)
    }
    applySafeArea()
    tgAny.onEvent?.('safeAreaChanged', applySafeArea)
    tgAny.onEvent?.('contentSafeAreaChanged', applySafeArea)
    // Fullscreen міняє саме contentSafeArea — старі клієнти події не надсилають,
    // тож перечитуємо ще й на зміні вʼюпорта.
    tgAny.onEvent?.('fullscreenChanged', applySafeArea)

    // Keyboard height comes from two independent signals and we take the max:
    // - Telegram viewportChanged (works on Android where the webview resizes)
    // - visualViewport (works on iOS where the keyboard overlays the webview and
    //   Telegram's stable/current heights move together, reading as 0)
    let tgKbH = 0
    let vvKbH = 0
    // Стан передбачливого підйому (див. блок «ПІДЙОМ НА ФОКУС» нижче). Оголошено
    // ТУТ, поряд з рештою стану клавіатури: `applyKeyboardFromVV` читає ці
    // змінні, тож нижче за нього вони лишались би в TDZ для раннього виклику.
    const KB_CACHE_KEY = 'kb_h_v1'
    let predicted = 0
    let confirmTimer = 0
    let blurTimer = 0
    // Висота оболонки, виставлена ЗАРАЗ (`--tg-vh`), і чи клавіатура відкрита в режимі СТИСНЕННЯ.
    let curVh = 0
    let kbShrunk = false
    /**
     * `--keyboard-h` — лише та частина клавіатури, якої лейаут ЩЕ НЕ віддав.
     *
     * Telegram iOS 9.6 СТИСКАЄ webview, але міняє `viewportStableHeight` і `viewportHeight` РАЗОМ
     * (заміряно на пристрої, `kb_geometry` 30.12.2026: 719 → 391 обидва), тож детектор стиснення
     * (`layoutShrunkByKeyboard`) мовчить. А `visualViewport` встигає змінитись ДО `innerHeight`:
     * у ту мить `innerHeight − vv.height` = 328, і далі цю цифру не перераховував ніхто — подій
     * `visualViewport` більше не було, бо його висота вже не мінялась. Оболонка стиснулась на 328 і
     * зверху ще 328 «підйому»: темна підкладка й відступ під полями зʼїли весь видимий екран
     * (запис власника). Тому стиснення лейауту для цієї ширини (`bgH − curVh`) ВІДНІМАЄТЬСЯ від
     * будь-якого сигналу — хоч застряглого, хоч передбаченого з кешу.
     */
    function applyKeyboardHeight() {
      const raw = Math.max(tgKbH, vvKbH)
      const shrink = bgH > 0 && curVh > 0 ? Math.max(0, bgH - curVh) : 0
      document.documentElement.style.setProperty('--keyboard-h', `${Math.max(0, raw - shrink)}px`)
      const shrunk = shrink > 100 && opensKeyboard(document.activeElement)
      if (shrink > 100) markShrinkMode()
      if (shrunk !== kbShrunk) {
        kbShrunk = shrunk
        document.documentElement.classList.toggle('kb-shrunk', shrunk)
        window.dispatchEvent(new Event(KB_SHRUNK_EVENT))
      }
    }
    // Ширина вікна в момент останнього звіту Telegram про висоту.
    let tgReportW = window.innerWidth
    let bgW = window.innerWidth
    let bgH = 0
    function applyViewportHeight() {
      const stable = tgAny.viewportStableHeight ?? tgAny.viewportHeight ?? 0
      const current = tgAny.viewportHeight ?? stable
      const reported = Math.max(0, Math.round(stable - current))
      // Клавіатура «зʼїдає» екран двома різними способами, і плутати їх не можна:
      //  • ПЕРЕКРИВАЄ (iOS): лейаут лишається на всю висоту, і відступ знизу
      //    мусимо додати ми;
      //  • СТИСКАЄ webview (Android, новий Telegram iOS): лейаут УЖЕ без
      //    клавіатури — додатковий відступ віднімає її вдруге. Саме так модалку
      //    затискало до ~180px, її тіло починало прокручуватись, і sticky-кнопки
      //    накривали поле, у яке користувач друкував.
      const innerH = window.innerHeight || stable
      const layoutShrunk = layoutShrunkByKeyboard()
      // Висота, доступна лейауту ЗАРАЗ: у режимі стиснення це вже урізана.
      //
      // Поки клавіатури НЕМА, авторитет — `viewportStableHeight`, а не
      // `innerHeight`. Telegram надсилає viewportChanged ще до того, як webview
      // домалює повернення висоти, тож `innerHeight` у цю мить лишається
      // урізаним — і `min()` фіксував ту урізану висоту НАЗАВЖДИ (події більше
      // не буде). Саме так під екраном оселялась чорна смуга після закриття
      // клавіатури у формі обʼєкта.
      // ПОВОРОТ: ширина вікна змінилась відтоді, як Telegram востаннє звітував
      // висоту, — тобто його `viewportStableHeight` ще з ІНШОЇ орієнтації.
      // Клієнт не зобовʼязаний надіслати viewportChanged на поворот, і тоді в
      // альбомі лишалась портретна висота (844 у вікні 390): таббар і кнопка
      // «створити» їхали за нижній край. Ширина від клавіатури не змінюється
      // ніколи, тож пастку з урізаним innerHeight (нижче) це не повертає.
      const rotated = window.innerWidth !== tgReportW
      const vh = reported > 0 ? Math.min(stable, innerH)
        : rotated ? innerH
        : (stable > 0 ? stable : innerH)
      if (vh > 0) { document.documentElement.style.setProperty('--tg-vh', `${vh}px`); curVh = vh }
      // Фон екрана — градієнти у відсотках від висоти екрана. Коли клавіатура
      // СТИСКАЄ webview, вони перемальовувались під нову висоту: світла пляма
      // знизу стрибала вгору, «фон змінюється, коли вводиш» (запис власника,
      // 12/2026). Тож фон стоїть на НАЙБІЛЬШІЙ висоті для цієї ширини —
      // клавіатура ширини не міняє, а поворот скидає мірило.
      if (vh > 0) {
        if (window.innerWidth !== bgW) { bgW = window.innerWidth; bgH = 0 }
        if (vh > bgH) {
          bgH = vh
          document.documentElement.style.setProperty('--bg-h', `${bgH}px`)
        }
      }
      tgKbH = layoutShrunk ? 0 : reported
      applyKeyboardHeight()
    }
    function onActivated() {
      tg!.expand()
      applyViewportHeight()
    }
    function onViewportChanged() {
      tgReportW = window.innerWidth
      applyViewportHeight()
      applySafeArea()
    }
    applyViewportHeight()
    tgAny.onEvent?.('viewportChanged', onViewportChanged)
    tgAny.onEvent?.('activated', onActivated)

    // Keyboard height must react only to the keyboard opening/closing (resize),
    // NOT to scrolling. vv.offsetTop changes on every scroll frame while the
    // keyboard stays put; subtracting it here recomputed a fluctuating height on
    // every scroll event, which made --keyboard-h jitter — bouncing the save
    // button and glitching the caret mid-typing. Drop offsetTop, drop 'scroll'.
    function applyKeyboardFromVV() {
      const vv = window.visualViewport
      if (!vv) return
      vvKbH = Math.max(0, Math.round(window.innerHeight - vv.height))
      // Правда з платформи ПЕРЕТИРАЄ передбачене значення (а не додається до
      // нього) і поповнює кеш для наступних відкриттів. Поріг 100px відсікає
      // дрібні ресайзи, які WebKit шле з інших причин — рядок підказок,
      // автодоповнення: закешувати їх означало б підіймати шит на 40px.
      if (vvKbH > 100) { predicted = 0; clearTimeout(confirmTimer); if (!isShrinkMode()) writeKbCache(vvKbH) }
      applyKeyboardHeight()
      // Висоту оболонки перечитуємо ТУТ ТАКОЖ: resize вʼюпорта приходить уже
      // після того, як лейаут осів, тобто це єдиний сигнал, який виправляє
      // значення, зняте зарано на viewportChanged.
      applyViewportHeight()
    }
    /**
     * ПІДЙОМ НА ФОКУС, ЗВІРКА НА `resize`.
     *
     * Заміряно на записі з iPhone: клавіатура рушає на 3543 мс, а шит — лише на
     * 3691 мс, тобто **лаг 148 мс**, і ще ~220 мс їде. Увесь цей час поле, по
     * якому щойно тапнули, перекрите клавіатурою.
     *
     * Причина не в тривалості переходу, а в ДЖЕРЕЛІ: `visualViewport.resize` на
     * WebKit приходить ОДИН раз — наприкінці анімації клавіатури. Слідкувати за
     * нею покадрово неможливо в принципі: WebKit свідомо не перебудовує лейаут
     * щокадру, а потік подій під час руху дає лише `geometrychange` з
     * VirtualKeyboard API, і той є тільки в Chromium. Telegram власного API для
     * клавіатури не має взагалі (відкриті Telegram-iOS #1296/#1410/#1637).
     *
     * Тому не «стежити», а СТАРТУВАТИ ОДНОЧАСНО: клавіатура iOS їде ~0.25s, наш
     * `transition` теж 0.25s — якщо запустити їх в один момент, рухи збігаються
     * без жодного стеження. Висоту беремо з КЕШУ попереднього відкриття, а
     * `resize` потім лише звіряє.
     *
     * ЧОМУ ЦЕ НЕ ДАЄ ПОДВІЙНОГО ЛІФТА (той дефект уже коштував окремого раунду):
     * кеш наповнюється ЛИШЕ зі `applyKeyboardFromVV`, тобто лише коли
     * `innerHeight − vv.height > 0`. Таке можливе тільки там, де клавіатура
     * НАКРИВАЄ лейаут. Клієнт, що стискає webview (типовий Android), у кеш не
     * потрапляє ніколи — і передбачливий підйом там просто не вмикається.
     */
    // Ключ на геометрію: у ландшафті й на іншому екрані клавіатура інша.
    const kbCacheKey = () => `${window.innerWidth}x${window.innerHeight}`
    function readKbCache(): number {
      try {
        const raw = localStorage.getItem(KB_CACHE_KEY)
        if (!raw) return 0
        return (JSON.parse(raw) as Record<string, number>)[kbCacheKey()] ?? 0
      } catch { return 0 }
    }
    // Клієнт, що СТИСКАЄ webview, передбачати не можна: підйом із кешу там — подвійний. Кеш у
    // такого клієнта наповнюється хибно (мить, коли `visualViewport` уже змінився, а
    // `innerHeight` ще ні), тож памʼятаємо сам РЕЖИМ для цієї ширини й кешем не користуємось.
    const KB_MODE_KEY = 'kb_mode_v1'
    function isShrinkMode(): boolean {
      try { return (JSON.parse(localStorage.getItem(KB_MODE_KEY) ?? '{}') as Record<string, string>)[String(window.innerWidth)] === 'shrink' } catch { return false }
    }
    function markShrinkMode() {
      if (isShrinkMode()) return
      try {
        const map = JSON.parse(localStorage.getItem(KB_MODE_KEY) ?? '{}') as Record<string, string>
        map[String(window.innerWidth)] = 'shrink'
        localStorage.setItem(KB_MODE_KEY, JSON.stringify(map))
        const raw = localStorage.getItem(KB_CACHE_KEY)
        if (raw) {
          const cache = JSON.parse(raw) as Record<string, number>
          for (const k of Object.keys(cache)) if (k.startsWith(`${window.innerWidth}x`)) delete cache[k]
          localStorage.setItem(KB_CACHE_KEY, JSON.stringify(cache))
        }
      } catch { /* приватний режим */ }
    }
    function writeKbCache(px: number) {
      try {
        const raw = localStorage.getItem(KB_CACHE_KEY)
        const map = raw ? (JSON.parse(raw) as Record<string, number>) : {}
        map[kbCacheKey()] = px
        localStorage.setItem(KB_CACHE_KEY, JSON.stringify(map))
      } catch { /* приватний режим — просто без кешу */ }
    }

    /**
     * Поле, яке підіймає САМЕ КЛАВІАТУРУ.
     *
     * `date`/`time` свідомо ВИКЛЮЧЕНІ: вони відкривають барабан, а не
     * клавіатуру, і його висота інша — підйом на кешовану висоту клавіатури
     * був би просто хибним.
     */
    function opensKeyboard(el: Element | null): boolean {
      if (!(el instanceof HTMLElement)) return false
      if (el.isContentEditable) return true
      if (el.tagName === 'TEXTAREA') return true
      if (el.tagName !== 'INPUT') return false
      const t = (el as HTMLInputElement).type
      return !['button', 'submit', 'reset', 'checkbox', 'radio', 'file', 'range',
        'color', 'image', 'date', 'time', 'datetime-local', 'month', 'week'].includes(t)
    }

    function onFocusIn(e: Event) {
      clearTimeout(blurTimer)
      if (!opensKeyboard(e.target as Element | null)) return
      const cached = readKbCache()
      // Кеш порожній (перший фокус на цьому пристрої) або клієнт стискає лейаут
      // — поведінка лишається сьогоднішньою.
      if (cached <= 0 || layoutShrunkByKeyboard() || isShrinkMode()) return
      if (vvKbH > 0) return                      // клавіатура вже відкрита
      predicted = cached
      vvKbH = cached
      applyKeyboardHeight()
      // Не підтвердили — знімаємо. Так буває з апаратною клавіатурою на
      // планшеті: фокус є, OSK немає, і без цього шит завис би піднятим.
      clearTimeout(confirmTimer)
      confirmTimer = window.setTimeout(() => {
        if (predicted <= 0) return
        predicted = 0
        vvKbH = 0
        applyKeyboardHeight()
      }, 600)
    }

    function onFocusOut() {
      clearTimeout(confirmTimer)
      // Через тік: перехід фокуса між двома полями того самого шита дає
      // focusout+focusin поспіль, і клавіатура при цьому НЕ ховається —
      // миттєве обнулення блимнуло б шитом униз і назад.
      clearTimeout(blurTimer)
      blurTimer = window.setTimeout(() => {
        predicted = 0
        vvKbH = 0
        // Клієнт, що стискає webview, на сховання клавіатури розтягує його ОДРАЗУ, а звіт про висоту
        // доходить пізніше — оболонка ~0.4 с лишалась стиснутою, і під нею світився чорний фон
        // сторінки (до 35% екрана; запис власника 30.12.2026, тричі за 27 с). Повертаємо повну
        // висоту для цієї ширини наперед: клавіатура, що зʼїжджає, якраз її й відкриває.
        if (kbShrunk && bgH > 0) {
          document.documentElement.style.setProperty('--tg-vh', `${bgH}px`)
          curVh = bgH
        }
        applyKeyboardHeight()
        // Клавіатура могла лишитись (клієнт не сховав її, фокус пішов у
        // нефокусований контрол) — перечитуємо ЖИВИЙ вʼюпорт і вертаємо правду.
        setTimeout(applyKeyboardFromVV, 300)
      }, 0)
    }

    // `innerHeight` доїжджає ПІСЛЯ `visualViewport` — тож на ресайзі вікна висоту клавіатури з
    // вʼюпорта треба перерахувати теж: інакше лишається значення з тієї проміжної миті.
    function onWindowResize() {
      const vv = window.visualViewport
      if (vv && predicted <= 0) vvKbH = Math.max(0, Math.round(window.innerHeight - vv.height))
      applyViewportHeight()
    }

    document.addEventListener('focusin', onFocusIn)
    document.addEventListener('focusout', onFocusOut)
    window.visualViewport?.addEventListener('resize', applyKeyboardFromVV)
    // Telegram не надсилає viewportChanged на кожну зміну лейаута (поворот,
    // згортання клавіатури «своїм» шляхом), а `#app-root` живе на --tg-vh —
    // без цього слухача будь-яка пропущена подія лишає порожню смугу.
    window.addEventListener('resize', onWindowResize)

    return () => {
      tgAny.offEvent?.('viewportChanged', onViewportChanged)
      tgAny.offEvent?.('activated', onActivated)
      tgAny.offEvent?.('safeAreaChanged', applySafeArea)
      tgAny.offEvent?.('contentSafeAreaChanged', applySafeArea)
      tgAny.offEvent?.('fullscreenChanged', applySafeArea)
      document.removeEventListener('focusin', onFocusIn)
      document.removeEventListener('focusout', onFocusOut)
      clearTimeout(confirmTimer)
      clearTimeout(blurTimer)
      window.visualViewport?.removeEventListener('resize', applyKeyboardFromVV)
      window.removeEventListener('resize', onWindowResize)
      document.documentElement.classList.remove('kb-shrunk')
    }
  }, [])

  // ПОВОРОТ посеред введення: прокрутка `.body` лишається тим самим числом
  // пікселів, а вміст перебудовується під нову ширину — і поле, в яке людина
  // друкує, опинялось за краєм (заміряно: ставка оренди на y=454 у вікні 390).
  // `scrollFocusedIntoView` спрацьовує лише на фокус, тож на поворот — окремо.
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

  // Закрити клавіатуру тапом повз поле, фокус поля тапом по його рядку, каретка
  // після прокрутки — див. lib/keyboardAssist.ts. Гард — `keyboard-assist.spec.ts`.
  useEffect(() => installKeyboardAssist(), [])
  // Зʼєднання з базою не встигають охолонути, поки застосунок відкритий — див. `lib/keepWarm.ts`.
  useEffect(() => (userId ? installKeepWarm(userId) : undefined), [userId])

  // BackButton: register handler once (back is a stable Zustand function)
  useEffect(() => {
    const tg = window.Telegram?.WebApp
    if (!tg) return
    const onBack = () => guardedLeave(back)
    tg.BackButton.onClick(onBack)
    return () => tg.BackButton.offClick(onBack)
  }, [back])

  /**
   * Нижня смуга і фон Telegram беруть колір НИЗУ градієнта поточного екрана.
   *
   * Було `#06050e` на все — і це видно на записі з пристрою: коли клавіатура
   * стискає webview, навколо її панелі (в iOS 26 вона з заокругленими кутами)
   * лишається ЧОРНА рамка. Заміряно по кадру: `#070610` ліворуч і праворуч від
   * клавіатури — тобто рівно наш колір хрому, а не «баг Telegram».
   *
   * Верх (`setHeaderColor`) НЕ чіпаємо: там градієнт справді майже чорний, і
   * саме тому константа колись і зʼявилась. Помилкою було поширити її на НИЗ,
   * де кожен градієнт світлий (`.bg-blue` закінчується на #5480dc).
   *
   * Значення читається з DOM (`--bg-end` живе поряд із самим градієнтом у
   * globals.css), щоб не заводити другу копію палітри в JS.
   *
   * Екрани ліниві, тож поки вантажиться чанк, у дереві стоїть заглушка без
   * фону — і колір треба взяти, коли ЗʼЯВИТЬСЯ справжній екран, а не за
   * фіксовану кількість кадрів. Доти тут було 12 спроб на rAF, і працювало це
   * лише тому, що заглушка була фіолетовою й відповідала САМА: будь-який
   * ледачий екран діставав колір смуги ЗАГЛУШКИ (синій екран — фіолетову
   * смугу), а на повільному чанку без неї смуга лишалась чорною.
   */
  useEffect(() => {
    const tg = window.Telegram?.WebApp
    if (!tg) return
    const apply = (): boolean => {
      const el = document.querySelector('#app-root .scr[class*="bg-"]:not(.scr-wait)') as HTMLElement | null
      const end = el ? getComputedStyle(el).getPropertyValue('--bg-end').trim() : ''
      if (!end) return false
      try {
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const tgAny = tg as any
        tgAny.setBackgroundColor?.(end)
        tgAny.setBottomBarColor?.(end)
      } catch { /* старий клієнт — лишається типовий колір */ }
      return true
    }
    if (apply()) return
    const mo = new MutationObserver(() => { if (apply()) mo.disconnect() })
    mo.observe(document.getElementById('app-root') ?? document.body, { childList: true, subtree: true })
    return () => mo.disconnect()
  }, [screen, navKey])

  /**
   * Поки клавіатура стискає webview, під її заокругленими кутами видно ФОН TELEGRAM, а не наш
   * екран. Колір низу градієнта (#5480dc) світився там синіми кутами (знімки власника), бо над
   * клавіатурою тоді не низ градієнта, а його середина. Тож на час клавіатури — темний фон і
   * затухання низу оболонки в той самий колір (`html.kb-shrunk .kb-veil`): шву немає ні з
   * якого боку. Після клавіатури повертається колір низу екрана — інакше чорна рамка
   * довкола нижньої смуги (попередній знімок власника).
   */
  useEffect(() => {
    const tg = window.Telegram?.WebApp
    if (!tg) return
    const onShrunk = () => {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const tgAny = tg as any
      let color = KB_EDGE_BG
      if (!document.documentElement.classList.contains('kb-shrunk')) {
        const el = document.querySelector('#app-root .scr[class*="bg-"]:not(.scr-wait)') as HTMLElement | null
        color = (el ? getComputedStyle(el).getPropertyValue('--bg-end').trim() : '') || KB_EDGE_BG
      }
      try {
        tgAny.setBackgroundColor?.(color)
        tgAny.setBottomBarColor?.(color)
      } catch { /* старий клієнт */ }
    }
    window.addEventListener(KB_SHRUNK_EVENT, onShrunk)
    return () => window.removeEventListener(KB_SHRUNK_EVENT, onShrunk)
  }, [])

  // BackButton: show/hide independently of handler registration
  useEffect(() => {
    const tg = window.Telegram?.WebApp
    if (!tg) return
    if (historyLength > 0) tg.BackButton.show()
    else tg.BackButton.hide()
  }, [historyLength])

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
