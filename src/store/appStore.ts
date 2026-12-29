'use client'

import { create } from 'zustand'
import { useShallow } from 'zustand/react/shallow'
import type { User, Toast, ScreenName, ScreenParams, Database, Notification, ConfirmRequest } from '@/types'

interface NavEntry {
  screen: ScreenName
  params: ScreenParams
}

interface AppState {
  screen: ScreenName
  screenParams: ScreenParams
  history: NavEntry[]
  navKey: number
  navDirection: 'forward' | 'back' | 'root'
  user: User | null
  toast: Toast | null
  /**
   * Запит підтвердження, коли нативний попап Telegram недоступний (браузер,
   * старий клієнт). Тримаємо в сторі, бо `confirmAction()` — звичайна async
   * функція: вона не може сама відрендерити React-модалку.
   */
  confirmRequest: ConfirmRequest | null
  databases: Database[]
  notifications: Notification[]
  unreadCount: number
  isOnline: boolean
  /** Росте, коли звʼязок ПОВЕРНУВСЯ: списки, відкриті офлайн, тихо оновлюються. */
  resyncTick: number
  lastDbId: string | null

  navigate: (screen: ScreenName, params?: ScreenParams) => void
  /** Replace current screen and clear history stack (use after deep link or fresh auth) */
  navigateRoot: (screen: ScreenName, params?: ScreenParams) => void
  /**
   * Pop the last history entry AND replace the current screen in one step.
   * Use after a form save where you want to land on a detail screen but have
   * back() skip over the form — not onto a duplicate detail entry.
   *
   * Before: history=[A, B], screen=C  →  After: history=[A], screen=newScreen
   */
  backThenReplace: (screen: ScreenName, params?: ScreenParams) => void
  /**
   * Стати на `screen` так, щоб «назад» вів на `home`. Для СТВОРЕННЯ сутності:
   * форму відкривають зі списку, тож `backThenReplace` зняв би зі стека сам
   * список — і «назад» з нового екрана не вів би нікуди.
   */
  navigateVia: (home: ScreenName, screen: ScreenName, params?: ScreenParams) => void
  back: () => boolean
  setUser: (user: User | null) => void
  showToast: (toast: Toast) => void
  hideToast: () => void
  requestConfirm: (req: ConfirmRequest) => void
  /** Відповідь користувача; резолвить проміс, який чекає `confirmAction()`. */
  answerConfirm: (ok: boolean) => void
  setDatabases: (dbs: Database[]) => void
  /** Стерти всі дані попереднього акаунта зі стору (вихід, видалення акаунта). */
  resetUserData: () => void
  memberDbIds: string[]
  setMemberDbIds: (ids: string[]) => void
  setNotifications: (notifs: Notification[]) => void
  markAllRead: () => void
  setOnline: (online: boolean) => void
}

// Module-level timer so we can clear it across calls without storing in Zustand state
let _toastTimer: ReturnType<typeof setTimeout> | null = null

export const useAppStore = create<AppState>((set, get) => ({
  screen: 'splash',
  screenParams: {},
  history: [],
  navKey: 0,
  navDirection: 'root' as const,
  user: null,
  toast: null,
  confirmRequest: null,
  databases: [],
  memberDbIds: [],
  notifications: [],
  unreadCount: 0,
  isOnline: true,
  resyncTick: 0,
  lastDbId: null,

  navigate: (screen, params = {}) => {
    const { screen: current, screenParams: currentParams, history, navKey } = get()
    const nextLastDbId = (params as ScreenParams).dbId as string | undefined
    set({
      screen,
      screenParams: params,
      // Cap stack at 12 to prevent unbounded growth
      history: [...history, { screen: current, params: currentParams }].slice(-12),
      navKey: navKey + 1,
      navDirection: 'forward',
      ...(nextLastDbId ? { lastDbId: nextLastDbId } : {}),
    })
  },

  navigateRoot: (screen, params = {}) => {
    set({ screen, screenParams: params, history: [], navKey: get().navKey + 1, navDirection: 'root' })
  },

  backThenReplace: (screen, params = {}) => {
    const { history, navKey } = get()
    set({
      screen,
      screenParams: params,
      history: history.length > 0 ? history.slice(0, -1) : [],
      navKey: navKey + 1,
      navDirection: 'forward',
    })
  },

  navigateVia: (home, screen, params = {}) => {
    const nextLastDbId = (params as ScreenParams).dbId as string | undefined
    set({
      screen,
      screenParams: params,
      history: [{ screen: home, params: {} }],
      navKey: get().navKey + 1,
      navDirection: 'forward',
      ...(nextLastDbId ? { lastDbId: nextLastDbId } : {}),
    })
  },

  back: () => {
    const { history, navKey } = get()
    if (history.length === 0) return false
    // Filter out screens that must never reappear when pressing Back
    const AUTH_SCREENS: ScreenName[] = ['splash', 'welcome', 'role-select', 'profile-setup']
    const filtered = history.filter(e => !AUTH_SCREENS.includes(e.screen))
    if (filtered.length === 0) return false
    const prev = filtered[filtered.length - 1]
    set({
      screen: prev.screen,
      screenParams: prev.params,
      history: filtered.slice(0, -1),
      navKey: navKey + 1,
      navDirection: 'back',
    })
    return true
  },

  setUser: (user) => set({ user }),

  setMemberDbIds: (memberDbIds) => set({ memberDbIds }),

  showToast: (toast) => {
    if (_toastTimer) clearTimeout(_toastTimer)
    set({ toast })
    // Undo-style toasts (with an action) stay longer so there's time to react.
    _toastTimer = setTimeout(() => {
      set({ toast: null })
      _toastTimer = null
    }, toast.onAction ? 5000 : 3500)
  },

  requestConfirm: (confirmRequest) => set({ confirmRequest }),

  answerConfirm: (ok) => {
    const req = get().confirmRequest
    set({ confirmRequest: null })
    req?.resolve(ok)
  },

  hideToast: () => {
    if (_toastTimer) { clearTimeout(_toastTimer); _toastTimer = null }
    set({ toast: null })
  },

  setOnline: (online) => set((st) => ({
    isOnline: online,
    resyncTick: online && !st.isOnline ? st.resyncTick + 1 : st.resyncTick,
  })),

  setDatabases: (databases) => set({ databases }),
  // Скидання даних акаунта на виході. `setUser(null)` лишав у памʼяті бази,
  // членства, сповіщення й лічильник ПОПЕРЕДНЬОГО користувача: бейдж показував
  // його непрочитані, а `loadDatabases` пропускав скелетон (`databases.length
  // > 0`) і на мить малював наступному акаунту чужі бази. Снапшот-кеш ключований
  // по користувачу і тому був чистий — а стор у памʼяті ні.
  resetUserData: () => set({
    databases: [], memberDbIds: [], notifications: [], unreadCount: 0, lastDbId: null,
  }),

  setNotifications: (notifications) => {
    const unreadCount = notifications.filter((n) => !n.is_read).length
    set({ notifications, unreadCount })
  },

  markAllRead: () => {
    const { notifications } = get()
    set({
      notifications: notifications.map((n) => ({ ...n, is_read: true })),
      unreadCount: 0,
    })
  },
}))

/**
 * Підписка лише на ПЕРЕЛІЧЕНІ поля стору: `const { user, navigate } =
 * useAppSlice('user', 'navigate')`.
 *
 * Голий `useAppStore()` підписує компонент на ВЕСЬ стор, тож кожен тост,
 * кожна зміна `isOnline` чи лічильника непрочитаних перемальовувала поточний
 * екран разом з усіма його хуками — заміряно на списку з 200 обʼєктів. Порівняння
 * поверхневе (`useShallow`): дії стору стабільні, тож компонент реагує лише на
 * зміну даних, які справді читає. Гард — `store-subscriptions.test.ts`.
 */
export function useAppSlice<K extends keyof AppState>(...keys: K[]): Pick<AppState, K> {
  return useAppStore(useShallow((s: AppState) => {
    const out = {} as Pick<AppState, K>
    for (const k of keys) out[k] = s[k]
    return out
  }))
}
