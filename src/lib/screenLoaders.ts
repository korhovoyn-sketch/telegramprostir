import type { ComponentType } from 'react'

/**
 * Завантажувачі лінивих екранів, які підвантажуються НАПЕРЕД (`lib/prefetch.ts`).
 *
 * Два правила, кожне заміряне `perceived-speed.spec.ts`:
 *  1. Один `import()` на екран — і в `page.tsx`, і в підвантаженні. Два окремі виклики webpack кладе в
 *     РІЗНІ чанки з тим самим модулем: «Здати в оренду» з екрана обʼєкта летів як 3573, а перехід
 *     просив 5954 — підвантажене не використовувалось, заглушка стояла 0.5 с.
 *  2. Підвантажений екран рендериться НАПРЯМУ, повз лінивий компонент (`page.tsx`). Лінивий
 *     призупиняється на першому рендері навіть із готовим кодом, а показану заглушку Suspense React
 *     тримає щонайменше 300 мс — тобто кадр порожнечі лишався й без мережі.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Screen = ComponentType<any>
const ready = new Map<string, Screen>()

function screenLoader(key: string, imp: () => Promise<{ default: Screen }>) {
  const load = () => imp().then((m) => { ready.set(key, m.default); return m })
  return Object.assign(load, { key })
}

export type ScreenLoader = ReturnType<typeof screenLoader>

/** Код екрана вже є — його можна рендерити без лінивої обгортки (і без заглушки). */
export function readyScreen(key: string): Screen | undefined { return ready.get(key) }

export const loadPropertyDetail = screenLoader('property-detail', () => import('@/screens/PropertyDetailScreen'))
export const loadPropertyForm = screenLoader('property-form', () => import('@/screens/PropertyFormScreen'))
export const loadRentProperty = screenLoader('rent-property', () => import('@/screens/RentPropertyScreen'))
export const loadPaymentCalendar = screenLoader('payment-calendar', () => import('@/screens/PaymentCalendarScreen'))
export const loadPhotoUpload = screenLoader('photo-upload', () => import('@/screens/PhotoUploadScreen'))
