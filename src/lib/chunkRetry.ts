import { isChunkLoadError } from '@/lib/errorReporting'

/**
 * Ледачий екран, відкритий БЕЗ МЕРЕЖІ, не дістане свій чанк. Доти це падало в
 * ErrorBoundary як «застарілий чанк після деплою», і той перезавантажував
 * сторінку — а без мережі перезавантаження відкриває сторінку помилки браузера
 * замість застосунку: усе, що людина бачила й вводила, зникало, і вийти з
 * цього можна було лише перезапуском Mini App.
 *
 * Тому без мережі завантаження ЧЕКАЄ на `online` і пробує знову: поки звʼязку
 * немає, стоїть звичайна заглушка екрана з офлайн-плашкою, Назад працює. Повтор
 * — той самий `import()`: вебпак скидає невдалий чанк і вставляє скрипт заново.
 * Помилку з мережею ПРОПУСКАЄМО далі — то справжній застарілий білд, і його
 * лікує перезапуск у ErrorBoundary. Гард — `offline-lazy.spec.ts`.
 */
export function whenOnline<T>(load: () => Promise<T>): Promise<T> {
  return load().catch((err: unknown) => {
    if (!isChunkLoadError(err) || typeof window === 'undefined' || navigator.onLine !== false) throw err
    return new Promise<T>((resolve, reject) => {
      window.addEventListener('online', () => { whenOnline(load).then(resolve, reject) }, { once: true })
    })
  })
}
