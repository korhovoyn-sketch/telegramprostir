import type { Viewport } from 'next'

/**
 * Сторінки, які відкривають у звичайному браузері, а не в Telegram: оголошення `/v` і правові документи.
 * Масштаб там мусить працювати — фото й дрібний текст збільшують пальцями, а застосунок його вимикає
 * (`app/layout.tsx`). Значення повні, бо Next зливає їх із кореневими по одному.
 */
export const publicViewport: Viewport = { maximumScale: 5, userScalable: true, viewportFit: 'auto' }
