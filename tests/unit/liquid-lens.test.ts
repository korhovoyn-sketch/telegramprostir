import { describe, expect, it } from 'vitest'
import { lensSupported, parseRecipe } from '@/lib/liquidLens'

describe('liquidLens', () => {
  it('вмикається лише в Chromium, не у WebKit (Telegram iOS/macOS) і не в Chrome на iOS', () => {
    expect(lensSupported('Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36')).toBe(true)
    expect(lensSupported('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36')).toBe(true)
    expect(lensSupported('Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148')).toBe(false)
    expect(lensSupported('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15')).toBe(false)
    expect(lensSupported('Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0 Mobile/15E148 Safari/604.1')).toBe(false)
  })

  // Лінза мусить відтворити CSS-рецепт кнопки: інакше зміниться контраст
  // підпису первинної дії, який стоїть на межі AA.
  it('переносить blur/saturate/brightness з computed backdrop-filter', () => {
    expect(parseRecipe('blur(22px) saturate(2) brightness(0.52)')).toEqual({ blur: 22, saturate: 2, brightness: 0.52 })
    expect(parseRecipe('blur(22px) saturate(200%) brightness(52%)')).toEqual({ blur: 22, saturate: 2, brightness: 0.52 })
    expect(parseRecipe('none')).toEqual({ blur: 1.5, saturate: 1.6, brightness: 1 })
  })
})
