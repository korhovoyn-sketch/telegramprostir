import { afterEach, describe, expect, it, vi } from 'vitest'
import { copyLink } from '@/lib/share'

// Три шляхи копіювання, і кожен мусить ЧЕСНО звітувати: тост «скопійовано»
// гілкується на цьому булевому (ShareSheet, AccessList, CreateInviteScreen).
// Вебвʼю Telegram буває без navigator.clipboard або з тим, що кидає на writeText.

const nav = navigator as unknown as { clipboard?: { writeText: (s: string) => Promise<void> } }
const doc = document as unknown as { execCommand: (c: string) => boolean }
const original = nav.clipboard

afterEach(() => {
  Object.defineProperty(navigator, 'clipboard', { value: original, configurable: true })
  vi.restoreAllMocks()
})

function setClipboard(v: unknown) {
  Object.defineProperty(navigator, 'clipboard', { value: v, configurable: true })
}

describe('copyLink', () => {
  it('сучасний шлях: пише в clipboard і повертає true, легасі не чіпає', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    setClipboard({ writeText })
    doc.execCommand = vi.fn(() => true)
    await expect(copyLink('https://t.me/x')).resolves.toBe(true)
    expect(writeText).toHaveBeenCalledWith('https://t.me/x')
    expect(doc.execCommand).not.toHaveBeenCalled()
  })

  it('clipboard відмовив (немає дозволу) → легасі-шлях, і саме ЙОГО результат', async () => {
    setClipboard({ writeText: vi.fn().mockRejectedValue(new Error('NotAllowedError')) })
    doc.execCommand = vi.fn(() => true)
    await expect(copyLink('a')).resolves.toBe(true)
    expect(doc.execCommand).toHaveBeenCalledWith('copy')
  })

  it('немає clipboard, execCommand повертає false → false (тост помилки, а не «скопійовано»)', async () => {
    setClipboard(undefined)
    doc.execCommand = vi.fn(() => false)
    await expect(copyLink('a')).resolves.toBe(false)
  })

  it('execCommand кидає → false, а не виняток назовні, і textarea НЕ лишається в DOM', async () => {
    setClipboard(undefined)
    doc.execCommand = vi.fn(() => { throw new Error('nope') })
    const before = document.querySelectorAll('textarea').length
    await expect(copyLink('a')).resolves.toBe(false)
    expect(document.querySelectorAll('textarea').length).toBe(before)
  })

  it('легасі-шлях не лишає в DOM сміттєвого textarea і копіює саме переданий текст', async () => {
    setClipboard(undefined)
    let copied = ''
    doc.execCommand = vi.fn(() => {
      const ta = document.querySelector('textarea')
      copied = ta?.value ?? ''
      return true
    })
    const before = document.querySelectorAll('textarea').length
    await copyLink('https://t.me/bot/app?startapp=db_x')
    expect(copied).toBe('https://t.me/bot/app?startapp=db_x')
    expect(document.querySelectorAll('textarea').length).toBe(before)
  })
})
