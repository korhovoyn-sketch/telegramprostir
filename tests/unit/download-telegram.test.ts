import { afterEach, describe, expect, it, vi } from 'vitest'
import { downloadViaTelegram } from '@/lib/telegram'

// Матриця клієнтів: кнопка «Завантажити» мусить щось зробити на КОЖНОМУ.
// Галерея вмикала `downloadFile` уже з 7.10, а метод є лише з Bot API 8.0 —
// на 7.10–7.x `downloadFile?.()` мовчки не робив нічого.

type Tg = Record<string, unknown>
function setTg(tg: Tg | undefined) {
  ;(window as unknown as { Telegram?: { WebApp?: Tg } }).Telegram = tg ? { WebApp: tg } : undefined
}
const ver = (v: number) => (x: string) => parseFloat(x) <= v

afterEach(() => { setTg(undefined); vi.restoreAllMocks() })

describe('downloadViaTelegram', () => {
  it('8.0 з downloadFile → нативне завантаження з імʼям файлу, openLink не чіпає', () => {
    const downloadFile = vi.fn(); const openLink = vi.fn()
    setTg({ isVersionAtLeast: ver(8.0), downloadFile, openLink })
    downloadViaTelegram('https://x/a.pdf', 'Договір.pdf')
    expect(downloadFile).toHaveBeenCalledWith({ url: 'https://x/a.pdf', file_name: 'Договір.pdf' }, expect.any(Function))
    expect(openLink).not.toHaveBeenCalled()
  })

  it('7.10 без downloadFile → openLink (раніше — тиша)', () => {
    const openLink = vi.fn()
    setTg({ isVersionAtLeast: ver(7.10), openLink })
    downloadViaTelegram('https://x/p.jpg', 'p.jpg')
    expect(openLink).toHaveBeenCalledWith('https://x/p.jpg')
  })

  it('метод є, а версія < 8.0 (стаб/поліфіл) → не довіряємо, openLink', () => {
    const downloadFile = vi.fn(); const openLink = vi.fn()
    setTg({ isVersionAtLeast: ver(7.10), downloadFile, openLink })
    downloadViaTelegram('u', 'n')
    expect(downloadFile).not.toHaveBeenCalled()
    expect(openLink).toHaveBeenCalledWith('u')
  })

  it('користувач відхилив нативне завантаження → доганяє openLink', () => {
    const openLink = vi.fn()
    setTg({ isVersionAtLeast: ver(8.0), downloadFile: (_p: unknown, cb: (ok: boolean) => void) => cb(false), openLink })
    downloadViaTelegram('u', 'n')
    expect(openLink).toHaveBeenCalledWith('u')
  })

  it('downloadFile кидає → openLink, без винятку назовні', () => {
    const openLink = vi.fn()
    setTg({ isVersionAtLeast: ver(8.0), downloadFile: () => { throw new Error('WebAppMethodUnsupported') }, openLink })
    expect(() => downloadViaTelegram('u', 'n')).not.toThrow()
    expect(openLink).toHaveBeenCalledWith('u')
  })

  it('поза Telegram → нова вкладка з noopener', () => {
    setTg(undefined)
    const open = vi.spyOn(window, 'open').mockReturnValue(null)
    downloadViaTelegram('u', 'n')
    expect(open).toHaveBeenCalledWith('u', '_blank', 'noopener')
  })
})
