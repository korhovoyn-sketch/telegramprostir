import { afterEach, describe, expect, it, vi } from 'vitest'
import { focusOnMount, focusQuietly } from '@/lib/viewport'

/** Фокус поля — одна функція на тап, рядок і відкриття форми (`lib/viewport.ts`). */
function field(tag: 'input' | 'textarea' = 'input') {
  const el = document.createElement(tag)
  document.body.appendChild(el)
  return el
}

afterEach(() => { document.body.innerHTML = ''; vi.unstubAllGlobals() })

describe('focusQuietly', () => {
  it('фокусує без нативної прокрутки — інакше WebKit зсуває весь екран на зміні клавіатури', () => {
    const el = field()
    const focus = vi.spyOn(el, 'focus')
    focusQuietly(el)
    expect(focus).toHaveBeenCalledWith({ preventScroll: true })
    expect(document.activeElement).toBe(el)
  })

  it('підпис «Готово» стоїть уже в мить фокуса, а не після', () => {
    const el = field() as HTMLInputElement
    let hint = 'не питали'
    el.addEventListener('focus', () => { hint = el.enterKeyHint })
    focusQuietly(el)
    expect(hint).toBe('done')
  })

  it('власний підпис поля не чіпає, а в багаторядковому клавіша вводу — новий рядок', () => {
    const search = field() as HTMLInputElement
    search.enterKeyHint = 'search'
    focusQuietly(search)
    expect(search.enterKeyHint).toBe('search')
    const text = field('textarea')
    focusQuietly(text)
    expect(text.getAttribute('enterkeyhint')).toBeNull()
  })

  it('у Telegram Web (iframe) поле показує сам браузер: про клавіатуру там не скаже ніхто', () => {
    vi.stubGlobal('parent', {})
    const el = field()
    const focus = vi.spyOn(el, 'focus')
    focusQuietly(el)
    expect(focus).toHaveBeenCalledWith({ preventScroll: false })
  })

  it('focusOnMount — той самий фокус; розмонтування (null) не падає', () => {
    const el = field()
    const focus = vi.spyOn(el, 'focus')
    focusOnMount(el)
    expect(focus).toHaveBeenCalledWith({ preventScroll: true })
    expect(() => focusOnMount(null)).not.toThrow()
  })
})
