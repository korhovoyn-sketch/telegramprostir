import type { Page } from '@playwright/test'

/**
 * ЧИ ВМІЩАЄТЬСЯ КОЖЕН КОНТРОЛ — кнопка, поле, сегмент, перемикач, посилання.
 *
 * Перевірка переповнення КОНТЕЙНЕРІВ (`devices.spec`) сліпа рівно до того, що
 * бачить людина, коли «кнопка не влазить»: контейнер з `overflow:hidden` сам
 * клiпає вміст, тож його `scrollWidth` росте, але це вважається легальним, а
 * сегмент з ellipsis ріже підпис і лишається «в межах». Тут дивимось на сам
 * контрол:
 *  1. за краєм екрана (крім тих, що лежать у горизонтальному скролері — це
 *     «ще не доскролено»);
 *  2. частково обрізаний предком з `overflow ≠ visible` — по горизонталі
 *     будь-як, по вертикалі лише ЧАСТКОВО (цілком схований — це згорнутий
 *     акордеон, а не дефект);
 *  3. текст усередині обрізаний (ellipsis) або вилазить за контрол;
 *  4. у поля обрізаний плейсхолдер або підпис рядка.
 * Перевіряється верхній відкритий шит, якщо він є, інакше екран без шитів.
 */
export async function controlFit(page: Page): Promise<{ checked: number; problems: string[] }> {
  return page.evaluate(() => {
    const SEL = 'button, a[href], input:not([type=hidden]):not([type=file]):not([type=checkbox]):not([type=radio]), textarea, select, '
      + '[role=button], [role=radio], [role=tab], [role=switch], [role=checkbox]'
    const vw = window.innerWidth
    const problems: string[] = []
    const flowWidth = (box: Element) => {
      // Ширина ВМІСТУ в потоці. Декорація з position:absolute (відблиск, що
      // оббігає контур `.fb-line`) лейаут підпису не штовхає, але Range по
      // selectNodeContents рахує її бокс — і гард «бачив» вилазіння, якого немає.
      let l = Infinity, r = -Infinity
      for (const n of Array.from(box.childNodes)) {
        if (n instanceof Element && /^(absolute|fixed)$/.test(getComputedStyle(n).position)) continue
        const rg = document.createRange()
        rg.selectNode(n)
        const b = rg.getBoundingClientRect()
        if (!b.width && !b.height) continue
        l = Math.min(l, b.left); r = Math.max(r, b.right)
      }
      return r > l ? r - l : 0
    }
    const shown = (el: Element) => {
      const r = el.getBoundingClientRect()
      if (r.width < 2 || r.height < 2) return false
      for (let p: Element | null = el; p; p = p.parentElement) {
        const cs = getComputedStyle(p)
        if (cs.display === 'none' || cs.visibility === 'hidden' || parseFloat(cs.opacity) < 0.05) return false
      }
      return true
    }
    const sheets = [...document.querySelectorAll('.modal:not(.closing), .sheet, [role=dialog]')].filter(shown)
    const scope: Element = sheets.length ? sheets[sheets.length - 1] : document.body
    if (document.documentElement.scrollWidth > vw + 1) problems.push(`сторінка ширша за екран: ${document.documentElement.scrollWidth}px`)
    const ctx = document.createElement('canvas').getContext('2d')!
    let checked = 0
    for (const el of [...scope.querySelectorAll<HTMLElement>(SEL)]) {
      if (scope === document.body && el.closest('.modal, .sheet, [role=dialog]')) continue
      if (!shown(el)) continue
      checked++
      const r = el.getBoundingClientRect()
      const cs = getComputedStyle(el)
      const label = (el.getAttribute('aria-label') || (el.textContent ?? '').trim() || (el as HTMLInputElement).placeholder || el.tagName)
        .replace(/\s+/g, ' ').slice(0, 32)
      const id = `${el.tagName.toLowerCase()}${el.className && typeof el.className === 'string' ? '.' + el.className.trim().split(/\s+/)[0] : ''} «${label}»`

      let scroller: Element | null = null
      for (let p = el.parentElement; p; p = p.parentElement) {
        const pcs = getComputedStyle(p)
        if ((pcs.overflowX === 'auto' || pcs.overflowX === 'scroll') && p.scrollWidth > p.clientWidth + 1) { scroller = p; break }
      }
      if (!scroller) {
        if (r.left < -0.5 || r.right > vw + 0.5) problems.push(`${id}: за краєм екрана (${Math.round(r.left)}…${Math.round(r.right)} при ${vw})`)
        for (let p = el.parentElement; p && p !== document.body; p = p.parentElement) {
          const pcs = getComputedStyle(p)
          if (pcs.overflowX === 'visible') continue
          const pr = p.getBoundingClientRect()
          const L = pr.left + parseFloat(pcs.borderLeftWidth), R = pr.right - parseFloat(pcs.borderRightWidth)
          if (r.left < L - 1 || r.right > R + 1) {
            problems.push(`${id}: обрізано контейнером .${(p.className || p.tagName).toString().trim().split(/\s+/)[0]} по горизонталі (${Math.round(r.left)}…${Math.round(r.right)} у ${Math.round(L)}…${Math.round(R)})`)
            break
          }
        }
      }
      for (let p = el.parentElement; p && p !== document.body; p = p.parentElement) {
        const pcs = getComputedStyle(p)
        // Нижче згину прокручуваного екрана — «ще не прогорнуто», не дефект.
        if (pcs.overflowY === 'auto' || pcs.overflowY === 'scroll') break
        if (pcs.overflowY !== 'hidden' && pcs.overflowY !== 'clip') continue
        const pr = p.getBoundingClientRect()
        if (pr.height < 2) break
        const inside = r.bottom > pr.top + 1 && r.top < pr.bottom - 1
        const partial = r.top < pr.top - 1 || r.bottom > pr.bottom + 1
        if (inside && partial) {
          problems.push(`${id}: обрізано контейнером .${(p.className || p.tagName).toString().trim().split(/\s+/)[0]} по вертикалі (${Math.round(r.top)}…${Math.round(r.bottom)} у ${Math.round(pr.top)}…${Math.round(pr.bottom)})`)
          break
        }
      }

      const isField = el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT'
      if (!isField) {
        for (const t of [el, ...el.querySelectorAll<HTMLElement>('*')]) {
          if (t instanceof SVGElement) continue
          const tcs = getComputedStyle(t)
          if (tcs.overflowX === 'visible' || tcs.overflowX === 'auto' || tcs.overflowX === 'scroll') continue
          const text = (t.textContent ?? '').trim()
          if (!text) continue
          if (t.scrollWidth > t.clientWidth + 1) {
            problems.push(`${id}: текст обрізано «${text.slice(0, 30)}» (${t.scrollWidth} > ${t.clientWidth})`)
            break
          }
        }
        if (cs.overflowX === 'visible' && (el.textContent ?? '').trim()) {
          const tr = { width: flowWidth(el) }
          const k = el.offsetWidth ? r.width / el.offsetWidth : 1
          const inner = (el.clientWidth - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight)) * k
          if (tr.width > inner + 1 && el.clientWidth > 0) problems.push(`${id}: текст вилазить за контрол (${Math.round(tr.width)} > ${Math.round(inner)})`)
        }
      } else {
        const inp = el as HTMLInputElement
        const inner = el.offsetWidth - parseFloat(cs.borderLeftWidth) - parseFloat(cs.borderRightWidth)
          - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight)
        if (el.tagName === 'INPUT' && inp.type !== 'date' && inp.placeholder && !inp.value) {
          ctx.font = `${cs.fontStyle} ${cs.fontWeight} ${cs.fontSize} ${cs.fontFamily}`
          const w = ctx.measureText(inp.placeholder).width
          if (w > inner + 1) problems.push(`${id}: плейсхолдер обрізано (${Math.round(w)} > ${Math.round(inner)})`)
        }
        if (parseFloat(cs.fontSize) < 16) problems.push(`${id}: шрифт ${cs.fontSize}`)
        const row = el.closest('.fr, .fld, label')
        if (row) {
          row.querySelectorAll<HTMLElement>('*').forEach((c) => {
            if (c === el || c.contains(el) || c.closest('input, textarea, select, button')) return
            const text = (c.textContent ?? '').trim()
            if (!text || c.children.length > 2) return
            const ccs = getComputedStyle(c)
            if (ccs.overflowX === 'visible') return
            if (c.scrollWidth > c.clientWidth + 1) problems.push(`${id}: підпис поля обрізано «${text.slice(0, 30)}» (${c.scrollWidth} > ${c.clientWidth})`)
          })
        }
      }
    }
    return { checked, problems: [...new Set(problems)] }
  })
}
