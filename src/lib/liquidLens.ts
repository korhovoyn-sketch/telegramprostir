// Liquid Glass: заломлення фону по краю кнопок.
//
// Справжнє лінзування у вебі — SVG-фільтр із картою зсуву в
// `backdrop-filter: url(#…)`. WebKit (Telegram на iPhone і macOS) такого
// фільтра не застосовує (WebKit #245510, відкрито з 2022), тож там кнопки
// лишаються на CSS-рецепті без лінзи. Вмикаємо ЛИШЕ в Chromium — Android і
// Telegram Desktop/Web на Windows/Linux. Перевірити це через `CSS.supports`
// неможливо: WebKit синтаксис приймає, а фільтр мовчки ігнорує.
//
// Фільтр відтворює той самий CSS-рецепт, що стояв на елементі (blur,
// saturate, brightness), і лише додає зсув біля краю. Інакше лінза змінила б
// контраст підпису — а він на первинній кнопці стоїть на межі AA.

// Контурна плаваюча дія (`.fb-line`) — без заливки й без скла взагалі (рішення
// власника): лінза повернула б їй backdrop, який там свідомо знято.
const LENS_SELECTOR = '.fbtn:not(.fb-line),.mbtn,.btn-glass:not(.fb-line)'
const NS = 'http://www.w3.org/2000/svg'

interface Recipe { blur: number; saturate: number; brightness: number }

export function lensSupported(ua: string): boolean {
  return /\bChrome\/\d/.test(ua) && !/\b(CriOS|FxiOS|EdgiOS)\b/.test(ua)
}

export function parseRecipe(backdrop: string): Recipe {
  const num = (re: RegExp, d: number) => {
    const m = backdrop.match(re)
    if (!m) return d
    const v = parseFloat(m[1])
    return m[2] === '%' ? v / 100 : v
  }
  return {
    blur: num(/blur\(([\d.]+)(px)\)/, 1.5),
    saturate: num(/saturate\(([\d.]+)(%?)\)/, 1.6),
    brightness: num(/brightness\(([\d.]+)(%?)\)/, 1),
  }
}

// R/G — напрямок вибірки (128 = нуль). Сила зростає квадратично до краю:
// беремо піксель ближче до центру, тож край «збільшує» фон, як товсте скло.
function lensMap(w: number, h: number, r: number, bezel: number): string {
  const c = document.createElement('canvas')
  c.width = w
  c.height = h
  const ctx = c.getContext('2d')
  if (!ctx) return ''
  const im = ctx.createImageData(w, h)
  for (let j = 0; j < h; j++) {
    for (let i = 0; i < w; i++) {
      const px = i + 0.5 - w / 2
      const py = j + 0.5 - h / 2
      const qx = Math.abs(px) - (w / 2 - r)
      const qy = Math.abs(py) - (h / 2 - r)
      const ox = Math.max(qx, 0)
      const oy = Math.max(qy, 0)
      const d = -(Math.hypot(ox, oy) + Math.min(Math.max(qx, qy), 0) - r)
      let dx = 0
      let dy = 0
      if (d >= 0 && d < bezel) {
        let nx: number
        let ny: number
        if (qx > 0 && qy > 0) {
          const l = Math.hypot(ox, oy) || 1
          nx = (ox / l) * Math.sign(px)
          ny = (oy / l) * Math.sign(py)
        } else if (qx > qy) { nx = Math.sign(px); ny = 0 } else { nx = 0; ny = Math.sign(py) }
        const t = 1 - d / bezel
        dx = -nx * t * t
        dy = -ny * t * t
      }
      const k = (j * w + i) * 4
      im.data[k] = 128 + dx * 127
      im.data[k + 1] = 128 + dy * 127
      im.data[k + 2] = 128
      im.data[k + 3] = 255
    }
  }
  ctx.putImageData(im, 0, 0)
  return c.toDataURL()
}

export function installLiquidLens(root: Document = document): () => void {
  if (typeof window === 'undefined' || !lensSupported(navigator.userAgent)) return () => {}

  const svg = root.createElementNS(NS, 'svg')
  svg.setAttribute('width', '0')
  svg.setAttribute('height', '0')
  svg.setAttribute('aria-hidden', 'true')
  svg.style.position = 'absolute'
  const defs = root.createElementNS(NS, 'defs')
  svg.appendChild(defs)
  root.body.appendChild(svg)

  const made = new Map<string, string>()
  const recipes = new WeakMap<Element, Recipe>()

  const apply = (el: HTMLElement) => {
    if (!recipes.has(el)) recipes.set(el, parseRecipe(getComputedStyle(el).backdropFilter || ''))
    const w = Math.round(el.offsetWidth)
    const h = Math.round(el.offsetHeight)
    if (w < 8 || h < 8) return
    const rec = recipes.get(el) as Recipe
    const r = Math.min(parseFloat(getComputedStyle(el).borderTopLeftRadius) || 0, h / 2, w / 2)
    const bezel = Math.min(16, h / 2.5)
    const key = `${w}x${h}r${r}b${rec.blur}s${rec.saturate}l${rec.brightness}`
    let id = made.get(key)
    if (!id) {
      id = `lens-${made.size}`
      const f = root.createElementNS(NS, 'filter')
      for (const [k, v] of Object.entries({
        id, x: '0', y: '0', width: String(w), height: String(h),
        filterUnits: 'userSpaceOnUse', primitiveUnits: 'userSpaceOnUse',
        'color-interpolation-filters': 'sRGB',
      })) f.setAttribute(k, v)
      const b = rec.brightness
      f.innerHTML =
        `<feGaussianBlur in="SourceGraphic" stdDeviation="${rec.blur}" edgeMode="duplicate" result="b"/>` +
        `<feImage href="${lensMap(w, h, r, bezel)}" x="0" y="0" width="${w}" height="${h}" result="m"/>` +
        `<feDisplacementMap in="b" in2="m" scale="${Math.round(bezel * 2)}" xChannelSelector="R" yChannelSelector="G" result="d"/>` +
        `<feColorMatrix in="d" type="saturate" values="${rec.saturate}" result="s"/>` +
        `<feComponentTransfer in="s"><feFuncR type="linear" slope="${b}"/><feFuncG type="linear" slope="${b}"/><feFuncB type="linear" slope="${b}"/></feComponentTransfer>`
      defs.appendChild(f)
      made.set(key, id)
    }
    const value = `url(#${id})`
    if (el.style.backdropFilter !== value) {
      el.style.backdropFilter = value
      el.dataset.lens = id
    }
  }

  const ro = new ResizeObserver((entries) => { for (const e of entries) apply(e.target as HTMLElement) })
  // Сильний Set, а не WeakSet: ResizeObserver і так тримає ціль, тож без явного
  // unobserve відʼєднані після навігації кнопки жили б, доки живе застосунок.
  const watched = new Set<HTMLElement>()
  const scan = () => {
    for (const el of watched) {
      if (!el.isConnected) { ro.unobserve(el); watched.delete(el) }
    }
    root.querySelectorAll<HTMLElement>(LENS_SELECTOR).forEach((el) => {
      if (watched.has(el)) return
      watched.add(el)
      ro.observe(el)
    })
  }
  scan()
  // Один прохід на кадр: вікно списку додає десятки вузлів за раз, і
  // querySelectorAll по всьому документу на кожну мутацію був би зайвою роботою.
  let queued = 0
  const mo = new MutationObserver(() => {
    if (queued) return
    queued = requestAnimationFrame(() => { queued = 0; scan() })
  })
  mo.observe(root.body, { childList: true, subtree: true })

  return () => {
    if (queued) cancelAnimationFrame(queued)
    mo.disconnect()
    ro.disconnect()
    svg.remove()
  }
}
