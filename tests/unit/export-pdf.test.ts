import { describe, it, expect, afterEach, beforeAll, vi } from 'vitest'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { jsPDF, GState } from 'jspdf'
import { applyPlugin } from 'jspdf-autotable'
import { renderPdf, registerFonts, generatePDF, type PdfOptions } from '@/lib/export/pdf'
import { TEMPLATES } from '@/lib/export/theme'
import type { LoadedPhoto } from '@/lib/export/photos'
import { loadLang, locale } from '@/lib/i18n'
import type { Property } from '@/types'
import { makeDb, makeProp, makeProps } from './helpers/exportFixtures'

/**
 * PDF на СПРАВЖНЬОМУ jsPDF, але без браузера й мережі: `renderPdf` приймає
 * готовий `doc` і готові фото. Раніше увесь генератор жив усередині одного
 * обробника кліку в екрані — перевірити його можна було лише відкривши файл
 * очима.
 *
 * «Що надруковано» читається з викликів `doc.text` — шпигун ставиться ДО
 * малювання. (Готовий PDF текст віддає теж: Roboto вбудовано з таблицею
 * ToUnicode, `pdftotext` видобуває кирилицю, «лапки», ʼ і м² без втрат — але
 * poppler є не на кожному раннері, а шпигун працює всюди.)
 */

applyPlugin(jsPDF)

const FONT = (name: string) => {
  const b = readFileSync(resolve(process.cwd(), 'public/fonts', name))
  return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer
}
let REG: ArrayBuffer
let BOLD: ArrayBuffer
beforeAll(() => { REG = FONT('Roboto-Regular.ttf'); BOLD = FONT('Roboto-Bold.ttf') })

afterEach(async () => { await loadLang('uk') })

const baseOpts = (over: Partial<PdfOptions> = {}): PdfOptions => ({
  db: makeDb(), properties: makeProps(), template: 'classic', onlyFree: false,
  showContacts: false, ownerName: 'Микола К.', ownerPhone: '+380670000000', ownerEmail: 'owner@example.com',
  cur: '$',
  ...over,
})

interface Rendered { texts: string[]; fonts: string[]; pages: number; images: unknown[][]; doc: jsPDF }

function render(o: PdfOptions, shots: LoadedPhoto[][] = []): Rendered {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' })
  registerFonts(doc, REG, BOLD)
  const texts: string[] = []
  const fonts: string[] = []
  const realText = doc.text.bind(doc)
  vi.spyOn(doc, 'text').mockImplementation(((t: unknown, ...rest: unknown[]) => {
    for (const s of Array.isArray(t) ? t : [t]) { texts.push(String(s)); fonts.push(doc.getFont().fontName) }
    return (realText as (...a: unknown[]) => unknown)(t, ...rest)
  }) as typeof doc.text)
  // addImage не валідуємо: фікстура — не справжній JPEG, а нас цікавить, ЩО і
  // скільки разів воно малюється.
  const images: unknown[][] = []
  vi.spyOn(doc, 'addImage').mockImplementation(((...a: unknown[]) => { images.push(a); return doc }) as unknown as typeof doc.addImage)
  renderPdf(doc, GState, o, shots)
  return { texts, fonts, pages: doc.getNumberOfPages(), images, doc }
}

const printed = (r: Rendered) => r.texts.join('\n')
const money = (cur: string, n: number) => `${cur}${n.toLocaleString(locale())}`

describe('PDF: структура документа', () => {
  it('сторінка зведення + по сторінці на кожен обʼєкт', () => {
    const r = render(baseOpts())
    expect(r.pages).toBe(1 + makeProps().length)
  })

  it('кожен із шаблонів рендериться без винятків і дає ту саму кількість сторінок', () => {
    const ids = TEMPLATES().map((t) => t.id)
    // Антивакуум: інакше цикл по порожньому списку «перевіряє всі шаблони».
    expect(ids.length).toBeGreaterThanOrEqual(3)
    for (const id of ids) {
      expect(render(baseOpts({ template: id })).pages, id).toBe(4)
    }
  })

  it('невідомий шаблон не валить документ — береться шаблон за замовчуванням', () => {
    expect(render(baseOpts({ template: 'не-існує' })).pages).toBe(4)
  })

  it('нумерація «i / N» стоїть на кожній сторінці, і N — справжня кількість', () => {
    const r = render(baseOpts())
    for (let i = 1; i <= r.pages; i++) expect(r.texts, `${i}/${r.pages}`).toContain(`${i} / ${r.pages}`)
  })

  it('порожня база дає одну сторінку, а не падіння', () => {
    const r = render(baseOpts({ properties: [] }))
    expect(r.pages).toBe(1)
  })

  it('«лише вільні»: у документі лише вільний обʼєкт, решта не потрапляє ні в таблицю, ні на сторінки', () => {
    const r = render(baseOpts({ onlyFree: true }))
    expect(r.pages).toBe(2)
    const text = printed(r)
    expect(text).toContain('Приміщення 2')
    expect(text).not.toContain('Офіс 101, 5 поверх')
    expect(text).not.toContain('Склад 3')
    // «Обʼєкт 1 з 1», а не «1 з 3»: лічильник рахує те, що вивантажується.
    expect(r.texts).toContain('Обʼєкт 1 з 1')
  })

  it('усі назви обʼєктів зведення потрапляють у документ', () => {
    const text = printed(render(baseOpts()))
    for (const p of makeProps()) expect(text, p.name).toContain(p.name)
  })
})

describe('PDF: сторінка обʼєкта', () => {
  it('орендар, договір, адреса, послуги й опис друкуються', () => {
    const r = render(baseOpts({ properties: [makeProps()[0]] }))
    const text = printed(r)
    expect(text).toContain('ТОВ «Ромашка»')
    expect(text).toContain('01.01.2025 – 30.06.2026')
    expect(text).toContain('вул. Хрещатик, 1, 5 поверх')
    expect(text).toContain('Електропостачання')
    expect(text).toContain('Водопостачання')
    expect(text).toContain('Світлий кутовий офіс')
    // 3 місця паркінгу — секція паркінгу показує кількість.
    expect(r.texts).toContain('3')
  })

  it('статус друкується підписом, а не службовим значенням', () => {
    const text = printed(render(baseOpts()))
    expect(text).toContain('Зайнято')
    expect(text).toContain('Вільно')
    expect(text).not.toMatch(/\b(free|occupied|for_sale)\b/)
  })

  it('орендодавець: свій перекриває базовий, інакше береться базовий', () => {
    const props = [makeProp(1, { name: 'А', landlord_name: 'ТОВ Власний' }), makeProp(2, { name: 'Б' })]
    const text = printed(render(baseOpts({ db: makeDb({ landlord_name: 'ФОП Базовий' }), properties: props })))
    expect(text).toContain('ТОВ Власний')
    expect(text).toContain('ФОП Базовий')
    // і в шапці документа орендодавець бази стоїть окремим рядком
    expect(text).toContain('Орендодавець: ФОП Базовий')
  })
})

describe('PDF: гроші', () => {
  it('$/м² за базою «корисна»: сторінка показує 1 800 на місяць, а не ставку і не 2 160', () => {
    const text = printed(render(baseOpts()))
    // 100 м² × 18 = 1 800; експлуатаційні 100 × 2.5 = 250; разом 2 050.
    expect(text).toContain(money('$', 1800))
    expect(text).toContain(money('$', 250))
    expect(text).toContain(money('$', 2050))
    // 120 м² × 18 — сума за ІНШОЮ базою; її тут бути не може.
    expect(text).not.toContain(money('$', 2160))
  })

  it('плитка «Оренда» на обкладинці — сума місячної оренди всіх обʼєктів (1 800 + 25 000)', () => {
    const text = printed(render(baseOpts()))
    expect(text).toContain(money('$', 26800))
  })

  it('добова ставка в зведенні — місячний еквівалент (150 × 30), а не $150', () => {
    const p = makeProp(1, { status: 'occupied', rent_type: 'per_day', rent_rate: 150, area_total: 15 })
    const text = printed(render(baseOpts({ properties: [p] })))
    expect(text).toContain(money('$', 4500))
    // Добова ставка законно стоїть зі СВОЄЮ одиницею («$150/добу»), а будь-де
    // інде $150 означав би, що доба потрапила в місячну суму (плитку, «Разом»).
    const daily = `${money('$', 150)}/добу`
    expect(text).toContain(daily)
    expect(text.split(daily).join('')).not.toContain(money('$', 150))
  })

  it('обʼєкт на продаж: ціна є, секції «ОРЕНДА» з прочерками немає', () => {
    const sale = makeProps()[2]
    const text = printed(render(baseOpts({ properties: [sale] })))
    expect(text).toContain(money('$', 450000))
    expect(text).toContain('ПРОДАЖ')
    expect(text).not.toContain('ОРЕНДА')
  })

  it('валюта власника скрізь: ні в одному рядку документа немає чужого «$»', () => {
    const r = render(baseOpts({ cur: '₴' }))
    const text = printed(r)
    expect(text).toContain(money('₴', 1800))
    expect(text).not.toContain('$')
  })

  it('паркінг: експлуатаційні — пласка сума бази, а не ставка за м²', () => {
    const p = makeProp(1, { rent_type: 'fixed', rent_rate: 1000, area_total: 15, utilities_rate: 30, status: 'occupied' })
    const park = printed(render(baseOpts({ db: makeDb({ type: 'parking' }), properties: [p] })))
    const office = printed(render(baseOpts({ db: makeDb({ type: 'business_center' }), properties: [p] })))
    expect(park).toContain(money('$', 30))
    expect(park).not.toContain(money('$', 450))
    expect(office).toContain(money('$', 450))
  })
})

describe('PDF: що не має потрапити в документ', () => {
  it('ні NaN, ні undefined, ні null — навіть на зіпсованих даних', () => {
    // МЕЖА КОНТРАКТУ, названа свідомо: нескінченність (`Infinity`, у JS її дає
    // JSON-число `1e999`) сюди НЕ входить. Гілки з перевіркою «є значення»
    // тримаються на truthiness і відсікають NaN, але Infinity — істинне, тож
    // друкується як «Infinity»/«∞». Те саме в XLSX/CSV, де числа йдуть крізь
    // `??`. Чиста база таких рядків не містить (078 ставить CHECK-межі на ці
    // колонки), тож це окрема робота «санітизація числових виходів», а не
    // дрібна правка тут — див. розділ про експорт у CLAUDE.md.
    const bad = makeProp(7, {
      name: 'Зіпсований', status: 'occupied', rent_type: 'per_day',
      rent_rate: NaN, utilities_rate: NaN, area_total: NaN, area_useful: NaN,
      sale_price: NaN, parking_spaces: NaN, has_parking: true,
    })
    const text = printed(render(baseOpts({ properties: [...makeProps(), bad] })))
    for (const word of ['NaN', 'undefined', 'null']) expect(text, word).not.toContain(word)
  })

  it('без showContacts контакти власника не друкуються ВЗАГАЛІ', () => {
    const text = printed(render(baseOpts({ showContacts: false })))
    expect(text).not.toContain('+380670000000')
    expect(text).not.toContain('owner@example.com')
    expect(text).not.toContain('Микола К.')
    expect(text).not.toContain('Контакти власника')
  })

  it('з showContacts — на сторінці КОЖНОГО обʼєкта, але не на зведенні', () => {
    const r = render(baseOpts({ showContacts: true }))
    const lines = r.texts.filter((t) => t.includes('+380670000000'))
    expect(lines).toHaveLength(makeProps().length)
    expect(lines[0]).toContain('Микола К.')
    expect(lines[0]).toContain('owner@example.com')
  })

  it('showContacts без телефону й пошти — блоку немає, одне лише імʼя не друкується', () => {
    const text = printed(render(baseOpts({ showContacts: true, ownerPhone: '', ownerEmail: '' })))
    expect(text).not.toContain('Контакти власника')
    expect(text).not.toContain('Микола К.')
  })
})

describe('PDF: фото', () => {
  const shot = (tag: string): LoadedPhoto => ({ hero: `hero-${tag}`, thumb: `thumb-${tag}`, fmt: 'JPEG' })

  it('без фото — жодного зображення і жодної секції «ФОТО»', () => {
    const r = render(baseOpts())
    expect(r.images).toHaveLength(0)
    expect(printed(r)).not.toContain('ФОТО')
  })

  it('головне — велике, решта (до трьох) — мініатюрами, у порядку масиву', () => {
    const r = render(baseOpts({ properties: [makeProps()[0]] }), [[shot('a'), shot('b'), shot('c'), shot('d')]])
    expect(r.images.map((a) => a[0])).toEqual(['hero-a', 'thumb-b', 'thumb-c', 'thumb-d'])
    expect(printed(r)).toContain('ФОТО')
  })

  it('одне фото — лише головне, без смужки', () => {
    const r = render(baseOpts({ properties: [makeProps()[0]] }), [[shot('a')]])
    expect(r.images.map((a) => a[0])).toEqual(['hero-a'])
  })

  it('кожна сторінка бере СВОЇ фото: shots[i] належить rows[i], а не першому обʼєкту', () => {
    const r = render(baseOpts(), [[shot('one')], [shot('two')], [shot('three')]])
    expect(r.images.map((a) => a[0])).toEqual(['hero-one', 'hero-two', 'hero-three'])
  })

  it('фото кладуться до СВОГО обʼєкта: shots[i] належить rows[i]', () => {
    // Із «лише вільних» перший рядок документа — другий обʼєкт бази; фото
    // мусять іти за відфільтрованим списком, а не за вихідним.
    const r = render(baseOpts({ onlyFree: true }), [[shot('free')]])
    expect(r.images.map((a) => a[0])).toEqual(['hero-free'])
  })
})

describe('PDF: англійською', () => {
  /**
   * Дані — латиницею, тож будь-яка кирилиця в документі — це підпис, який не
   * пройшов через словник. Українське слово посеред англійського PDF власник
   * надсилає орендарю.
   */
  const latin = (): Property[] => [
    makeProp(1, {
      name: 'Office 101', floor: '5', status: 'occupied',
      area_useful: 100, area_total: 120, area_basis: 'useful', rent_rate: 18, utilities_rate: 2.5,
      has_parking: true, parking_spaces: 2, utilities: ['electricity', 'water'],
      description: 'Corner office', address: 'Main St 1', tenant_name: 'Acme Ltd',
      lease_start_date: '2025-01-01', lease_end_date: '2026-06-30',
    }),
    makeProp(2, { name: 'Unit 2', status: 'free', rent_type: 'fixed', rent_rate: 25000, area_total: 45 }),
    makeProp(3, { name: 'Warehouse 3', status: 'for_sale', sale_price: 450000, area_total: 300 }),
  ]

  it('жодної кирилиці в документі, і службові значення не просочуються', async () => {
    await loadLang('en')
    const text = printed(render(baseOpts({
      db: makeDb({ name: 'Ruby Tower', address: 'Main St 1', landlord_name: 'Acme Holdings' }),
      properties: latin(), showContacts: true, ownerName: 'John', ownerPhone: '+1 555 0100', ownerEmail: 'john@example.com',
    })))
    const cyr = text.split('\n').filter((l) => /[А-Яа-яІіЇїЄєҐґ]/.test(l))
    expect(cyr, `кирилиця в англійському PDF: ${cyr.slice(0, 5).join(' | ')}`).toEqual([])
    expect(text).not.toMatch(/\b(free|occupied|for_sale|per_m2|per_day|fixed)\b/)
  })

  it('антивакуум: той самий документ українською МАЄ кирилицю', () => {
    const text = printed(render(baseOpts({ db: makeDb({ name: 'Ruby Tower' }), properties: latin() })))
    expect(/[А-Яа-яІіЇїЄєҐґ]/.test(text)).toBe(true)
  })

  it('сума оренди форматується за локаллю інтерфейсу', async () => {
    await loadLang('en')
    const text = printed(render(baseOpts({ db: makeDb({ name: 'Ruby Tower' }), properties: latin() })))
    // en-US ділить тисячі комою — українське «1 800» з нерозривним пробілом тут було б помилкою локалі.
    expect(text).toContain('$1,800')
  })
})

describe('generatePDF: наскрізно', () => {
  const stubShare = () => {
    const shared: { file?: File } = {}
    Object.defineProperty(navigator, 'canShare', { configurable: true, value: () => true })
    Object.defineProperty(navigator, 'share', {
      configurable: true,
      value: vi.fn(async (d: { files: File[] }) => { shared.file = d.files[0] }),
    })
    return shared
  }
  const unstub = () => {
    Reflect.deleteProperty(navigator, 'share')
    Reflect.deleteProperty(navigator, 'canShare')
    vi.unstubAllGlobals()
  }

  it('тягне шрифти, збирає PDF і віддає його через shareFile', async () => {
    const shared = stubShare()
    const calls: string[] = []
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      calls.push(url)
      const buf = url.endsWith('Bold.ttf') ? BOLD : REG
      return { ok: true, arrayBuffer: async () => buf }
    }))
    try {
      // Без фото: `loadPhotos([])` не ходить у мережу, тож fetch бачить лише шрифти.
      const noPhotos = makeProps().map((p) => ({ ...p, photos: [] }))
      await generatePDF(baseOpts({ properties: noPhotos }))
      expect(calls.sort()).toEqual(['/fonts/Roboto-Bold.ttf', '/fonts/Roboto-Regular.ttf'])
      expect(shared.file).toBeDefined()
      expect(shared.file!.type).toBe('application/pdf')
      expect(shared.file!.name).toMatch(/\.pdf$/)
      const head = await new Promise<string>((res) => {
        const fr = new FileReader()
        fr.onload = () => res(String.fromCharCode(...new Uint8Array(fr.result as ArrayBuffer).slice(0, 5)))
        fr.readAsArrayBuffer(shared.file!)
      })
      expect(head).toBe('%PDF-')
    } finally { unstub() }
  })

  it('шрифт не завантажився (404) — зрозуміла помилка, а не падіння всередині jsPDF', async () => {
    // `fetch` на 404 НЕ кидає: без перевірки `ok` у VFS лягала HTML-сторінка
    // помилки, і користувач не отримував ні PDF, ні причини.
    const shared = stubShare()
    vi.stubGlobal('fetch', vi.fn(async () => ({ ok: false, arrayBuffer: async () => new ArrayBuffer(0) })))
    try {
      await expect(generatePDF(baseOpts())).rejects.toThrow('Не вдалося завантажити шрифт для PDF')
      expect(shared.file).toBeUndefined()
    } finally { unstub() }
  })
})

describe('PDF: кодування, формат і мова (обидві)', () => {
  it('КОЖЕН рядок набрано вбудованим Roboto — стандартні шрифти jsPDF кирилиці й ₴ не мають', async () => {
    // Helvetica/Times у jsPDF — WinAnsi без вбудовування: кирилиця, «ʼ», «₴» там
    // стають сміттям. Документ має їх у переліку шрифтів (так робить jsPDF), але
    // жоден рядок не мусить ними друкуватись.
    for (const lang of ['uk', 'en'] as const) {
      await loadLang(lang)
      const r = render(baseOpts({ cur: '₴', showContacts: true }))
      expect(r.texts.length).toBeGreaterThan(40)
      expect([...new Set(r.fonts)], lang).toEqual(['Roboto'])
      const raw = new TextDecoder('latin1').decode(r.doc.output('arraybuffer'))
      expect(raw, 'шрифт без ToUnicode — текст не копіюється й не шукається').toContain('/ToUnicode')
    }
  })

  it('ставка всюди з валютою й одиницею, однаково в таблиці й на картці', async () => {
    for (const lang of ['uk', 'en'] as const) {
      await loadLang(lang)
      const per = makeProp(1, { rent_type: 'per_m2', rent_rate: 18, area_total: 100, status: 'occupied' })
      const fix = makeProp(2, { rent_type: 'fixed', rent_rate: 25000, status: 'free' })
      const text = printed(render(baseOpts({ properties: [per, fix] })))
      const m2 = lang === 'en' ? 'm²' : 'м²'
      const mo = lang === 'en' ? 'mo' : 'міс'
      // Таблиця і картка — той самий рядок, двічі.
      expect(text.split(`${money('$', 18)}/${m2}`).length - 1, lang).toBeGreaterThanOrEqual(2)
      expect(text.split(`${money('$', 25000)}/${mo}`).length - 1, lang).toBeGreaterThanOrEqual(2)
      expect(text, 'старий вигляд «18 $/м²»').not.toContain(`18 $/${m2}`)
    }
  })

  it('без експлуатаційних немає «Разом (оренда + експлуатаційні)» — сума вже стоїть як «Оренда на місяць»', async () => {
    const fix = makeProp(1, { rent_type: 'fixed', rent_rate: 25000, utilities_rate: null, status: 'free' })
    const withU = makeProp(2, { rent_type: 'per_m2', rent_rate: 18, area_total: 100, utilities_rate: 2.5, status: 'occupied' })
    const a = printed(render(baseOpts({ properties: [fix] })))
    const b = printed(render(baseOpts({ properties: [withU] })))
    expect(a).not.toContain('Разом на місяць (оренда + експлуатаційні)')
    expect(a).toMatch(/оренда на місяць/i)
    expect(b).toContain('Разом на місяць (оренда + експлуатаційні)')
    expect(b).toContain(money('$', 2050)) // 100 × 18 + 100 × 2.5
  })

  it('дата на картці підписана й у форматі дат договору; англійською не «9/1/2025»', async () => {
    const p = makeProp(1, { status: 'occupied', lease_start_date: '2025-01-01', lease_end_date: '2026-06-30' })
    const uk = printed(render(baseOpts({ properties: [p] })))
    await loadLang('en')
    const en = printed(render(baseOpts({ properties: [p] })))
    expect(uk).toMatch(/Оновлено \d{2}\.\d{2}\.\d{4}/)
    expect(en).toMatch(/Updated \d{4}-\d{2}-\d{2}/)
    expect(en).toContain('2025-01-01 – 2026-06-30')
    expect(en).not.toMatch(/\b\d{1,2}\/\d{1,2}\/\d{4}\b/)
  })

  it('поверх — значенням, без повтору підпису; паркінг — «Так/Ні»', async () => {
    const p = makeProp(1, { floor: 'МП', has_parking: false })
    const uk = printed(render(baseOpts({ properties: [p] })))
    expect(uk).not.toContain('МП поверх')
    expect(uk).toContain('МП')
    expect(uk).toContain('Ні')
    await loadLang('en')
    const en = printed(render(baseOpts({ properties: [makeProp(1, { floor: '5', has_parking: false })] })))
    expect(en).not.toMatch(/floor 5/i)
    expect(en).toContain('No')
    expect(en).not.toContain('None')
  })

  it('паркінг: ставка експлуатаційних — пласка сума, без «/м²»', () => {
    const p = makeProp(1, { rent_type: 'fixed', rent_rate: 1000, utilities_rate: 30, status: 'occupied' })
    const park = printed(render(baseOpts({ db: makeDb({ type: 'parking' }), properties: [p] })))
    expect(park).not.toContain(`${money('$', 30)}/м²`)
    expect(park).toContain(`${money('$', 30)}/міс`)
  })

  it('англійський документ — без жодного неперекладеного підпису', async () => {
    await loadLang('en')
    // Дані латиницею, тож кирилиця в тексті = неперекладений інтерфейс.
    const props = makeProps().map((p, i) => ({
      ...p, name: `Unit ${i + 1}`, address: 'Main St', description: 'Nice', tenant_name: p.tenant_name ? 'Acme LLC' : null,
    }))
    const text = printed(render(baseOpts({
      db: makeDb({ name: 'Rubin BC', address: 'Main St' }), properties: props, showContacts: true, ownerName: 'Mykola K.',
    })))
    expect(text.match(/[\u0400-\u04FF]+/g) ?? []).toEqual([])
  })
})

