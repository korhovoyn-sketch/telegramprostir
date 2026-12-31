import { expect, type Page } from '@playwright/test'
import sharp from 'sharp'

/**
 * Замір контрасту тексту й фактичної зони дотику по РЕАЛЬНОМУ рендеру.
 *
 * Спільний код для `contrast.spec.ts` (гард) і `_contrast.spec.ts` (принтер
 * найгірших місць). Аналітично контраст тут не порахувати: увесь текст — біле з
 * альфою, під ним шари скла над градієнтом, який СВІТЛІШАЄ донизу (низ
 * `.bg-blue` — #5480dc). Тож фон беремо з рендера: знімок робиться двічі —
 * звичайний і з прозорим текстом; другий дає чистий фон, у ньому й
 * усереднюються пікселі під кожним текстовим блоком.
 */

export interface TextBox {
  text: string
  cls: string
  /** Ключ для allowlist: власний клас, або «батьківський>тег» для безкласових. */
  key: string
  color: [number, number, number, number]
  size: number
  weight: number
  x: number; y: number; w: number; h: number
}

export interface Row {
  ratio: number
  need: number
  text: string
  cls: string
  key: string
  size: number
  weight: number
}

/** Видимі текстові блоки з їхнім кольором і геометрією. */
export const textBoxes = (page: Page) => page.evaluate((): TextBox[] => {
  const first = (el: Element) => (el.className?.toString().trim().split(/\s+/)[0] ?? '')
  const out: TextBox[] = []
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT)
  const seen = new Set<Element>()
  let n: Node | null
  while ((n = walker.nextNode())) {
    // ДОВЖИНУ міряємо на ЕЛЕМЕНТІ, а не на вузлі. JSX ріже складене значення на
    // кілька текстових вузлів (`{current + 1} / {photos.length}` — це «1», « / »,
    // «3»), і фільтр «коротше за 2 символи» відкидав КОЖЕН уламок окремо. Тобто
    // зонд мовчки пропускав будь-яке коротке складене значення по всьому
    // застосунку — лічильник галереї, «12 м²», «30 %». Третя сліпа зона цього
    // зонда після `pointer-events:none` і чіпа за краєм h-скролера.
    if (!(n.textContent ?? '').trim()) continue
    const el = n.parentElement
    if (!el || seen.has(el)) continue
    seen.add(el)
    const txt = (el.textContent ?? '').trim()
    if (txt.length < 2) continue
    const r = el.getBoundingClientRect()
    if (r.width < 6 || r.height < 6 || r.top < 0 || r.bottom > window.innerHeight) continue
    const cs = getComputedStyle(el)
    if (cs.visibility === 'hidden' || cs.opacity === '0') continue
    const m = cs.color.match(/[\d.]+/g)
    if (!m) continue
    const own = first(el)
    out.push({
      text: txt.slice(0, 28),
      cls: el.className?.toString().slice(0, 22) || el.tagName.toLowerCase(),
      // Безкласовий вузол (напр. <span> усередині оверлайна) не має власного
      // ключа — інакше allowlist «span» дозволяв би будь-який текст на екрані.
      key: own || `${first(el.parentElement ?? el) || '?'}>${el.tagName.toLowerCase()}`,
      color: [Number(m[0]), Number(m[1]), Number(m[2]), m[3] === undefined ? 1 : Number(m[3])],
      size: Math.round(parseFloat(cs.fontSize)),
      weight: Number(cs.fontWeight) || 400,
      x: Math.round(r.left), y: Math.round(r.top), w: Math.round(r.width), h: Math.round(r.height),
    })
  }
  return out
})

const lum = (r: number, g: number, b: number) => {
  const f = (v: number) => {
    const s = v / 255
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4)
  }
  return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b)
}
const ratio = (a: number, b: number) => (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05)

/** WCAG AA: 4.5 звичайний текст, 3.0 «великий» (≥18.66px bold або ≥24px). */
export const needRatio = (size: number, weight: number) =>
  size >= 24 || (size >= 18.66 && weight >= 700) ? 3 : 4.5

/**
 * Контраст усіх текстових блоків поточного екрана.
 *
 * УВАГА: робить текст прозорим через `addStyleTag`, тобто НЕОБОРОТНО псує
 * сторінку для подальших кроків. Після виклику треба перейти на екран заново.
 */
export async function measureContrast(page: Page): Promise<Row[]> {
  const boxes = await textBoxes(page)
  await page.addStyleTag({ content: '*{color:transparent !important;text-shadow:none !important}' })
  const shot = await page.screenshot()
  const { data, info } = await sharp(shot).ensureAlpha().raw().toBuffer({ resolveWithObject: true })
  const scale = info.width / (page.viewportSize()?.width ?? 375)

  const rows: Row[] = []
  for (const b of boxes) {
    let sr = 0, sg = 0, sb = 0, cnt = 0
    const x0 = Math.max(0, Math.round(b.x * scale)), x1 = Math.min(info.width, Math.round((b.x + b.w) * scale))
    const y0 = Math.max(0, Math.round(b.y * scale)), y1 = Math.min(info.height, Math.round((b.y + b.h) * scale))
    for (let y = y0; y < y1; y += 2) {
      for (let x = x0; x < x1; x += 2) {
        const i = (y * info.width + x) * info.channels
        sr += data[i]; sg += data[i + 1]; sb += data[i + 2]; cnt++
      }
    }
    if (!cnt) continue
    const [br, bgc, bb] = [sr / cnt, sg / cnt, sb / cnt]
    // Текст із альфою компонується на цей фон.
    const a = b.color[3]
    const tr = b.color[0] * a + br * (1 - a)
    const tg = b.color[1] * a + bgc * (1 - a)
    const tb = b.color[2] * a + bb * (1 - a)
    rows.push({
      ratio: Math.round(ratio(lum(tr, tg, tb), lum(br, bgc, bb)) * 100) / 100,
      need: needRatio(b.size, b.weight),
      text: b.text, cls: b.cls, key: b.key, size: b.size, weight: b.weight,
    })
  }
  return rows
}

export const belowAA = (rows: Row[]) =>
  rows.filter((x) => x.ratio < x.need).sort((a, b) => a.ratio - b.ratio)

export interface SmallTarget { cls: string; key: string; label: string; w: number; h: number }

/**
 * Контроли, чия ФАКТИЧНА зона дотику менша за `min`.
 *
 * Міряється `elementFromPoint`, а не бокс: невидимий `::after` розширює зону до
 * 44px, не змінюючи вигляд рядка, і для боксового заміру лишався б невидимим.
 */
export const smallTargets = (page: Page, min: number) => page.evaluate<SmallTarget[], number>((m) => {
  const out: SmallTarget[] = []
  const bar = document.querySelector('.tabbar') as HTMLElement | null
  // Міряти від верху таббару, а не від `innerHeight`: оболонка (--tg-vh) нижча
  // за вікно, тож усе під нею просто нижче фолду, а не «вкрадене».
  //
  // А там, де таббару НЕМА (форми, повноекранні маршрути), фолдом мусить бути
  // низ САМОЇ оболонки, і це не дрібниця: `#app-root` має `overflow:hidden`,
  // тож усе під ним КЛIПАЄТЬСЯ, `elementFromPoint` віддає BODY, і зонд читає
  // ефективну висоту 1px. Заміряно на iPad mini 744×1133: оболонка кінчається
  // на 1032, сегмент ставки стоїть на 1015 — тобто 27px його справді за краєм,
  // але це «ще не доскролено», а не вкрадений тап. Той самий клас, що вже
  // описаний для таббару, просто фолбек лишався на `innerHeight`.
  const root = document.querySelector('#app-root') as HTMLElement | null
  const shell = root ? root.getBoundingClientRect().bottom : window.innerHeight
  // `select` тут з тієї ж причини, що й решта: це КОНТРОЛ, у який цілять
  // пальцем. Доданий, коли в застосунку зʼявився перший (зіставлення колонок
  // імпорту) — саме тоді, коли розширення селектора ще не може створити боргу,
  // бо інших селектів немає.
  // Відкритий шит: міряємо лише ЙОГО вміст. Контроли під затемненням палець
  // за задумом не дістає — оверлей перехоплює тап, і `elementFromPoint` давав
  // їм «1×1». Знайдено, коли обхід почав заходити в стани з відкритим меню.
  // Те саме для повноекранного діалогу (`aria-modal`: перегляд документа, коучмарк) —
  // він накриває сторінку, тож її кнопки під ним теж давали «1×1».
  const sheet = document.querySelector('.modal:not(.closing)') ?? document.querySelector('[aria-modal="true"]')
  // Шит лежить ПОВЕРХ таббару: з його верхом замість низу екрана нижні рядки шита не міряв ніхто. А «Скасувати»
  // закріплене поверх рядків — під ним рядок просто ще не догорнутий.
  const pinned = sheet?.querySelector('.modal-actions') ?? null
  const screenFold = bar && !sheet ? bar.getBoundingClientRect().top : Math.min(sheet ? window.innerHeight : shell, window.innerHeight)
  const hdr = document.querySelector('.hdr')?.getBoundingClientRect()
  document.querySelectorAll('button,[role="button"],a,select,input[type="checkbox"],.sheet-row,.notif-tab,.seg-b,.view-seg-b,.fr-seg-b,.tab,.obj-more,.hdr-back').forEach((el) => {
    const e = el as HTMLElement
    if (sheet && !sheet.contains(e)) return
    const fold = pinned && !pinned.contains(e) ? pinned.getBoundingClientRect().top : screenFold
    const r = e.getBoundingClientRect()
    if (r.width < 4 || r.height < 4) return
    if (r.top < 0 || r.bottom > fold) return
    // Контрол у горизонтально прокрутному контейнері (таби сповіщень) може лежати
    // ЗА межами viewport — це «ще не проскролено», а не малий таргет:
    // elementFromPoint там завжди null і фальшиво давав висоту 1.
    if (r.left < 0 || r.right > window.innerWidth) return
    const cs = getComputedStyle(e)
    if (cs.visibility === 'hidden') return
    // Неактивний контрол не приймає тапів ЗА ЗАДУМОМ (`.btn-glass:disabled` має
    // `pointer-events:none`), тож `elementFromPoint` віддає елемент під ним, і
    // зонд рахував ефективну висоту 1px. Це не «крихітна кнопка», а вимкнена —
    // на 4 екранах, з яких зонд ходив раніше, disabled-кнопок просто не було.
    if (cs.pointerEvents === 'none') return
    // Те саме, але по горизонталі: чіп, ЧАСТКОВО виїхавший за край свого
    // h-скролера, лишається в DOM із повним боксом, хоч видно лише його край.
    // Центр такого чіпа фізично належить сусідньому контролу — і зонд читав це
    // як «крадіжка тапу», хоч користувач просто ще не доскролив стрічку.
    // Перевірка проти `window.innerWidth` вище цього не бачить: клiпає не вікно,
    // а контейнер.
    for (let p = e.parentElement; p; p = p.parentElement) {
      const ps = getComputedStyle(p)
      const pr = p.getBoundingClientRect()
      if ((ps.overflowX === 'auto' || ps.overflowX === 'scroll') && (r.left < pr.left - 1 || r.right > pr.right + 1)) return
      // Те саме по вертикалі: контрол, що частково заїхав за верх прокрученого
      // `.body` (під шапку), — «прокручено вище», а не малий таргет. Знайдено
      // на кроці, що доскролює до «Інших доступів»: кластер аватарок угорі
      // картки наполовину під шапкою читався як 61×31 при реальних 108×64.
      if ((ps.overflowY === 'auto' || ps.overflowY === 'scroll') && (r.top < pr.top - 1 || r.bottom > pr.bottom + 1)) return
    }
    const cx = Math.round(r.left + r.width / 2)
    const cy = Math.round(r.top + r.height / 2)
    // Контрол, центр якого в цей момент накриває ПЛАВАЮЧА дія екрана (`.fbtn`,
    // `.mbtn` — absolute/fixed над вмістом), — «ще не доскролено», а не малий таргет:
    // той самий клас, що фолд таббару вище. Знайдено, коли екран обʼєкта став
    // коротшим (зведення замість сітки): чипи дій і фото стали саме під
    // «Звільнити обʼєкт», і зонд читав їх як «1×1». Власний контрол плаваючої
    // дії під цю умову не підпадає — влучання в нього самого.
    // Частково накритий теж: стоїть на краю плаваючої дії — значить, лише
    // наполовину в чистій зоні, і зонд міряв би видиму половину.
    const covered = [...document.querySelectorAll<HTMLElement>('.fbtn,.mbtn')].some((f) => {
      if (f.contains(e) || e.contains(f) || !['fixed', 'absolute'].includes(getComputedStyle(f).position)) return false
      const fr = f.getBoundingClientRect()
      return fr.width > 0 && r.left < fr.right && r.right > fr.left && r.top < fr.bottom && r.bottom > fr.top
    })
    if (covered) return
    // Зона буває більша за бокс (`::after`), і край її накриває таббар чи шапка (вона без фону, вміст заїжджає під
    // неї). Це «ще не доскролено»: міряємо лише те, чия зона вся на видимому місці. На CI так «39px» дістала ціна
    // в картці, що стала впритул до таббару.
    const top = hdr && !sheet && !e.closest('.hdr') ? hdr.bottom : 0
    if (cy - m / 2 < top || cy + m / 2 > fold) return
    // Влучанням вважається САМ контрол або його нащадок. `h.contains(e)` тут був
    // помилкою: тап в обгородку (`.seg`, рядок картки) її задовольняв, тож зонд
    // «бачив» 44px там, де насправді був бокс 34px — і гард на 44 проходив навіть
    // після видалення розширення `::after`.
    const hits = (y: number) => {
      if (y < 1 || y > fold - 1) return false
      const h = document.elementFromPoint(cx, y)
      return !!h && (h === e || e.contains(h))
    }
    // ШИРИНУ МІРЯЄМО ТАК САМО, ЯК ВИСОТУ, і до цього раунду — НІ.
    // Зонд брав `r.width` сирим боксом, тобто розширення зони через `::after`
    // зараховувалось лише по вертикалі. Асиметрія давала помилки В ОБИДВА
    // боки: контрол із розширеною зоною репортувався як малий (степер
    // кількості — «32×42» при реальних 44×44), а справжній дефіцит ширини
    // ніде не компенсувався. Саме на цьому стояв запис `.view-seg-b`
    // («38px по ширині») — він описував ваду ЗАМІРУ, а не контрола.
    const hitsX = (x: number) => {
      if (x < 1 || x > window.innerWidth - 1) return false
      const h = document.elementFromPoint(x, cy)
      return !!h && (h === e || e.contains(h))
    }
    let up = 0, down = 0, left = 0, right = 0
    while (up < 30 && hits(cy - up - 1)) up++
    while (down < 30 && hits(cy + down + 1)) down++
    while (left < 30 && hitsX(cx - left - 1)) left++
    while (right < 30 && hitsX(cx + right + 1)) right++
    const effH = up + down + 1
    const effW = left + right + 1
    if (effW < m || effH < m) {
      out.push({
        cls: e.className?.toString().slice(0, 24) || e.tagName.toLowerCase(),
        key: e.className?.toString().trim().split(/\s+/)[0] || e.tagName.toLowerCase(),
        label: (e.getAttribute('aria-label') || e.textContent || '').trim().slice(0, 22),
        // НЕ Math.round: бокс 43.89px друкувався як «44», тобто повідомлення
        // суперечило саме собі («44×45 — зона дотику під 44px») і відсилало
        // шукати дефект там, де його немає. Заміряно на `.toast-close` під
        // час виїзду тоста: 41.8 → 44, і 25 кадрів із 40 нижче порога.
        w: effW, h: effH,
      })
    }
  })
  return out
}, min)

/**
 * Те саме по ВСІЙ прокрутці екрана.
 *
 * Обхід пристроїв довго міряв лише те, що видно одразу після входу, тож нижче згину малі зони не бачив ніхто:
 * чипи послуг у формі обʼєкта мали 36px, «Видалити акаунт» — 40, посилання на документи — 19. Знайшлись вони
 * випадково: Playwright, повторюючи клік, сам прокручує сторінку (`scrollIntoView` по черзі до низу, центру й
 * верху), і гард то падав, то ні. Крок — менший за видиму частину, щоб кожен контрол побував у ній цілком.
 */
export async function smallTargetsWhole(page: Page, min: number): Promise<SmallTarget[]> {
  const found = new Map<string, SmallTarget>()
  const toStop = (i: number) => page.evaluate((k) => {
    const body = document.querySelector<HTMLElement>('.modal:not(.closing) .modal-body') ?? [...document.querySelectorAll<HTMLElement>('.body')].pop()
    if (!body) return false
    const step = Math.max(120, body.clientHeight - 260)
    body.scrollTop = k * step
    return (k + 1) * step < body.scrollHeight - body.clientHeight + step
  }, i)
  for (let i = 0, more = true; more; i++) {
    more = await toStop(i)
    // Кадр на перемальовку: elementFromPoint одразу після scrollTop читає вже новий лейаут, але плаваюча дія
    // (`fab-off`) ховається й повертається за подією scroll.
    await page.waitForTimeout(60)
    for (const t of await smallTargets(page, min)) if (!found.has(`${t.key}|${t.label}`)) found.set(`${t.key}|${t.label}`, t)
  }
  return [...found.values()]
}

/** Зручний асерт: усі порушення поза allowlist. */
export function expectAllowed(
  found: { key: string; label: string }[],
  allow: ReadonlySet<string>,
  message: string,
) {
  const unexpected = [...new Set(found.filter((f) => !allow.has(f.key)).map((f) => `${f.key} «${f.label}»`))]
  expect(unexpected, message).toEqual([])
}

/**
 * Заморожений борг зони дотику.
 *
 * `.view-seg-b` — квадратні кнопки-іконки «Картки / Компактно» 38px впритул
 * одна до одної в спільній обгородці: розширення вкрало б тап у сусідню, тож це
 * рішення про геометрію пари, а не про сам контрол.
 *
 * `.obj-act-btn` ЗВІДСИ ПРИБРАНО — клас більше не існує. Це був найдовший борг
 * списку: рядок дій картки мав ~35px і його НЕ МОЖНА було розширити через
 * `::after`, бо над кнопками лежить тіло картки, яке відкриває обʼєкт. Дії
 * переїхали в шит за кнопкою «⋯», де кожна дістає повні 44px — тобто борг
 * закрито переверсткою, а не послабленням порога.
 *
 * **`'button'` ЗВІДСИ ПРИБРАНО, і це був найгірший запис списку.** Він
 * звільняв не клас, а ТЕГ — тобто кожна кнопка без класу в усьому застосунку
 * була невидима для порога 44px, і причини поруч не стояло жодної (три його
 * сусіди мають розгорнуте пояснення). Знайдено це рівно тоді, коли в обхід
 * додали екран `welcome`: його кнопка «Діагностика підключення» мала 199×28.5
 * і не потрапляла в жоден звіт. Бланкетне звільнення за іменем тега — це той
 * самий антипатерн, що вже коштував раунду у файловому allowlist-і
 * `mutation-discipline`, лише на рівень грубіший.
 *
 * `legal-a` — посилання на Умови й Політику ВСЕРЕДИНІ речення згоди (15–16px
 * заввишки). Підняти їх до 44 означає роздути рядковий бокс абзацу і посунути
 * первинну дію екрана; це рішення про верстку першого екрана, а не про сам
 * контрол. Клас заведено САМЕ щоб борг був іменований і обмежений — доти вони
 * рахувались як `a`, тобто звільнення накрило б усі посилання застосунку.
 *
 * Решта зʼявилась разом із розширенням обходу на 21 екран — і це інвентар, а не
 * рішення «так і треба»: степер кількості в формі (32×32), чіпи сортування
 * (32px), кнопки календаря платежів (29–36px), «Поділитись»/«Відкликати» в
 * гостях і команді (31px), «Написати власнику» (36px). Усі проходять поріг
 * `ui-audit` (32px, WCAG 2.5.8 AA — 24px) і не дотягують до Apple HIG 44.
 * Піднімати їх — окрема робота з переверсткою рядків, а не правка порогу.
 */
export const TAP_DEBT: ReadonlySet<string> = new Set([
  'view-seg-b', 'sort-chip', 'owner-act', 'legal-a',
  // Чипи діапазону календаря («1 міс … 6 міс», фільтр). Реальну висоту
  // піднято 28 → 38, але 44 тут недосяжні: на 360px рядок ПЕРЕНОСИТЬСЯ, і
  // розширення `::after` по вертикалі крало б тапи сусіднього рядка —
  // заміряно, ефективна висота падала до 34. Горизонталь у них уже ≥56.
  'range-chip',
  // Сегмент фільтра («Всі / Вільно / Зайнято / Продаж»), 34px — рішення
  // власника про компактніше меню. Розширити зону через `::after` тут
  // НЕМОЖЛИВО: власний `overflow:hidden` під ellipsis клiпає псевдоелемент
  // (див. розділ про тап-таргети в CLAUDE.md). Прецедент — UISegmentedControl
  // Apple має 32pt, а смуга займає всю ширину екрана.
  'seg-b',
  // Хрестик видалення на мініатюрі фото (80px): зона 32px у куті. 44×44 у куті
  // такої плитки накриває її ЦЕНТР — тап «відкрити фото» ставав би «видалити»
  // (заміряно: зонд бачив саме фото як «1×1»). Видалення ще й підтверджується
  // діалогом, тож промах не руйнівний. Лікується лише більшими мініатюрами.
  'photo-del',
])

/**
 * ТОСТ ВИЇЖДЖАЄ ЗІ `scale(.95)`, І ЗАМІР ПОСЕРЕД ЦЬОГО — ЗАМІР РУХУ.
 *
 * Обходи чекають фіксовану паузу ПІСЛЯ переходу на екран, але тост зʼявляється
 * АСИНХРОННО — від завантаження даних, — тож у ту паузу він не вкладається.
 * Заміряно покадрово: ширина `.toast-close` іде 41.8 → 44, тобто зона дотику
 * «менша за 44px» рівно доти, доки триває анімація. Це вже описаний клас
 * («геометрія, знята посеред анімації»), просто на носії, якого раніше не
 * ловили — звідси один флейк на повний прогін.
 *
 * Чекаємо САМЕ тост, а не «усі анімації»: у застосунку є нескінченні
 * (`shimmer`, `cmarkPulse`, плавання ілюстрацій), і очікування на них
 * висіло б до таймауту. Вихід по таймауту свідомо НЕ падає — тоді міряємо як
 * і раніше, тобто гард не стає слабшим за той, що був.
 */
export async function settleToasts(page: Page, timeout = 3000) {
  await page
    .waitForFunction(() => {
      const t = document.querySelector('.toast')
      if (!t) return true
      return t.getAnimations({ subtree: true }).every((a) => a.playState !== 'running')
    }, undefined, { timeout })
    .catch(() => {})
}
