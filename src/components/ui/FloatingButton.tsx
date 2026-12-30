'use client'

import { forwardRef, useEffect, useRef, useState } from 'react'
import { IconPlus } from '@/components/Icons'
import { lsGet, lsSet } from '@/lib/localState'
import { prefersReducedMotion } from '@/lib/motion'

/**
 * Плаваюча дія над списком: «Здати в оренду», «Звільнити обʼєкт», «Поділитись»,
 * і (за проханням, щоб не було двох різних стилів FAB в застосунку) «Додати
 * обʼєкт», «Створити базу», «Створити підбірку». Стиль — спільний Liquid Glass
 * (.btn-glass у globals.css); раніше тут лежали три власні НЕПРОЗОРІ заливки
 * (.94 альфи), і кнопки були єдиними суцільними плямами в скляному інтерфейсі.
 */
const TONE = { success: 'ok', danger: 'err', info: 'info', create: 'pink' } as const

interface FloatingButtonProps {
  variant: keyof typeof TONE
  icon: React.ReactNode
  label: string
  onClick: () => void
  /** Екрани з таббаром (db-list/db-objects/collections) — вище, щоб не лягати
      під нього; екрани-деталі (property-detail, collection-detail) — стандартна
      позиція над самим низом. */
  raised?: boolean
  /** Ховає кнопку зсувом вниз під час гортання — той самий приховуваний FAB,
      що раніше малював `.fab.fab-off`. */
  hidden?: boolean
  /** Менша пігулка для дій «створити нове»: вони висять над списком, який
      користувач читає, тож не мають важити стільки, скільки первинна дія
      екрана-деталі. Розмір НЕ виводиться з `variant` навмисно — колір несе
      семантику дії, а не габарит. */
  compact?: boolean
  /** «У процесі» — саме `disabled`, а не знятий обробник: мертвий тап лишає
      `:active` і читається як зламана кнопка. Неактивність показує КОЛІР
      (`.btn-glass:disabled`), не `opacity`. */
  disabled?: boolean
  /** Тон кнопки «створити» — колір ЕКРАНА, на якому вона стоїть (синій на
      обʼєктах, фіолетовий на «Моїх базах», малиновий у підбірках). Для решти
      варіантів не діє: там колір несе семантика дії. */
  tone?: 'blue' | 'purple' | 'violet'
}

/** Кнопка вже хоч раз натискалась — далі кільце світла не біжить, лишається
 *  тихе світіння. Один ключ на всі екрани: людина, що зрозуміла плюс на одному,
 *  зрозуміла його всюди. */
const USED_KEY = 'ps_fab_used'
/** Підказка при першому відкритті — раз за сесію на кожен підпис. Модульна
 *  множина, а не сховище: «перше відкриття» тут означає цей запуск. */
const tipShown = new Set<string>()
const LONG_PRESS_MS = 450
const TIP_MS = 2000

/**
 * Кругла скляна кнопка «створити» з плюсом (рішення власника, грудень 2026):
 * пігулка з підписом над списком читалась як наліпка поверх скла. Підпис не
 * зникає — він спливає підказкою ліворуч при першому відкритті екрана і на
 * довгий натиск, а для читалки й тестів лишається в `aria-label`.
 */
const CreateFab = forwardRef<HTMLButtonElement, Omit<FloatingButtonProps, 'variant' | 'icon' | 'compact'>>(
  function CreateFab({ label, onClick, raised, hidden, disabled, tone = 'blue' }, ref) {
    const [fresh, setFresh] = useState(() => !lsGet(USED_KEY))
    const [tip, setTip] = useState(false)
    const pressTimer = useRef(0)
    const tipTimer = useRef(0)
    const longFired = useRef(false)

    const showTip = () => {
      setTip(true)
      clearTimeout(tipTimer.current)
      tipTimer.current = window.setTimeout(() => setTip(false), TIP_MS)
    }

    useEffect(() => {
      // Зі зменшеним рухом підказка сама не спливає (довгий натиск лишається):
      // це ще й тримає детермінованими кадри бейслайна — інакше підказка з
      // вікном 0.6–2.6 с потрапляла в кадр залежно від моменту зйомки.
      if (hidden || tipShown.has(label) || prefersReducedMotion()) return
      // Позначка «показано» ставиться в момент показу, а не при монтуванні:
      // екран, закритий за ці 600мс, інакше «витрачав» підказку, якої ніхто не бачив.
      const t = window.setTimeout(() => { tipShown.add(label); showTip() }, 600)
      return () => clearTimeout(t)
    }, [hidden, label])

    useEffect(() => () => { clearTimeout(pressTimer.current); clearTimeout(tipTimer.current) }, [])

    const cancelPress = () => clearTimeout(pressTimer.current)

    return (
      <>
        <span className={`fplus-tip${raised ? ' raised' : ''}${tip && !hidden ? ' on' : ''}`} aria-hidden="true">{label}</span>
        <button
          ref={ref}
          aria-label={label}
          className={`fbtn fplus t-${tone}${fresh ? ' fresh' : ''}${raised ? ' raised' : ''}${hidden ? ' fab-off' : ''}`}
          onPointerDown={() => {
            longFired.current = false
            cancelPress()
            pressTimer.current = window.setTimeout(() => { longFired.current = true; showTip() }, LONG_PRESS_MS)
          }}
          onPointerUp={cancelPress}
          onPointerLeave={cancelPress}
          onPointerCancel={cancelPress}
          // Довгий натиск на тачі відкриває системне меню — тут він означає «підказка».
          onContextMenu={(e) => e.preventDefault()}
          onClick={(e) => {
            // Довгий натиск лише показує підказку і НЕ виконує дію: інакше людина,
            // що хотіла прочитати підпис, опинялась на формі створення.
            // `detail === 0` — клік із клавіатури (Enter/Пробіл): він не має
            // натиску взагалі, а прапорець міг лишитись від довгого натиску,
            // з якого палець зісковзнув (тоді click не приходить і не скидає).
            const long = longFired.current && e.detail !== 0
            longFired.current = false
            if (long) return
            if (fresh) { lsSet(USED_KEY, '1'); setFresh(false) }
            onClick()
          }}
          disabled={disabled}
          aria-busy={disabled}
          inert={hidden || undefined}
          aria-hidden={hidden || undefined}
        >
          <IconPlus size={20} />
        </button>
      </>
    )
  }
)

const FloatingButton = forwardRef<HTMLButtonElement, FloatingButtonProps>(
  function FloatingButton({ variant, icon, label, onClick, raised, hidden, compact, disabled, tone }, ref) {
    if (variant === 'create') {
      return <CreateFab ref={ref} label={label} onClick={onClick} raised={raised} hidden={hidden} disabled={disabled} tone={tone} />
    }
    return (
      <button
        ref={ref}
        // aria-label дублює видимий текст, а не замінює: старіші тести
        // (`getByLabel`) виникли ще для іконкових .fab без підпису і лишились
        // не мігрованими на getByRole/getByText — обидва шляхи мають працювати.
        aria-label={label}
        className={`btn-glass fbtn fb-line ${TONE[variant]}${compact ? ' compact' : ''}${raised ? ' raised' : ''}${hidden ? ' fab-off' : ''}`}
        onClick={onClick}
        disabled={disabled}
        aria-busy={disabled}
        // Схована кнопка лишається в DOM заради анімації виходу, але
        // `pointer-events:none` ховає її лише від пальця: читалка озвучувала
        // другу «Створити підбірку» поруч із CTA порожнього стану, а Tab
        // заходив у невидиму кнопку. `inert` прибирає її з обох; `aria-hidden`
        // поруч — для читалок і рушіїв, що `inert` ще не враховують у дереві
        // доступності (фокусу при цьому немає, тож це не «прихований фокус»).
        inert={hidden || undefined}
        aria-hidden={hidden || undefined}
      >
        {/* Відблиск, що оббігає контур. Кільце — окремий вузол із маскою, а
            обертається його дитина: інакше крутилась би сама маска, а
            анімація кута градієнта (@property) перемальовувала б кнопку щокадру. */}
        <span className="fb-ring" aria-hidden="true"><span className="fb-ring-g" /></span>
        <span className="fb-ico">{icon}</span>
        {label}
      </button>
    )
  }
)

export default FloatingButton
