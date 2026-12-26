'use client'

import { useEffect, useRef, useState } from 'react'

/**
 * Сума, що «докручується» до значення: 0 → n за ~0.65с з кривою, що гасне.
 * Лише текст — жодної геометрії не рухає, бо цифри табличні (tabular-nums у
 * носія), тож ширина рядка не стрибає кадр у кадр.
 *
 * `prefers-reduced-motion` читається в JS: CSS-блок rAF не спиняє (та сама
 * пастка, що описана в Collapsible). Без руху — одразу кінцеве значення; так
 * само в скріншот-гардах, які ганяються з reducedMotion.
 */
const DURATION = 650

export default function CountUp({ value, format }: { value: number; format: (n: number) => string }) {
  // Старт із нуля, а не зі значення: інакше перший кадр малює кінцеву суму,
  // а наступний — «0», і число блимає замість того, щоб рости.
  const [shown, setShown] = useState(() =>
    typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ? value : 0)
  const fromRef = useRef(0)

  useEffect(() => {
    const reduce = typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
    if (reduce || !Number.isFinite(value)) { setShown(value); fromRef.current = value; return }
    const from = fromRef.current
    const t0 = performance.now()
    let raf = 0
    const tick = (t: number) => {
      const k = Math.min(1, (t - t0) / DURATION)
      const e = 1 - Math.pow(1 - k, 3)
      setShown(k < 1 ? Math.round(from + (value - from) * e) : value)
      if (k < 1) raf = requestAnimationFrame(tick)
      else fromRef.current = value
    }
    raf = requestAnimationFrame(tick)
    return () => { cancelAnimationFrame(raf); fromRef.current = value }
  }, [value])

  return <>{format(shown)}</>
}
