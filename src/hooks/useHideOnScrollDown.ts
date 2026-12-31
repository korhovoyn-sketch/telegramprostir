'use client'

import { useEffect, useState } from 'react'
import { ScrollHide } from '@/lib/scrollHide'

// Ховає плаваючу кнопку, коли користувач гортає ВНИЗ (читає список), і повертає
// її на гортанні ВГОРУ або біля верху. Без цього FAB стоїть у правому нижньому
// куті й постійно накриває статус-бейдж тієї картки, що трапилась на його висоті.
//
// Скролиться не window, а внутрішній контейнер `.body`, тож слухаємо саме його.
// Пороги — спільні з шапкою (`lib/scrollHide.ts`): зникають і повертаються разом.
export function useHideOnScrollDown(): boolean {
  const [hidden, setHidden] = useState(false)

  useEffect(() => {
    const el = document.querySelector<HTMLElement>('.body')
    if (!el) return
    const state = new ScrollHide(el)
    const onScroll = () => setHidden(state.update(el))
    el.addEventListener('scroll', onScroll, { passive: true })
    return () => el.removeEventListener('scroll', onScroll)
  }, [])

  return hidden
}
