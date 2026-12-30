/**
 * Код сусідніх екранів — наперед, коли головний потік вільний.
 *
 * Екрани ліниві (`page.tsx`), і перехід на ще не завантажений показував заглушку: на пристрої це
 * порожній чорний кадр ~0.3 с перед «Здати в оренду» (запис власника 30.12.2026). Сплеш тягне лише
 * головні екрани, бо там кожен чанк конкурує із запитом даних старту; сусідів тягне той екран,
 * з якого до них ідуть, — коли його власні дані вже в дорозі.
 * Збій (офлайн, протухлий білд) мовчить: справжній перехід сам дочекається мережі (`whenOnline`).
 */
export function prefetchOnIdle(loaders: Array<() => Promise<unknown>>): () => void {
  if (typeof window === 'undefined') return () => {}
  const run = () => { for (const load of loaders) load().catch(() => {}) }
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const w = window as any
  const ric = w.requestIdleCallback as ((cb: () => void, o?: { timeout: number }) => number) | undefined
  const id: number = ric ? ric(run, { timeout: 2000 }) : window.setTimeout(run, 600)
  return () => {
    const cancel = w.cancelIdleCallback as ((h: number) => void) | undefined
    if (ric && cancel) cancel(id)
    else clearTimeout(id)
  }
}
