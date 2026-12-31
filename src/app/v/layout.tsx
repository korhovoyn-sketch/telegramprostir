export { publicViewport as viewport } from '@/lib/publicViewport'

/** Лише заради `viewport`: сама сторінка клієнтська і віддати його не може. */
export default function PublicListingLayout({ children }: { children: React.ReactNode }) {
  return children
}
