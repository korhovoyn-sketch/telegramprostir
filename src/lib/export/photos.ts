import { photoUrl } from '@/lib/utils'

// ── Фото для PDF ──────────────────────────────────────────────────────────────

/** Головне фото + до трьох у смужці. Більше на сторінку А4 просто не лізе. */
const PHOTOS_PER_OBJECT = 4

/**
 * Пропорції двох боксів, у які лягають фото. Кадрування робиться ЗАЗДАЛЕГІДЬ
 * під них, а не кліпом усередині PDF: `doc.clip()` у jsPDF вимагає окремої
 * побудови шляху і `discardPath()`, і при найменшій помилці мовчки НЕ обрізає —
 * зображення тоді вилазить за рамку й накриває пів сторінки (спостережено).
 * Обрізаний заздалегідь кадр не може вилізти в принципі.
 */
export const HERO_ASPECT = 182 / 52
export const THUMB_ASPECT = 58 / 20

export interface LoadedPhoto { hero: string; thumb: string; fmt: string }

/** Обрізає під задану пропорцію по центру (cover) і віддає dataURL. */
function cropTo(img: HTMLImageElement, aspect: number, outW: number): string {
  const cv = document.createElement('canvas')
  cv.width = outW
  cv.height = Math.round(outW / aspect)
  const ctx = cv.getContext('2d')!
  const srcAspect = img.naturalWidth / img.naturalHeight
  let sw = img.naturalWidth, sh = img.naturalHeight, sx = 0, sy = 0
  if (srcAspect > aspect) { sw = img.naturalHeight * aspect; sx = (img.naturalWidth - sw) / 2 }
  else { sh = img.naturalWidth / aspect; sy = (img.naturalHeight - sh) / 2 }
  ctx.drawImage(img, sx, sy, sw, sh, 0, 0, cv.width, cv.height)
  // JPEG якості .82 — компроміс між вагою файлу і тим, щоб фото не «сипалось»
  // на друку. PNG тут дав би вчетверо важчий документ ні за що.
  return cv.toDataURL('image/jpeg', 0.82)
}

/**
 * Тягне фото обʼєкта й переводить у dataURL для `doc.addImage`.
 *
 * Бакет `photos` публічний (той самий `photoUrl`, що малює застосунок), тож
 * підписані URL не потрібні. **Кожне фото — fail-open:** мережевий збій чи
 * прибраний файл НЕ мають валити весь експорт, інакше один осиротілий рядок
 * позбавляв би власника всього документа. Пропущене фото — просто менша
 * смужка, і це видно на око.
 */
export async function loadPhotos(paths: string[]): Promise<LoadedPhoto[]> {
  const out = await Promise.all(paths.slice(0, PHOTOS_PER_OBJECT).map(async (path) => {
    try {
      const res = await fetch(photoUrl(path))
      if (!res.ok) return null
      const blob = await res.blob()
      const dataUrl = await new Promise<string>((resolve, reject) => {
        const fr = new FileReader()
        fr.onload = () => resolve(fr.result as string)
        fr.onerror = () => reject(fr.error)
        fr.readAsDataURL(blob)
      })
      const img = await new Promise<HTMLImageElement | null>((resolve) => {
        const im = new Image()
        im.onload = () => resolve(im)
        im.onerror = () => resolve(null)
        im.src = dataUrl
      })
      if (!img?.naturalWidth || !img.naturalHeight) return null
      return {
        hero: cropTo(img, HERO_ASPECT, 1100),
        thumb: cropTo(img, THUMB_ASPECT, 420),
        fmt: 'JPEG',
      }
    } catch {
      return null
    }
  }))
  return out.filter((p): p is LoadedPhoto => p !== null)
}
