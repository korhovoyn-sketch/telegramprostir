import { supabase } from '@/lib/supabase'
import { compressImage } from '@/lib/image'
import { tr } from '@/lib/i18n'
import { isHeic, isImage, MAX_PHOTO_MB } from '@/lib/fileType'



/**
 * Single source for the property-photo pipeline: validate → compress →
 * size-check → `{propertyId}/{ts}_{rand}.{ext}` path → storage upload →
 * property_photos insert → orphan-cleanup on DB failure.
 *
 * Both `useProperties.uploadPhoto` (single add) and `PhotoUploadScreen` (batch,
 * passes sortOrder) route through here. They previously reimplemented this
 * separately and had already drifted — a `_{queueIdx}_` segment in the path on
 * one side but not the other, and `sort_order` set on one insert but not the
 * other — so a future change to storage layout would only land in one place.
 *
 * The first path segment MUST stay `{propertyId}` — the storage RLS policy
 * checks `SPLIT_PART(name,'/',1)` for ownership. Uniqueness comes from
 * `Date.now()` + a random suffix (sequential awaited uploads never collide).
 */
export async function uploadPropertyPhoto(propertyId: string, rawFile: File, sortOrder?: number): Promise<string> {
  // Lenient accept: a correctly-typed image with an odd filename (common for
  // HEIC straight off iOS) still uploads.
  if (!isImage(rawFile)) {
    throw new Error(tr('Дозволені лише зображення (JPG, PNG, WEBP, HEIC)'))
  }
  // Resize/re-encode BEFORE the size check: a 12 MB camera shot becomes a few
  // hundred KB and passes; compressImage fails open, so the original comes back
  // on any decode failure.
  const file = await compressImage(rawFile)
  // HEIC, який пристрій не зміг перекодувати, повертається ОРИГІНАЛОМ — з
  // EXIF/GPS (вирізати їх уміє лише JPEG-гілка `withoutMetadata`). Бакет фото
  // ПУБЛІЧНИЙ і роздається на /v, тобто в оголошення поїхали б координати
  // місця зйомки; до того ж поза Safari такий файл не показується взагалі.
  if (isHeic(rawFile) && isHeic(file)) {
    throw new Error(tr('Не вдалося обробити фото HEIC на цьому пристрої — збережіть його як JPG'))
  }
  if (file.size > MAX_PHOTO_MB * 1024 * 1024) {
    throw new Error(tr('Файл занадто великий (макс. {0}МБ)', MAX_PHOTO_MB))
  }

  const rawExt = file.name.split('.').pop() ?? ''
  const ext = /^[a-z0-9]{2,5}$/i.test(rawExt) ? rawExt.toLowerCase() : 'jpg'
  const path = `${propertyId}/${Date.now()}_${Math.random().toString(36).slice(2)}.${ext}`

  const { error: upErr } = await supabase.storage.from('photos').upload(path, file)
  if (upErr) throw upErr

  const { error: dbErr } = await supabase.from('property_photos').insert({
    property_id: propertyId,
    storage_path: path,
    ...(sortOrder != null ? { sort_order: sortOrder } : {}),
  })
  if (dbErr) {
    // Прибираємо осиротілий файл, щоб він не накопичувався.
    // ДОВЖИНА, а не `.catch()`: supabase-js НЕ реджектить — він віддає
    // `{ data, error }`, тож `.catch(() => {})`, який тут стояв, не спрацьовував
    // жодного разу і просто ховав результат. Схований політикою обʼєкт при
    // цьому повертає ПОРОЖНІЙ масив і `error: null`, тобто «прибрав» і «не мав
    // права» на дроті нерозрізненні (той самий урок, що в `deletePhoto`).
    const { data: removed } = await supabase.storage.from('photos').remove([path])
    if ((removed?.length ?? 0) !== 1) {
      console.warn('[photoUpload] orphan left in storage:', path)
    }
    throw dbErr
  }

  return path
}
