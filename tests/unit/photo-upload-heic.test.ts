import { describe, it, expect, vi } from 'vitest'

const upload = vi.fn()
vi.mock('@/lib/supabase', () => ({
  supabase: { storage: { from: () => ({ upload, remove: vi.fn() }) }, from: vi.fn() },
}))

import { uploadPropertyPhoto } from '@/lib/photoUpload'

/**
 * jsdom не має `createImageBitmap` — рівно як Chromium не має декодера HEIC.
 * Тож `compressImage` віддає ОРИГІНАЛ, а з ним і EXIF/GPS. Бакет фото публічний,
 * тому такий файл не сміє дійти до `storage.upload`.
 */
describe('uploadPropertyPhoto: неперекодований HEIC', () => {
  it('відхиляється ДО завантаження', async () => {
    const heic = new File([new Uint8Array(64)], 'IMG_0001.HEIC', { type: 'image/heic' })
    await expect(uploadPropertyPhoto('00000000-0000-0000-0000-000000000001', heic)).rejects.toThrow(/HEIC/)
    expect(upload).not.toHaveBeenCalled()
  })
})
