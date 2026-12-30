'use client'

import { useEffect, useRef, useState } from 'react'
import { useFileDrop } from '@/hooks/useFileDrop'
import { isDoc } from '@/lib/fileType'
import { usePropertyFiles } from '@/hooks/usePropertyFiles'
import { useAppSlice } from '@/store/appStore'
import { confirmAction } from '@/lib/confirm'
import FilePreviewModal from '@/components/ui/FilePreviewModal'
import RetryState from '@/components/ui/RetryState'
import { IconFile, IconPlus, IconTrash, IconEye } from '@/components/Icons'
import type { PropertyFile } from '@/types'
import { tr } from '@/lib/i18n'
import { useLeaveConfirm } from '@/lib/leaveGuard'
import { useClosingConfirmation } from '@/hooks/useTelegram'

interface FilesListProps {
  propertyId: string
  isOwner: boolean
}

function formatBytes(bytes: number): string {
  if (bytes < 1024)        return `${bytes} B`
  if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`
}

function FileBadge({ mime }: { mime: string }) {
  const isPdf = mime === 'application/pdf'
  return (
    <div style={{
      width: 38, height: 38, borderRadius: 'var(--r-xs)',
      display: 'flex', flexDirection: 'column',
      alignItems: 'center', justifyContent: 'center',
      background: isPdf ? 'var(--file-pdf-bg)' : 'var(--info-bg)',
      border: 'none',
      flexShrink: 0, gap: 1,
    }}>
      <IconFile size={14} color={isPdf ? 'var(--file-pdf)' : 'var(--info)'} />
      <span style={{
        fontSize: 'var(--fs-cap3)', fontWeight: 'var(--fw-heavy)', letterSpacing: '.02em',
        // Текст — світлішим `-fg` тону (як у тонованих бейджах): основний тон на
        // власній заливці давав 3.85:1 — заміряно, коли обхід уперше побачив файли.
        color: isPdf ? 'var(--err-fg)' : 'var(--info-fg)', lineHeight: 1,
      }}>
        {isPdf ? 'PDF' : 'DOC'}
      </span>
    </div>
  )
}

export default function FilesList({ propertyId, isOwner }: FilesListProps) {
  const { files, loading, loadError, uploading, uploadProgress, currentUploadFile, fetchFiles, uploadFiles, deleteFile, getSignedUrl, maxFiles } =
    usePropertyFiles(propertyId)
  const { showToast } = useAppSlice('showToast')
  const fileInputRef = useRef<HTMLInputElement>(null)
  const [openingId, setOpeningId]   = useState<string | null>(null)
  const [previewFile, setPreviewFile] = useState<{ url: string; mime: string; name: string } | null>(null)
  // Опенер переглядача запамʼятовується ТУТ: на час запиту кнопка `disabled` і
  // втрачає фокус ще до відкриття, тож сам переглядач опенера вже не бачить.
  const previewOpener = useRef<HTMLElement | null>(null)

  useEffect(() => { fetchFiles() }, [fetchFiles])

  async function runUpload(picked: File[]) {
    if (!picked.length) return
    // Успіх — УМОВНИЙ. Стор тримає рівно один тост, тож беззастережне
    // «завантажено» затирало повідомлення, яке щойно надіслав `onError`:
    // користувач, чий файл відхилили за форматом, читав протилежне тому,
    // що сталось.
    const { uploaded, failed } = await uploadFiles(picked, msg =>
      showToast({ type: 'error', title: tr('Помилка завантаження'), subtitle: msg })
    )
    if (uploaded === 0) return                 // помилку вже показали
    if (failed > 0) {
      showToast({
        type: 'error', title: tr('Завантажено {0} з {1}', uploaded, uploaded + failed),
        subtitle: tr('Решта не пройшла — перевірте формат і розмір'),
      })
      return
    }
    showToast({ type: 'success', title: tr('Файл(и) завантажено') })
  }

  async function handleUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const picked = Array.from(e.target.files ?? [])
    e.target.value = ''
    await runUpload(picked)
  }


  async function handlePreview(file: PropertyFile) {
    setOpeningId(file.id)
    try {
      const url = await getSignedUrl(file.storage_path)
      if (!url) { showToast({ type: 'error', title: tr('Не вдалося відкрити файл') }); return }
      setPreviewFile({ url, mime: file.mime_type, name: file.file_name })
    } finally {
      setOpeningId(null)
    }
  }

  async function handleDelete(file: PropertyFile) {
    const ok = await confirmAction({
      title: tr('Видалити файл?'),
      message: tr('«{0}» буде видалено назавжди.', file.file_name),
      confirmLabel: tr('Видалити'),
      destructive: true,
    })
    if (!ok) return
    const removed = await deleteFile(file.id, file.storage_path, msg =>
      showToast({ type: 'error', title: tr('Помилка видалення'), subtitle: msg })
    )
    // Той самий клас: заблокований RLS DELETE лишав файл у списку, а тост
    // казав «Файл видалено» поверх щойно показаної помилки.
    if (removed) showToast({ type: 'success', title: tr('Файл видалено') })
  }

  const canUpload = isOwner && files.length < maxFiles && !uploading
  // Вихід з обʼєкта посеред завантаження документів — спершу питання; після
  // згоди хук зупиняє партію. Гард — `upload-interrupt.spec.ts`.
  useLeaveConfirm(uploading, () => ({
    title: tr('Файли ще завантажуються'),
    message: tr('Збережені лишаться, решта не завантажиться.'),
    confirmLabel: tr('Зупинити'),
  }))
  useClosingConfirmation(uploading)

  // Той САМИЙ предикат, що й у завантажувача (`lib/fileType`). Доти вони були
  // різні, і застосунок суперечив сам собі: зона приймала .docx по розширенню,
  // а завантажувач одразу відхиляв його по порожньому MIME.
  const docDrop = useFileDrop({
    disabled: !canUpload,
    accept: isDoc,
    onFiles: (files) => { void runUpload(files) },
    onRejected: () => showToast({ type: 'error', title: tr('Формат не підтримується'), subtitle: tr('Перетягніть PDF або Word') }),
  })

  return (
    <>
      {/* ── Section header ── лише коли під ним щось є: порожню секцію пояснює
          сама пігулка «Завантажити файл», заголовок над нею — зайвий поверх. */}
      {(loading || loadError || uploading || files.length > 0) && <div className="over">
        <span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}>
          <IconFile size={14} color="var(--violet)" />
          {tr('Файли')}
          {files.length > 0 && (
            <span className="ps-count">{files.length}/{maxFiles}</span>
          )}
        </span>
        {canUpload && files.length > 0 && (
          <button className="ps-link" onClick={() => fileInputRef.current?.click()}>
            <IconPlus size={12} />{tr('Додати')}
          </button>
        )}
      </div>}

      {/* Збій ЗАВАНТАЖЕННЯ — окремо від «файлів немає». */}
      {!loading && loadError && !uploading && (
        <RetryState subtitle={tr('Не вдалося завантажити документи')} onRetry={fetchFiles} />
      )}

      {/* ── Empty state ── */}
      {!loading && !loadError && files.length === 0 && !uploading && (
        <div
          className={`drop-zone ps-empty-files${docDrop.dropping ? ' dropping' : ''}`}
          {...docDrop.dropProps}
          style={{ margin: '0 var(--g3) var(--g4)' }}
        >
          {isOwner ? (
            <>
              <button className="ps-act ps-act-wide" onClick={() => fileInputRef.current?.click()}>
                <IconPlus size={14} /><span>{tr('Завантажити файл')}</span>
              </button>
              <p>{tr('PDF або Word, до 20 МБ')}</p>
            </>
          ) : (
            <p>{tr('Файли ще не додані')}</p>
          )}
        </div>
      )}

      {/* ── Skeleton ── */}
      {loading && (
        <div style={{ margin: '0 var(--g3) var(--g4)', display: 'flex', flexDirection: 'column', gap: 'var(--g1-5)' }}>
          {[1, 2].map(i => (
            <div key={i} className="skel" style={{ height: 58, borderRadius: 'var(--r-lg)' }} />
          ))}
        </div>
      )}

      {/* ── File rows ── */}
      {!loading && (files.length > 0 || uploading) && (
        <div
          className={`drop-zone ps-files${docDrop.dropping ? ' dropping' : ''}`}
          {...docDrop.dropProps}
        >
          {files.map(file => (
            <div key={file.id} className="ps-surf ps-file">
              <FileBadge mime={file.mime_type} />

              <div style={{ flex: 1, minWidth: 0 }}>
                <div className="ps-file-n">
                  {file.file_name}
                </div>
                <div className="ps-file-s">
                  {formatBytes(file.file_size)}
                </div>
              </div>

              {/* Preview */}
              <button
                onClick={(e) => { previewOpener.current = e.currentTarget; void handlePreview(file) }}
                disabled={openingId === file.id}
                className="ps-ib"
                aria-label={tr('Переглянути «{0}»', file.file_name)}
              >
                {openingId === file.id
                  ? <div className="loader" style={{ width: 14, height: 14, borderWidth: 2 }} />
                  : <IconEye size={14} />
                }
              </button>

              {/* Delete (owner only) */}
              {isOwner && (
                <button
                  onClick={() => void handleDelete(file)}
                  className="ps-ib"
                  aria-label={tr('Видалити «{0}»', file.file_name)}
                  style={{ color: 'var(--err)' }}
                >
                  <IconTrash size={14} />
                </button>
              )}
            </div>
          ))}

          {/* Upload progress row */}
          {uploading && uploadProgress && (
            <div className="ps-surf ps-file">
              <div className="loader" style={{ width: 16, height: 16, borderWidth: 2, flexShrink: 0 }} />
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ fontSize: 'var(--fs-cap1)', fontWeight: 'var(--fw-semi)', color: 'var(--info)', marginBottom: 'var(--g1)' }}>
                  {tr('Завантаження')}{' '}{uploadProgress.done + 1}/{uploadProgress.total}
                </div>
                {currentUploadFile && (
                  <div style={{ fontSize: 'var(--fs-cap2)', color: 'var(--t3)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {currentUploadFile}
                  </div>
                )}
                {/* Progress bar */}
                {/* scaleX, а не width: рух ширини перераховує лейаут щокадру (той самий
                    фікс, що й у `progressFill`); трек клiпає, тож кути смуги не важать. */}
                <div style={{ marginTop: 'var(--g1-5)', height: 3, borderRadius: 2, background: 'var(--glass-2)', overflow: 'hidden' }}>
                  <div style={{
                    height: '100%',
                    background: 'linear-gradient(90deg,#7AB3FF,#a78bfa)',
                    transform: `scaleX(${uploadProgress.total ? uploadProgress.done / uploadProgress.total : 0})`,
                    transformOrigin: 'left center',
                    transition: 'transform .25s ease',
                  }} />
                </div>
              </div>
            </div>
          )}

          {/* Add more row */}
          {isOwner && files.length < maxFiles && !uploading && (
            <button className="ps-act" onClick={() => fileInputRef.current?.click()}>
              <IconPlus size={14} /><span>{tr('Додати ще файл')}</span>
            </button>
          )}

          {files.length >= maxFiles && (
            <div style={{ fontSize: 'var(--fs-cap2)', color: 'var(--t3)', textAlign: 'center', padding: 'var(--g1) 0 2px' }}>
              {tr('Досягнуто ліміту {0} файлів', maxFiles)}
            </div>
          )}
        </div>
      )}

      {/* Hidden file input */}
      {isOwner && (
        <input
          aria-label={tr('Додати документ')}
          ref={fileInputRef}
          type="file"
          accept=".pdf,.doc,.docx"
          multiple
          style={{ display: 'none' }}
          onChange={handleUpload}
        />
      )}

      {/* ── File preview (inline, no external browser) ── */}
      {previewFile && (
        <FilePreviewModal
          url={previewFile.url}
          mime={previewFile.mime}
          name={previewFile.name}
          onClose={() => { setPreviewFile(null); requestAnimationFrame(() => previewOpener.current?.focus({ preventScroll: true })) }}
        />
      )}

    </>
  )
}
