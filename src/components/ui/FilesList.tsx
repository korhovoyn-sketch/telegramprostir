'use client'

import { useEffect, useRef, useState } from 'react'
import { useFileDrop } from '@/hooks/useFileDrop'
import { isDoc } from '@/lib/fileType'
import { usePropertyFiles } from '@/hooks/usePropertyFiles'
import { useAppSlice } from '@/store/appStore'
import { confirmAction } from '@/lib/confirm'
import FilePreviewModal from '@/components/ui/FilePreviewModal'
import RetryState from '@/components/ui/RetryState'
import { IconFile, IconPlus, IconTrash, IconEye, IconCloudUpload } from '@/components/Icons'
import type { PropertyFile } from '@/types'
import { tr } from '@/lib/i18n'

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
      border: `.5px solid ${isPdf ? 'var(--file-pdf-bd)' : 'var(--info-bd)'}`,
      flexShrink: 0, gap: 1,
    }}>
      <IconFile size={14} color={isPdf ? 'var(--file-pdf)' : 'var(--info)'} />
      <span style={{
        fontSize: 8, fontWeight: 'var(--fw-heavy)', letterSpacing: '.04em',
        color: isPdf ? 'var(--file-pdf)' : 'var(--info)', lineHeight: 1,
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
      {/* ── Section header ── */}
      <div className="over">
        <span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}>
          <IconFile size={14} color="var(--violet)" />
          {tr('Файли')}
          {files.length > 0 && (
            <span style={{
              fontSize: 'var(--fs-cap2)', fontWeight: 'var(--fw-semi)', color: 'var(--t3)',
              background: 'var(--glass-2)', borderRadius: 8, padding: '1px var(--g1-5)',
            }}>
              {files.length}/{maxFiles}
            </span>
          )}
        </span>
        {canUpload && (
          <button
            onClick={() => fileInputRef.current?.click()}
            style={{
              display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 'var(--g1)',
              background: 'var(--info-bg)',
              border: '.5px solid rgba(122,179,255,.3)',
              // minHeight — комфортна ціль тапу (було 22px, нижче за WCAG-мінімум)
              borderRadius: 'var(--r-xs)', padding: '0 var(--g3)', minHeight: 32,
              color: 'var(--info)', fontSize: 'var(--fs-cap1)', fontWeight: 'var(--fw-semi)', cursor: 'pointer',
            }}
          >
            <IconPlus size={12} />{tr('Додати')}
          </button>
        )}
      </div>

      {/* Збій ЗАВАНТАЖЕННЯ — окремо від «файлів немає». */}
      {!loading && loadError && !uploading && (
        <RetryState subtitle={tr('Не вдалося завантажити документи')} onRetry={fetchFiles} />
      )}

      {/* ── Empty state ── */}
      {!loading && !loadError && files.length === 0 && !uploading && (
        <div
          className={`drop-zone${docDrop.dropping ? ' dropping' : ''}`}
          {...docDrop.dropProps}
          style={{
            margin: '0 var(--g3) var(--g4)',
            border: '.5px dashed rgba(255,255,255,.18)',
            borderRadius: 'var(--r-md)', padding: '18px var(--g4)',
            display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 'var(--g2)',
          }}
        >
          <IconCloudUpload size={26} color="var(--t4)" />
          <div style={{ fontSize: 'var(--fs-foot)', color: 'var(--t3)', textAlign: 'center', lineHeight: 1.4 }}>
            {isOwner
              ? tr('Додайте PDF або Word файли (до {0} шт., макс. 20 МБ) — або перетягніть їх сюди', maxFiles)
              : tr('Файли ще не додані')}
          </div>
          {isOwner && (
            <button
              onClick={() => fileInputRef.current?.click()}
              style={{
                marginTop: 'var(--g1)', background: 'var(--glass-2)', border: 'var(--bd)',
                borderRadius: 'var(--r-pill)', color: 'var(--t1)',
                fontSize: 'var(--fs-foot)', fontWeight: 'var(--fw-semi)', padding: 'var(--g2) var(--g5)', cursor: 'pointer',
                display: 'flex', alignItems: 'center', gap: 'var(--g1-5)',
              }}
            >
              <IconPlus size={14} />{tr('Завантажити файл')}
            </button>
          )}
        </div>
      )}

      {/* ── Skeleton ── */}
      {loading && (
        <div style={{ margin: '0 var(--g3) var(--g4)', display: 'flex', flexDirection: 'column', gap: 'var(--g1-5)' }}>
          {[1, 2].map(i => (
            <div key={i} className="skel" style={{ height: 58, borderRadius: 'var(--r-sm)' }} />
          ))}
        </div>
      )}

      {/* ── File rows ── */}
      {!loading && (files.length > 0 || uploading) && (
        <div
          className={`drop-zone${docDrop.dropping ? ' dropping' : ''}`}
          {...docDrop.dropProps}
          style={{ margin: '0 var(--g3) var(--g4)', display: 'flex', flexDirection: 'column', gap: 'var(--g1-5)' }}
        >
          {files.map(file => (
            <div key={file.id} style={{
              display: 'flex', alignItems: 'center', gap: 'var(--g2-5)',
              padding: '9px var(--g3)', borderRadius: 'var(--r-sm)',
              background: 'var(--glass-1)', border: 'var(--bd)',
            }}>
              <FileBadge mime={file.mime_type} />

              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{
                  fontSize: 'var(--fs-foot)', fontWeight: 'var(--fw-semi)', color: 'var(--t1)',
                  overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap',
                }}>
                  {file.file_name}
                </div>
                <div style={{ fontSize: 'var(--fs-cap2)', color: 'var(--t3)', marginTop: 2 }}>
                  {formatBytes(file.file_size)}
                </div>
              </div>

              {/* Preview */}
              <button
                onClick={() => handlePreview(file)}
                disabled={openingId === file.id}
                style={{
                  width: 32, height: 32, borderRadius: '50%',
                  background: 'var(--glass-2)', border: 'var(--bd)',
                  display: 'flex', alignItems: 'center', justifyContent: 'center',
                  cursor: 'pointer', color: 'var(--t2)', flexShrink: 0,
                  opacity: openingId === file.id ? 0.5 : 1, transition: 'opacity .15s',
                }}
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
                  style={{
                    width: 32, height: 32, borderRadius: '50%',
                    background: 'var(--glass-2)', border: 'var(--bd)',
                    display: 'flex', alignItems: 'center', justifyContent: 'center',
                    cursor: 'pointer', color: 'var(--err)', flexShrink: 0,
                  }}
                >
                  <IconTrash size={14} />
                </button>
              )}
            </div>
          ))}

          {/* Upload progress row */}
          {uploading && uploadProgress && (
            <div style={{
              display: 'flex', alignItems: 'center', gap: 'var(--g2-5)',
              padding: 'var(--g2-5) var(--g3)', borderRadius: 'var(--r-sm)',
              background: 'var(--info-bg)',
              border: '.5px solid rgba(122,179,255,.25)',
            }}>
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
                <div style={{ marginTop: 'var(--g1-5)', height: 3, borderRadius: 2, background: 'var(--glass-2)' }}>
                  <div style={{
                    height: '100%', borderRadius: 2,
                    background: 'linear-gradient(90deg,#7AB3FF,#a78bfa)',
                    width: `${Math.round((uploadProgress.done / uploadProgress.total) * 100)}%`,
                    transition: 'width .25s ease',
                  }} />
                </div>
              </div>
            </div>
          )}

          {/* Add more row */}
          {isOwner && files.length < maxFiles && !uploading && (
            <button
              onClick={() => fileInputRef.current?.click()}
              style={{
                display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 'var(--g1-5)',
                padding: '9px var(--g3)', borderRadius: 'var(--r-sm)',
                border: '.5px dashed rgba(255,255,255,.2)',
                background: 'transparent', color: 'var(--t3)',
                fontSize: 'var(--fs-foot)', fontWeight: 'var(--fw-med)', cursor: 'pointer',
              }}
            >
              <IconPlus size={14} />{tr('Додати ще файл')}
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
          onClose={() => setPreviewFile(null)}
        />
      )}

    </>
  )
}
