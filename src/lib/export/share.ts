// ── save / share generated file on mobile ────────────────────────────────────

export const XLSX_MIME = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
export const CSV_MIME = 'text/csv;charset=utf-8'

/**
 * ЄДИНИЙ шлях віддачі згенерованого файлу — і він мусить бути єдиним.
 *
 * Webview Telegram ІГНОРУЄ атрибут `download`: замість збереження він просто
 * переходить на blob-URL. Для .xlsx це означає, що користувач бачив вміст
 * ZIP-контейнера (`xl/worksheets/sheet1.xml`, `xl/styles.xml`…) сирим текстом
 * прямо в застосунку — скріншот власника. PDF цього не мав лише тому, що йшов
 * через Web Share API; Excel зберігався `XLSX.writeFile()`, який усередині
 * клацає той самий мертвий `<a download>`.
 *
 * Тому обидва формати тепер ідуть сюди: спершу нативний шит «Поділитись»
 * (там є «Зберегти у Файли»), і лише як фолбек для десктопа — прямий лінк.
 */
export async function shareFile(blob: Blob, fileName: string, mimeType: string) {
  const file = new File([blob], fileName, { type: mimeType })
  if (
    typeof navigator !== 'undefined' &&
    typeof navigator.share === 'function' &&
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (navigator as any).canShare?.({ files: [file] })
  ) {
    await navigator.share({ files: [file], title: fileName.replace(/\.[^.]+$/, '') })
    return
  }
  // Fallback: direct download (desktop / unsupported)
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = fileName
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  setTimeout(() => URL.revokeObjectURL(url), 5000)
}
