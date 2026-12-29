/**
 * Copy a link to the clipboard and report whether it actually succeeded.
 * Telegram's webview (and any non-secure context) may lack navigator.clipboard,
 * so we fall back to a hidden textarea + execCommand. Callers must branch the
 * toast on the returned boolean — never show "copied" unconditionally.
 */
export async function copyLink(url: string): Promise<boolean> {
  try {
    if (navigator.clipboard) {
      await navigator.clipboard.writeText(url)
      return true
    }
  } catch { /* fall through to legacy path */ }

  // Прибирання — у finally: execCommand кидає в частині вебвʼю, і тоді невидимий
  // textarea лишався в DOM назавжди, по одному на кожну спробу.
  const ta = document.createElement('textarea')
  try {
    ta.value = url
    ta.setAttribute('readonly', '')
    ta.style.position = 'fixed'
    ta.style.opacity = '0'
    document.body.appendChild(ta)
    ta.select()
    return document.execCommand('copy')
  } catch {
    return false
  } finally {
    ta.remove()
  }
}
