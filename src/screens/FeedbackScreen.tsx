'use client'

import { useState } from 'react'
import { useAppSlice } from '@/store/appStore'
import Header from '@/components/ui/Header'
import AutoTextarea from '@/components/ui/AutoTextarea'
import { IconMessage } from '@/components/Icons'
import { offlineGuard } from '@/lib/offline'
import { hapticNotify } from '@/lib/telegram'
import { scrollFocusedIntoView } from '@/lib/utils'
import { logAppEvent } from '@/lib/appEvents'
import { getLang, tr } from '@/lib/i18n'
import { useLeaveGuard } from '@/lib/leaveGuard'
import { useFormDraft } from '@/lib/formDraft'
import { useAppStore } from '@/store/appStore'
import { useClosingConfirmation } from '@/hooks/useTelegram'

const MAX = 2000

/**
 * «Написати нам» — повідомлення лягає в базу (083), а не в чат бота.
 *
 * Бот на будь-який вільний текст відповідав довідкою й нічого не зберігав,
 * тож усе, що люди писали «нам», зникало. Форма — окремий екран, а не шит:
 * поле вводу живе лише на повноекранних маршрутах (див. CLAUDE.md, фаза 5).
 *
 * Фон — профілю (`bg-violet`), тому первинна дія синя: зелене скло на
 * фіолетовому читається оливковим (правило єдності системи).
 */
export default function FeedbackScreen() {
  const { back, showToast } = useAppSlice('back', 'showToast')
  const [text, setText] = useState('')
  const [busy, setBusy] = useState(false)
  const uid = useAppStore((s) => s.user?.id)
  const draft = useFormDraft({
    id: uid ? `${uid}:feedback` : null,
    values: { text },
    ready: true,
    apply: (v) => setText(v.text),
  })
  useLeaveGuard({ text }, true, { forceDirty: draft.restored, onDiscard: draft.discard })
  // Свайп униз закриває Mini App разом із набраним відгуком — спершу питаємо.
  useClosingConfirmation(text.trim().length > 0)

  const ready = text.trim().length > 0

  async function handleSend() {
    if (!ready || busy || offlineGuard()) return
    setBusy(true)
    const ok = await logAppEvent('feedback', 'profile', text.trim().slice(0, MAX), { lang: getLang() })
    setBusy(false)
    if (!ok) {
      showToast({ type: 'error', title: tr('Не вдалося надіслати'), subtitle: tr('Спробуйте ще раз за хвилину') })
      return
    }
    draft.clear()
    hapticNotify('success')
    showToast({ type: 'success', title: tr('Дякуємо!'), subtitle: tr('Повідомлення отримали') })
    back()
  }

  return (
    <div className="scr bg-violet">
      <Header title={tr('Написати нам')} onBack={back} />

      <div className="body has-flow-cta" onFocusCapture={scrollFocusedIntoView}>
        {draft.restored && (
          <div className="draft-note" role="status">
            <span className="draft-note-t">
              {tr('Чернетку відновлено')}
              <span className="draft-note-s">{tr('Незбережені зміни з минулого разу')}</span>
            </span>
            <button type="button" className="draft-note-act" onClick={draft.discard}>{tr('Скасувати зміни')}</button>
          </div>
        )}
        <div className="note-card glass-s">
          <IconMessage size={20} color="var(--info)" />
          <p>{tr('Що не працює або що покращити? Пишіть як є — ми читаємо кожне повідомлення. Відповімо в Telegram, якщо знадобиться уточнення.')}</p>
        </div>

        <div className="fg glass-s">
          <AutoTextarea
            value={text}
            maxLength={MAX}
            onChange={setText}
            placeholder={tr('Ваше повідомлення')}
            ariaLabel={tr('Ваше повідомлення')}
            minRows={6}
          />
        </div>

        <button
          className="mbtn mbtn-flow"
          disabled={!ready || busy}
          aria-busy={busy}
          onClick={() => void handleSend()}
        >
          {tr('Надіслати')}
        </button>
      </div>
    </div>
  )
}
