'use client'

import { useState } from 'react'
import { useAppStore, useAppSlice } from '@/store/appStore'
import { useAuth } from '@/hooks/useAuth'
import { IconMail, IconPhone, IconTelegram, IconLock } from '@/components/Icons'
import { scrollFocusedIntoView } from '@/lib/utils'
import { EMAIL_MAX, PHONE_MAX, isValidEmail, isValidPhone } from '@/lib/contact'
import { tr } from '@/lib/i18n'
import { useClosingConfirmation } from '@/hooks/useTelegram'

export default function ProfileSetupScreen() {
  const user = useAppStore((s) => s.user)
  const { navigateRoot, showToast } = useAppSlice('navigateRoot', 'showToast')
  const { updateProfile, loading } = useAuth()

  const [email, setEmail] = useState(user?.email ?? '')
  const [phone, setPhone] = useState(user?.phone ?? '')

  useClosingConfirmation()

  const dest = user?.role === 'owner' ? 'empty-state' : 'realtor-dashboard'

  async function handleContinue() {
    const e = email.trim()
    const ph = phone.trim()
    if (e && !isValidEmail(e)) {
      showToast({ type: 'error', title: tr('Невірний email'), subtitle: tr('Перевірте формат адреси') })
      return
    }
    if (ph && !isValidPhone(ph)) {
      showToast({ type: 'error', title: tr('Невірний номер телефону'), subtitle: tr('Лише цифри, пробіли, +, - і дужки') })
      return
    }
    if (e || ph) {
      const ok = await updateProfile({ email: e || undefined, phone: ph || undefined }, true)
      if (!ok) return
    }
    navigateRoot(dest)
  }

  return (
    <div className="scr bg-purple" onFocusCapture={scrollFocusedIntoView}>
      {/* Scrollable content — padded so it doesn't hide behind the two bottom buttons */}
      <div className="body has-flow-cta">
        <div style={{ padding: 'calc(24px + var(--safe-top)) 0 0', textAlign: 'center' }}>
          <div style={{
            display: 'inline-block',
            padding: '5px 14px',
            background: 'var(--glass-1)',
            border: 'var(--bd)',
            borderRadius: 'var(--r-pill)',
            fontSize: 'var(--fs-cap1)',
            color: 'var(--t3)',
            fontWeight: 'var(--fw-semi)',
            letterSpacing: '.06em',
            textTransform: 'uppercase',
            marginBottom: 'var(--g4)',
          }}>
            {tr('Крок 2 з 2')}
          </div>
          <div className="display" style={{ textAlign: 'center' }}>{tr('Контакти')}</div>
          <div className="subt" style={{ textAlign: 'center', marginBottom: 'var(--g6)' }}>
            {tr('Необовʼязково — для сповіщень і звітів')}
          </div>
        </div>

        {/* Telegram data (locked) */}
        <div style={{ margin: '0 var(--g3) var(--g4)' }}>
          <div className="over"><span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconTelegram size={14} color="var(--info)" />{tr('Дані Telegram')}</span></div>
          <div className="fg glass-s">
            <div className="fr">
              <span className="fr-l">{tr('Імʼя')}</span>
              <span style={{ flex: 1, textAlign: 'right', color: 'var(--t3)', fontSize: 'var(--fs-note)' }}>
                {user?.first_name} {user?.last_name}
              </span>
              <IconLock size={12} color="var(--t4)" />
            </div>
            {user?.tg_username && (
              <div className="fr">
                <span className="fr-l">Username</span>
                <span style={{ flex: 1, textAlign: 'right', color: 'var(--t3)', fontSize: 'var(--fs-note)' }}>
                  @{user.tg_username}
                </span>
              </div>
            )}
          </div>
        </div>

        {/* Optional contacts */}
        <div style={{ margin: '0 var(--g3) var(--g4)' }}>
          <div className="over"><span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconPhone size={14} color="var(--ok-bright)" />{tr('Додаткові контакти')}</span></div>
          <div className="fg glass-s">
            <div className="fr">
              <IconMail size={16} color="var(--t3)" />
              <span className="fr-l">Email</span>
              <input
                aria-label="Email"
                className="fr-i"
                type="email"
                autoComplete="email"
                maxLength={EMAIL_MAX}
                placeholder="you@email.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
              />
            </div>
            <div className="fr">
              <IconPhone size={16} color="var(--t3)" />
              <span className="fr-l">{tr('Телефон')}</span>
              <input
                aria-label={tr('Телефон')}
                className="fr-i"
                type="tel"
                inputMode="tel"
                autoComplete="tel"
                maxLength={PHONE_MAX}
                placeholder="+380 67 000 0000"
                value={phone}
                onChange={(e) => setPhone(e.target.value)}
              />
            </div>
          </div>
        </div>
        <button
          className={`mbtn success mbtn-flow ${loading ? 'is-loading' : ''}`}
          onClick={handleContinue}
          disabled={loading}
          aria-busy={loading}
        >
          {tr('Почати роботу →')}
        </button>
        <button className="skip-btn" onClick={() => navigateRoot(dest)} disabled={loading}>
          {tr('Пропустити →')}
        </button>
      </div>
    </div>
  )
}
