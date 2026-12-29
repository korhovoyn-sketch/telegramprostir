'use client'

import { useState } from 'react'
import { useAppStore } from '@/store/appStore'
import { useAuth } from '@/hooks/useAuth'
import { IconBuildingSkyscraper, IconUser, IconCheck } from '@/components/Icons'
import type { UserRole } from '@/types'
import { tr } from '@/lib/i18n'
import { onActivateKey } from '@/lib/pressable'

export default function RoleSelectScreen() {
  const [role, setRole] = useState<UserRole | null>(null)
  const [loading, setLoading] = useState(false)
  const { updateProfile } = useAuth()
  const navigateRoot = useAppStore((s) => s.navigateRoot)

  async function handleContinue() {
    if (!role) return
    setLoading(true)
    const ok = await updateProfile({ role }, true)
    setLoading(false)
    // navigateRoot, не navigate: роль уже закомічена в БД, тож «назад» до
    // role-select нікуди не веде — role-select сам у AUTH_SCREENS і
    // фільтрується з history в back(). navigate() лишав би history
    // непорожньою, і нативна кнопка Telegram «Назад» показувалась би й нічого
    // не робила на profile-setup і на кінцевому екрані онбордингу.
    if (ok) navigateRoot('profile-setup')
  }

  return (
    <div className="scr bg-purple">
      <div className="col-read" style={{ padding: 'calc(24px + var(--safe-top)) 0 0', textAlign: 'center' }}>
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
          {tr('Крок 1 з 2')}
        </div>
        <div className="display" style={{ textAlign: 'center' }}>{tr('Хто ти?')}</div>
        <div className="subt" style={{ textAlign: 'center', marginBottom: 'var(--g2)' }}>
          {tr('Обери роль — це визначить набір функцій')}
        </div>
      </div>

      {/* Радіогрупа: ПЕРШИЙ екран нового користувача, і з компʼютера без миші
          (Telegram Desktop) роль доти не вибиралась узагалі — картки були
          клікабельними <div> без ролі й фокуса. */}
      <div className="col-read" role="radiogroup" aria-label={tr('Роль')} style={{ padding: '16px var(--g3) 0' }}>
        {/* Owner card */}
        <div
          className={`glass${role === 'owner' ? '-d' : '-s'}`}
          style={{
            borderRadius: 'var(--r-lg)',
            padding: 'var(--g5)',
            marginBottom: 'var(--g3)',
            cursor: 'pointer',
            border: role === 'owner' ? '.5px solid rgba(120,180,255,.55)' : undefined,
            background: role === 'owner' ? 'var(--info-bg)' : undefined,
            boxShadow: role === 'owner' ? '0 0 0 2px rgba(34,158,217,.18) inset' : undefined,
            transition: 'background .18s var(--ease), border-color .18s var(--ease), box-shadow .18s var(--ease)',
          }}
          role="radio"
          aria-checked={role === 'owner'}
          tabIndex={0}
          onClick={() => setRole('owner')}
          onKeyDown={onActivateKey(() => setRole('owner'))}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 14, marginBottom: 'var(--g4)' }}>
            <div style={{
              width: 48,
              height: 48,
              borderRadius: 'var(--r-md)',
              background: 'linear-gradient(135deg,#7AB3FF,#5B7FE8)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              boxShadow: '0 6px 18px rgba(122,179,255,.36)',
            }}>
              <IconBuildingSkyscraper size={20} color="#fff" />
            </div>
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={{ fontSize: 'var(--fs-head)', fontWeight: 'var(--fw-bold)', color: 'var(--t1)', letterSpacing: '-.01em', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {tr('Власник')}
              </div>
              <div style={{ fontSize: 'var(--fs-cap1)', color: 'var(--t3)', marginTop: 2, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {tr('Я здаю / продаю нерухомість')}
              </div>
            </div>
            {role === 'owner' && (
              <div style={{ marginLeft: 'auto', width: 24, height: 24, borderRadius: '50%', background: 'var(--info)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                <IconCheck size={16} color="var(--t1)" />
              </div>
            )}
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--g1-5)' }}>
            {[tr('Створюй бази і обʼєкти'), tr('Ділись QR з рієлторами'), tr('Переглядай аналітику')].map((f) => (
              <div key={f} style={{ display: 'flex', alignItems: 'center', gap: 'var(--g2)', fontSize: 'var(--fs-foot)', color: 'var(--t2)' }}>
                <IconCheck size={14} color="var(--ok)" />
                {f}
              </div>
            ))}
          </div>
        </div>

        {/* Realtor card */}
        <div
          className={`glass${role === 'realtor' ? '-d' : '-s'}`}
          style={{
            borderRadius: 'var(--r-lg)',
            padding: 'var(--g5)',
            cursor: 'pointer',
            border: role === 'realtor' ? '.5px solid rgba(255,122,184,.55)' : undefined,
            background: role === 'realtor' ? 'var(--pink-bg)' : undefined,
            boxShadow: role === 'realtor' ? '0 0 0 2px rgba(255,80,180,.14) inset' : undefined,
            transition: 'background .18s var(--ease), border-color .18s var(--ease), box-shadow .18s var(--ease)',
          }}
          role="radio"
          aria-checked={role === 'realtor'}
          tabIndex={0}
          onClick={() => setRole('realtor')}
          onKeyDown={onActivateKey(() => setRole('realtor'))}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 14, marginBottom: 'var(--g4)' }}>
            <div style={{
              width: 48,
              height: 48,
              borderRadius: 'var(--r-md)',
              background: 'linear-gradient(135deg,#FF7AB8,#C42378)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              boxShadow: '0 6px 18px rgba(196,35,120,.36)',
            }}>
              <IconUser size={20} color="#fff" />
            </div>
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={{ fontSize: 'var(--fs-head)', fontWeight: 'var(--fw-bold)', color: 'var(--t1)', letterSpacing: '-.01em', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {tr('Рієлтор')}
              </div>
              <div style={{ fontSize: 'var(--fs-cap1)', color: 'var(--t3)', marginTop: 2, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {tr('Я працюю з клієнтами')}
              </div>
            </div>
            {role === 'realtor' && (
              <div style={{ marginLeft: 'auto', width: 24, height: 24, borderRadius: '50%', background: 'var(--pink)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                <IconCheck size={16} color="var(--t1)" />
              </div>
            )}
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--g1-5)' }}>
            {[tr('Підписуйся на бази власників'), tr('Створюй підбірки для клієнтів'), tr('Зберігай обрані обʼєкти')].map((f) => (
              <div key={f} style={{ display: 'flex', alignItems: 'center', gap: 'var(--g2)', fontSize: 'var(--fs-foot)', color: 'var(--t2)' }}>
                <IconCheck size={14} color="var(--pink)" />
                {f}
              </div>
            ))}
          </div>
        </div>
      </div>

      <button
        className={`mbtn ${!role || loading ? 'disabled' : ''} ${loading ? 'is-loading' : ''}`}
        onClick={handleContinue}
        disabled={!role || loading}
        aria-busy={loading}
      >
        {tr('Продовжити →')}
      </button>
    </div>
  )
}
