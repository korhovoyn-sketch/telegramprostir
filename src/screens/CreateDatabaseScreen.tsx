'use client'

import { useState, useEffect } from 'react'
import { useAppSlice } from '@/store/appStore'
import { hapticSelection, hapticNotify } from '@/lib/telegram'
import { offlineGuard } from '@/lib/offline'
import { useDatabases } from '@/hooks/useDatabases'
import Header from '@/components/ui/Header'
import { IconCheck, IconMapPin, IconBuilding, IconLayoutGrid, IconAdjustments, IconEye, IconEdit, IconUser, GlassDbIcon } from '@/components/Icons'
import { DB_COLORS, scrollFocusedIntoView } from '@/lib/utils'
import type { DatabaseType } from '@/types'
import { tr } from '@/lib/i18n'
import { useClosingConfirmation } from '@/hooks/useTelegram'
import { useLeaveGuard } from '@/lib/leaveGuard'

const TYPES = (): { id: DatabaseType; label: string; desc: string; neon: 'blue' | 'green' | 'pink' | 'orange' | 'teal' | 'purple' }[] => ([
  { id: 'business_center', label: tr('Бізнес-центр'), desc: tr('Офіси з нумерацією'), neon: 'blue' },
  { id: 'residential', label: tr('ЖК'), desc: tr('Квартири, пентхауси'), neon: 'green' },
  { id: 'retail', label: tr('Рітейл'), desc: tr('Магазини, бутики'), neon: 'pink' },
  { id: 'warehouse', label: tr('Склади'), desc: tr('Логістика'), neon: 'orange' },
  { id: 'individual', label: tr('Приватне'), desc: tr('Будинки, ділянки'), neon: 'teal' },
  { id: 'parking', label: tr('Паркінг'), desc: tr('Паркувальні місця'), neon: 'purple' },
])

const COLOR_NAMES = Object.keys(DB_COLORS)
const COLOR_LABELS = (): Record<string, string> => ({
  purple: tr('Фіолетовий'), blue: tr('Синій'), green: tr('Зелений'),
  orange: tr('Помаранчевий'), pink: tr('Рожевий'), teal: tr('Бірюзовий'),
})

export default function CreateDatabaseScreen() {
  const { screenParams, databases, backThenReplace } = useAppSlice('screenParams', 'databases', 'backThenReplace')
  const { createDatabase, updateDatabase, loading } = useDatabases()

  const editId = screenParams.dbId
  const isEdit = !!editId
  const existing = databases.find((d) => d.id === editId)

  useClosingConfirmation()

  const [name, setName] = useState('')
  const [address, setAddress] = useState('')
  const [type, setType] = useState<DatabaseType | null>(null)
  const [color, setColor] = useState('purple')
  const [landlord, setLandlord] = useState('')
  useLeaveGuard({ name, address, type, color, landlord })

  useEffect(() => {
    if (isEdit && existing) {
      setName(existing.name)
      setAddress(existing.address ?? '')
      setType(existing.type)
      setColor(existing.color)
      setLandlord(existing.landlord_name ?? '')
    }
  }, [isEdit, existing])

  const canCreate = name.trim().length > 0 && type !== null

  async function handleSave() {
    if (!canCreate || !type) return
    if (offlineGuard()) return
    // Порожнє поле — це `null`, а НЕ `undefined`: `JSON.stringify` викидає
    // ключі з `undefined`, тож очищена адреса просто не доїжджала до PATCH —
    // колонка лишалась старою, а тост казав «Базу оновлено». Сусідній
    // `landlord_name` уже писався правильно, тобто правило знали й застосували
    // лише до нової колонки. Той самий клас лікує `blank()` у формі обʼєкта.
    const payload = {
      name: name.trim(),
      address: address.trim() || null,
      type,
      color,
      landlord_name: landlord.trim() || null,
    }
    if (isEdit && editId) {
      // Той самий клас, що у формі обʼєкта: раніше результат ігнорувався і
      // хаптик успіху спрацьовував ДО запиту, тож на невдалому збереженні
      // користувача викидало на список обʼєктів зі СТАРОЮ назвою бази.
      const ok = await updateDatabase(editId, payload)
      if (!ok) return
      hapticNotify('success')
      backThenReplace('db-objects', { dbId: editId })
    } else {
      // Хаптик — ПІСЛЯ відповіді: раніше рука відчувала «створено» ще до
      // того, як сервер про це дізнався, і так само на невдалому створенні.
      const created = await createDatabase(payload)
      if (created) hapticNotify('success')
    }
  }

  return (
    <div className="scr bg-purple">
      <Header title={isEdit ? tr('Редагувати базу') : tr('Нова база')} backLabel={isEdit ? tr('Назад') : tr('Бази')} />

      <div className="body has-flow-cta" onFocusCapture={scrollFocusedIntoView}>
        {/* Name & address */}
        <div className="over"><span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconBuilding size={14} color="var(--info)" />{tr('Основне')}</span></div>
        <div className="fg glass-s" style={{ margin: '0 var(--g3) var(--g4)' }}>
          <div className="fr">
            <span className="fr-l" style={{ display: 'flex', alignItems: 'center', gap: 5 }}><IconEdit size={14} color="var(--t3)" />{tr('Назва')}</span>
            <input
              aria-label={tr('Назва бази')}
              className="fr-i"
              placeholder={tr('БЦ Олімп')}
              value={name}
              onChange={(e) => setName(e.target.value)}
              maxLength={100}
              autoFocus
            />
          </div>
          <div className="fr">
            <span className="fr-l" style={{ display: 'flex', alignItems: 'center', gap: 5 }}><IconMapPin size={14} color="var(--t3)" />{tr('Адреса')}</span>
            <input
              aria-label={tr('Адреса бази')}
              className="fr-i"
              placeholder={tr('Хрещатик 22')}
              value={address}
              onChange={(e) => setAddress(e.target.value)}
              maxLength={200}
            />
          </div>
          {/* Орендодавець БАЗИ — дефолт на всі її обʼєкти; кожен може
              перевизначити своїм значенням (064). */}
          <div className="fr">
            <span className="fr-l" style={{ display: 'flex', alignItems: 'center', gap: 5 }}><IconUser size={14} color="var(--t3)" />{tr('Орендодавець')}</span>
            <input
              aria-label={tr('Орендодавець бази')}
              className="fr-i"
              placeholder={tr('ТОВ або ФОП')}
              value={landlord}
              onChange={(e) => setLandlord(e.target.value)}
              maxLength={200}
            />
          </div>
        </div>

        {/* Type selection */}
        <div className="over"><span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconLayoutGrid size={14} color="var(--violet)" />{tr('Тип нерухомості')}</span></div>
        <div className="type-grid" role="radiogroup" aria-label={tr('Тип нерухомості')}>
          {TYPES().map((t) => (
            <button
              type="button"
              key={t.id}
              role="radio"
              aria-checked={type === t.id}
              className={`type-card ${type === t.id ? 'sel' : ''}`}
              onClick={() => { hapticSelection(); setType(t.id) }}
            >
              <GlassDbIcon type={t.id} color={t.neon} size={32} />
              <span className="type-n">{t.label}</span>
              <span className="type-s">{t.desc}</span>
            </button>
          ))}
        </div>

        {/* Color */}
        <div className="over"><span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconAdjustments size={14} color="#fb923c" />{tr('Колір мітки')}</span></div>
        <div className="color-row" role="radiogroup" aria-label={tr('Колір мітки')}>
          {COLOR_NAMES.map((c) => (
            <button
              type="button"
              key={c}
              role="radio"
              aria-checked={color === c}
              aria-label={COLOR_LABELS()[c] ?? c}
              className={`color-c ${color === c ? 'sel' : ''}`}
              style={{ background: DB_COLORS[c] }}
              onClick={() => { hapticSelection(); setColor(c) }}
            >
              {/* ✓ на вибраній: біла обводка слабко читається на світлих градієнтах */}
              {color === c && (
                <span style={{ position: 'absolute', inset: 0, display: 'flex', alignItems: 'center', justifyContent: 'center', filter: 'drop-shadow(0 1px 2px rgba(0,0,0,.45))' }}>
                  <IconCheck size={16} color="var(--t1)" />
                </span>
              )}
            </button>
          ))}
        </div>

        {/* Preview */}
        {name && type && (
          <div style={{ margin: 'var(--g2) var(--g3) 80px' }}>
            <div className="over" style={{ paddingTop: 'var(--g3)' }}><span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconEye size={14} color="var(--t3)" />{tr('Попередній вигляд')}</span></div>
            <div className="row glass-s">
              <GlassDbIcon type={type ?? undefined} color={color} size={32} />
              <div className="row-mn">
                <div className="row-t">{name}</div>
                <div className="row-s">
                  <span className="fresh"><span className="fdot" />{tr('сьогодні')}</span>
                  <span>·</span>
                  <span>{TYPES().find(t => t.id === type)?.label}</span>
                </div>
              </div>
              <span className="bdg bdg-info">{tr('0 об.')}</span>
            </div>
          </div>
        )}
        {/* CTA — у ПОТОЦІ тіла, а не окремим блоком під ним: інакше вона лежить
            у смузі голого градієнта, і при відкритій клавіатурі над нею проявляється
            шов на межі панелі форми. */}
        <button
          className={`mbtn success mbtn-flow ${!canCreate || loading ? 'disabled' : ''} ${loading ? 'is-loading' : ''}`}
          onClick={handleSave}
          disabled={!canCreate || loading}
          aria-busy={loading}
        >
          {isEdit ? tr('Зберегти зміни') : tr('Створити базу')}
        </button>

      </div>
    </div>
  )
}
