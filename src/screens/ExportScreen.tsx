'use client'

import { useState } from 'react'
import { useAppSlice } from '@/store/appStore'
import { offlineGuard } from '@/lib/offline'
import { supabase } from '@/lib/supabase'
import { stripOptionalSelect, withOptionalColumns } from '@/lib/optionalColumns'
import Header from '@/components/ui/Header'
import Toggle from '@/components/ui/Toggle'
import { IconFileExport, IconFile, IconAdjustments, IconChartBar, IconCheck } from '@/components/Icons'
import { currencySymbol, humanizeDbError } from '@/lib/utils'
import type { Property, Database } from '@/types'
import { tr } from '@/lib/i18n'
import { TEMPLATES, rgbCss } from '@/lib/export/theme'
import { EXPORT_SELECT } from '@/lib/export/select'
import { generatePDF } from '@/lib/export/pdf'
import { generateExcel } from '@/lib/export/xlsx'
import { generateCsv } from '@/lib/export/csvExport'
import { exportRows } from '@/lib/export/table'
import { useOwnerCurrency } from '@/hooks/useOwnerCurrency'
import { onActivateKey } from '@/lib/pressable'

const FORMATS = () => ([
  { id: 'pdf',   label: tr('PDF Документ'),   desc: tr('Брендований PDF — зберігається та шериться'), icon: <IconFile size={20} color="var(--info)" /> },
  { id: 'excel', label: tr('Excel таблиця'),   desc: tr('Аналітика, розрахунки — .xlsx'),               icon: <IconChartBar size={20} color="var(--ok-fg)" /> },
  // CSV існує не «для повноти», а щоб круговий рейс був справжнім: імпорт
  // читає CSV (парсинг XLSX у проєкті заборонений — див. `lib/csv.ts`), і поки
  // застосунок віддавав лише .xlsx, обіцянка «вивантажив → завантажив назад»
  // вимагала від користувача перезберегти файл в Excel.
  { id: 'csv',   label: tr('CSV таблиця'),     desc: tr('Для імпорту назад у застосунок'),              icon: <IconFileExport size={20} color="var(--violet)" /> },
])

// ── Screen component ──────────────────────────────────────────────────────────

export default function ExportScreen() {
  const { screenParams, showToast, user, databases } = useAppSlice('screenParams', 'showToast', 'user', 'databases')
  const { dbId } = screenParams
  const [format, setFormat]           = useState('pdf')
  const [template, setTemplate]       = useState('classic')
  const [onlyFree, setOnlyFree]       = useState(false)
  const [contacts, setContacts]       = useState(true)
  const [loading, setLoading]         = useState(false)

  const db = databases.find(d => d.id === dbId)
  const cur = useOwnerCurrency(dbId, db?.owner_id)  // експорт редактора — у валюті власника (080)

  async function handleExport() {
    if (!dbId) { showToast({ type: 'error', title: tr('Не вказано базу') }); return }
    if (offlineGuard(tr('Експорт недоступний офлайн'))) return
    setLoading(true)
    try {
      const { data: propertiesRaw, error } = await withOptionalColumns((pre) => supabase
        .from('properties')
        // share_token deliberately NOT selected: exported files travel outside
        // the app and must never carry live share credentials.
        //
        // `area_basis` тут ОБОВʼЯЗКОВИЙ, і його відсутність була грошовим
        // дефектом: `basisArea()` при `undefined` мовчки падає на РОЗРАХУНКОВУ
        // площу, тож обʼєкт, якому власник задав базою корисну, рахувався в
        // документі по іншій площі, ніж у застосунку. На 100/120 м² і $18/м²
        // це $1 800 на екрані проти $2 160 у PDF — 20% розбіжності у файлі,
        // який власник надсилає клієнту, без жодного натяку.
        .select(pre ? stripOptionalSelect(EXPORT_SELECT) : EXPORT_SELECT)
        .eq('db_id', dbId)
        // Порядок мусить збігатися з застосунком (`useProperties` — sort_order),
        // інакше ручний «Змінити порядок» на документ не впливає ВЗАГАЛІ, а
        // лексикографічне сортування ще й ставить «Офіс 10» перед «Офіс 2».
        // Той самий клас міграція 040 вже виправила для публічної /v.
        .order('sort_order', { ascending: true })
        .order('created_at', { ascending: true }))

      if (error) throw error
      const properties = (propertiesRaw ?? []) as unknown as Property[]

      // Nothing to export — a file with 0 rows is pointless. Tell the user
      // instead of downloading an empty PDF/Excel.
      const exportable = exportRows(properties, onlyFree)
      if (exportable.length === 0) {
        showToast({ type: 'error', title: tr('Немає обʼєктів для експорту'), subtitle: onlyFree ? tr('У базі немає вільних обʼєктів') : tr('Спершу додайте обʼєкти до бази') })
        return
      }

      const dbRecord = db ?? ({ name: tr('База'), type: 'business_center', color: 'purple' } as Database)

      if (format === 'pdf') {
        await generatePDF({
          db: dbRecord,
          properties,
          template,
          onlyFree,
          showContacts: contacts,
          ownerName: user ? `${user.first_name} ${user.last_name ?? ''}`.trim() : '',
          ownerPhone: user?.phone ?? '',
          ownerEmail: user?.email ?? '',
          cur: currencySymbol(cur),
        })
        showToast({ type: 'success', title: tr('PDF збережено') })
      } else if (format === 'csv') {
        await generateCsv(dbRecord, properties, onlyFree, currencySymbol(cur))
        showToast({ type: 'success', title: tr('CSV збережено') })
      } else {
        await generateExcel(dbRecord, properties, onlyFree, currencySymbol(cur))
        showToast({ type: 'success', title: tr('Excel збережено') })
      }
    } catch (e) {
      showToast({ type: 'error', title: tr('Помилка експорту'), subtitle: humanizeDbError(e) })
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="scr bg-teal">
      <Header title={tr('Експорт')} backLabel={tr('Назад')} />

      <div className="body">
        {/* Format */}
        <div className="over">
          <span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}>
            <IconFileExport size={14} color="var(--info)" />{tr('Формат файлу')}
          </span>
        </div>
        <div className="format-list" role="radiogroup" aria-label={tr('Формат файлу')}>
          {FORMATS().map((f) => (
            <div
              key={f.id}
              className={`format-card ${format === f.id ? 'sel' : ''}`}
              role="radio"
              aria-checked={format === f.id}
              tabIndex={0}
              onClick={() => setFormat(f.id)}
              onKeyDown={onActivateKey(() => setFormat(f.id))}
            >
              <div className="format-ic glass-s">
                {f.icon}
              </div>
              <div className="format-mn">
                <div className="format-n">{f.label}</div>
                <div className="format-s">{f.desc}</div>
              </div>
              {format === f.id && <div className="format-r"><IconCheck size={16} /></div>}
            </div>
          ))}
        </div>

        {/* Template — PDF only */}
        {format === 'pdf' && (
          <>
            <div className="over" style={{ marginTop: 'var(--g2)' }}>
              <span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}>
                <IconFile size={14} color="#fb923c" />{tr('Стиль PDF')}
              </span>
            </div>
            <div className="tmpl-row" role="radiogroup" aria-label={tr('Стиль PDF')}>
              {TEMPLATES().map((t) => (
                <div
                  key={t.id}
                  className={`tmpl ${template === t.id ? 'sel' : ''}`}
                  role="radio"
                  aria-checked={template === t.id}
                  tabIndex={0}
                  onClick={() => setTemplate(t.id)}
                  onKeyDown={onActivateKey(() => setTemplate(t.id))}
                >
                  {/* Кольори превʼю беруться з ТОГО САМОГО опису шаблона, що
                      малює сам PDF. Доти вони були захардкоджені в CSS —
                      білий аркуш для всіх трьох, — тож «Нічний» показував
                      світлу сторінку: превʼю стверджувало протилежне тому, що
                      користувач отримає. */}
                  <div className="tmpl-ph" style={{ background: rgbCss(t.bg) }}>
                    <div style={{ height: 10, borderRadius: 3, background: t.accent, marginBottom: 5 }} />
                    <div className="tmpl-bar" style={{ width: '80%', background: rgbCss(t.tx3) }} />
                    <div className="tmpl-bar" style={{ width: '60%', background: rgbCss(t.tx3) }} />
                    <div className="tmpl-block" style={{ background: rgbCss(t.card), border: `.5px solid ${rgbCss(t.border)}` }} />
                    <div className="tmpl-bar" style={{ width: '70%', marginTop: 'var(--g1)', background: rgbCss(t.tx3) }} />
                    <div className="tmpl-bar" style={{ width: '45%', background: rgbCss(t.tx3) }} />
                  </div>
                  <div className="tmpl-l">{t.label}</div>
                </div>
              ))}
            </div>
          </>
        )}

        {/* Options */}
        <div className="over" style={{ marginTop: 'var(--g2)' }}>
          <span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}>
            <IconAdjustments size={14} color="var(--violet)" />{tr('Налаштування')}
          </span>
        </div>
        <div className="fg glass-s" style={{ margin: '0 var(--g3) var(--g4)' }}>
          <div className="fr">
            <span className="fr-l grow">{tr('Тільки вільні обʼєкти')}</span>
            <Toggle value={onlyFree} onChange={setOnlyFree} label={tr('Тільки вільні обʼєкти')} />
          </div>
          {format === 'pdf' && (
            <div className="fr">
              <span className="fr-l grow">{tr('Контакти власника')}</span>
              <Toggle value={contacts} onChange={setContacts} label={tr('Контакти власника')} />
            </div>
          )}
        </div>

        {/* Preview hint */}
        <div style={{
          margin: '0 var(--g3) var(--g4)',
          padding: 'var(--g3) 14px',
          borderRadius: 12,
          background: 'rgba(90,200,250,.08)',
          border: '0.5px solid transparent',
          fontSize: 'var(--fs-cap1)',
          color: 'var(--t3)',
          lineHeight: 1.5,
        }}>
          {format === 'pdf'
            ? tr('PDF містить шапку з назвою бази, зведену статистику по статусах, таблицю обʼєктів з кольоровими статусами та підвал з контактами.')
            : tr('Excel містить два аркуші: повний список обʼєктів з формулами підсумків та зведена таблиця по статусах.')
          }
        </div>

        <div style={{ height: 80 }} />
      </div>

      <button
        className={`mbtn ${loading ? 'is-loading' : ''}`}
        onClick={handleExport}
        disabled={loading}
        aria-busy={loading}
      >
        {/* Іконка йде під час запиту (вона декоративна і `currentColor` робить
            її невидимою під `is-loading`), а ПІДПИС лишається: інакше кнопка
            втрачає доступну назву саме тоді, коли щось відбувається. */}
        {!loading && <IconFileExport size={18} />}
        {format === 'pdf' ? tr('Завантажити PDF') : format === 'csv' ? tr('Завантажити CSV') : tr('Завантажити Excel')}
      </button>
    </div>
  )
}
