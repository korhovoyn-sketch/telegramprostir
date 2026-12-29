'use client'

import { useState, useRef, useEffect } from 'react'
import { useAppSlice } from '@/store/appStore'
import { offlineGuard } from '@/lib/offline'
import { confirmAction } from '@/lib/confirm'
import { useAuth } from '@/hooks/useAuth'
import { supabase } from '@/lib/supabase'
import TabBar from '@/components/ui/TabBar'
import Toggle from '@/components/ui/Toggle'
import { IconMail, IconPhone, IconLanguage, IconCurrencyDollar, IconLogout, IconTrash, GlassCrown, IconBell, IconBellRing, IconChartLine, IconEye, IconMessage, IconAdjustments, IconUser } from '@/components/Icons'
import { hapticSelection } from '@/lib/telegram'
import { getInitials, scrollFocusedIntoView } from '@/lib/utils'
import { EMAIL_MAX, PHONE_MAX, isValidEmail, isValidPhone } from '@/lib/contact'
import { tr, loadLang, persistLang, getLang } from '@/lib/i18n'
import { homeScreenFor } from '@/lib/roles'
import type { UserRole } from '@/types'

export default function ProfileScreen() {
  const { user, databases, setUser, navigate, navigateRoot, showToast } = useAppSlice('user', 'databases', 'setUser', 'navigate', 'navigateRoot', 'showToast')
  const { logout, updateProfile, switchRole } = useAuth()

  const [pushEnabled, setPushEnabled] = useState(user?.notification_push ?? true)
  const [weeklyReport, setWeeklyReport] = useState(user?.notification_weekly ?? true)
  const [newViews, setNewViews] = useState(user?.notification_views ?? true)
  // Дефолт false і в БД (061), і тут: приватність не має залежати від того,
  // чи встиг завантажитись профіль.
  const [publicPhone, setPublicPhone] = useState(false)
  // `public_phone` СВІДОМО не в `USER_COLUMNS`: той список читають шість
  // місць, і додавання туди нової колонки зламало б вхід у застосунок до
  // застосування 061 (PostgREST віддає 400 на невідому колонку). Тому екран
  // питає її окремо і толерує відсутність — той самий патерн, що `useFolders`
  // для 42P01 і `AccessList` для 42703: фіча просто не зʼявляється.
  const [phoneOptAvailable, setPhoneOptAvailable] = useState(false)
  const [savingLang, setSavingLang] = useState(false)
  const [savingCur, setSavingCur] = useState(false)
  const [savingRole, setSavingRole] = useState(false)
  // «Гість» пропонується лише тому, кому справді відкрили обʼєкт: без
  // гостьового лінка домашній екран гостя порожній за побудовою.
  const [hasGuestAccess, setHasGuestAccess] = useState(false)
  const emailRef = useRef<HTMLInputElement>(null)
  const phoneRef = useRef<HTMLInputElement>(null)
  // Контакти зберігаються на blur. Але екран може піти й без blur: розмонтування
  // (React onBlur не кличе) і згортання Mini App (фокус лишається в полі) — і
  // набраний email/телефон зникав мовчки. Тож незбережене дописується на виході.
  // Гард — `leave-guard.spec.ts`.
  const pendingContact = useRef<{ email?: string; phone?: string }>({})
  const saveContactRef = useRef<(f: 'email' | 'phone', raw: string) => Promise<void>>(async () => {})
  // Те саме при згортанні чи закритті Mini App: свайп униз не знімає фокус, тож
  // blur не настає ніколи, а вебвʼю потім просто вивантажують.
  useEffect(() => {
    const flush = () => {
      const p = pendingContact.current
      if (p.email !== undefined) void saveContactRef.current('email', p.email)
      if (p.phone !== undefined) void saveContactRef.current('phone', p.phone)
    }
    const onHide = () => { if (document.visibilityState === 'hidden') flush() }
    document.addEventListener('visibilitychange', onHide)
    window.addEventListener('pagehide', flush)
    return () => {
      document.removeEventListener('visibilitychange', onHide)
      window.removeEventListener('pagehide', flush)
      flush()
    }
  }, [])

  async function handlePushToggle(v: boolean) {
    if (offlineGuard()) return
    setPushEnabled(v)
    const ok = await updateProfile({ notification_push: v })
    if (!ok) setPushEnabled(!v)
  }

  async function handleWeeklyToggle(v: boolean) {
    if (offlineGuard()) return
    setWeeklyReport(v)
    const ok = await updateProfile({ notification_weekly: v })
    if (!ok) setWeeklyReport(!v)
  }

  async function handleNewViewsToggle(v: boolean) {
    if (offlineGuard()) return
    setNewViews(v)
    const ok = await updateProfile({ notification_views: v })
    if (!ok) setNewViews(!v)
  }

  useEffect(() => {
    if (!user?.id) return
    let alive = true
    void (async () => {
      const { data, error } = await supabase
        .from('users').select('public_phone').eq('id', user.id).maybeSingle()
      if (!alive) return
      if (error) return          // 42703 до міграції — фіча просто прихована
      setPhoneOptAvailable(true)
      setPublicPhone(Boolean((data as { public_phone?: boolean } | null)?.public_phone))
    })()
    return () => { alive = false }
  }, [user?.id])

  useEffect(() => {
    if (!user?.id) return
    let alive = true
    void (async () => {
      const { data, error } = await supabase
        .from('guest_links').select('id').eq('guest_user_id', user.id).eq('status', 'active').limit(1)
      if (alive && !error) setHasGuestAccess((data ?? []).length > 0)
    })()
    return () => { alive = false }
  }, [user?.id])

  // Роль вибирає домашній екран і вкладки, а не права (їх дає власність
  // рядка), тож перемикання вільне в обидва боки (085) і без підтвердження:
  // нічого не губиться, повернутись можна тим самим рядком.
  async function handleRoleChange(role: UserRole) {
    if (!user || user.role === role || savingRole) return
    if (offlineGuard()) return
    hapticSelection()
    setSavingRole(true)
    const ok = await switchRole(role)
    setSavingRole(false)
    if (ok) navigateRoot(homeScreenFor(role))
  }

  async function handlePublicPhoneToggle(v: boolean) {
    if (offlineGuard()) return
    setPublicPhone(v)
    const ok = await updateProfile({ public_phone: v })
    if (!ok) setPublicPhone(!v)
  }

  // Збереження контакту на blur — з тією самою перевіркою, що й на онбордингу.
  // Невалідне значення НЕ пишеться і не лишається в полі як «збережене»: поле
  // повертається до збереженого, а тост пояснює чому. Порожнє — це `null`, а не
  // `''`: так колонка й читається скрізь як «не вказано».
  async function saveContact(field: 'email' | 'phone', raw: string) {
    delete pendingContact.current[field]
    const ref = field === 'email' ? emailRef : phoneRef
    const saved = (field === 'email' ? user?.email : user?.phone) ?? ''
    const val = raw.trim()
    if (val === saved) { if (ref.current) ref.current.value = saved; return }
    const valid = !val || (field === 'email' ? isValidEmail(val) : isValidPhone(val))
    if (!valid) {
      if (ref.current) ref.current.value = saved
      showToast({
        type: 'error',
        title: field === 'email' ? tr('Невірний email') : tr('Невірний номер телефону'),
        subtitle: field === 'email' ? tr('Перевірте формат адреси') : tr('Лише цифри, пробіли, +, - і дужки'),
      })
      return
    }
    if (offlineGuard()) { if (ref.current) ref.current.value = saved; return }
    const ok = await updateProfile(field === 'email' ? { email: val || null } : { phone: val || null })
    if (!ok && ref.current) ref.current.value = saved
  }
  saveContactRef.current = saveContact

  async function handleLogout() {
    const ok = await confirmAction({
      title: tr('Вийти з акаунту?'),
      message: tr('Для повторного входу знадобиться Telegram.'),
      confirmLabel: tr('Вийти'),
      destructive: true,
    })
    if (!ok) return
    await logout()
  }

  // Обидва перемикачі — оптимістичні: сегмент переїзжає одразу, бо на мобільній
  // мережі пауза до відповіді сервера читається як «перемикач не працює».
  // Помилка — відкат плюс тост із причиною (updateProfile його показує).
  async function handleLangChange(lang: 'uk' | 'en') {
    // ПОРІВНЮЄМО З ДІЙСНОЮ МОВОЮ ЕКРАНА, а не лише з профілем. Раніше умова
    // дивилась тільки в профіль — і при розбіжності (профіль каже 'en', екран
    // український) тап по «Eng» ВИХОДИВ ОДРАЗУ: сегмент уже підсвічений,
    // кнопка нічого не робить, і полагодити мову можна було лише через
    // переклик на українську й назад. Тобто єдиний контрол, що лікує стан,
    // відмовлявся саме в тому стані, заради якого існує.
    if ((user?.language_code ?? 'uk') === lang && getLang() === lang) return
    if (offlineGuard()) return
    hapticSelection()
    const prev = user!
    setSavingLang(true)
    // Спершу СЛОВНИК, потім стан: `loadLang` робить мову активною лише після
    // того, як переклад приїхав, інакше перший кадр малює український текст,
    // а другий англійський — блимання гірше за паузу в кілька мілісекунд.
    await loadLang(lang)
    persistLang(lang)
    // Перемальовування дає САМЕ `setUser`: він міняє стан стора, а 34 екрани
    // підписані на нього без селектора. Окремої дії для цього НЕ заводимо —
    // фальсифікація показала, що вона не несе навантаження, тобто була б
    // другим механізмом на те саме, який жоден тест не відрізняє.
    setUser({ ...prev, language_code: lang })
    const ok = await updateProfile({ language_code: lang })
    if (!ok) {
      // Відкат мусить бути ПОВНИЙ: інакше інтерфейс лишається англійським, а
      // профіль у базі — українським, і наступний вхід «сам собою» повертає
      // мову назад без жодного пояснення.
      await loadLang(prev.language_code === 'en' ? 'en' : 'uk')
      persistLang(prev.language_code === 'en' ? 'en' : 'uk')
      setUser(prev)
    }
    setSavingLang(false)
  }

  async function handleCurrencyChange(cur: 'USD' | 'UAH' | 'EUR') {
    if ((user?.currency ?? 'USD') === cur) return
    if (offlineGuard()) return
    hapticSelection()
    const prev = user!
    setSavingCur(true)
    setUser({ ...prev, currency: cur })
    const ok = await updateProfile({ currency: cur })
    if (!ok) setUser(prev)
    setSavingCur(false)
  }

  if (!user) return null

  const initials = getInitials(user.first_name, user.last_name)
  const totalProps = databases.reduce((s, d) => s + (d._property_count ?? 0), 0)
  // Гість мав підпис «Рієлтор» — тернар знав лише дві ролі з трьох.
  const roleLabel = user.role === 'owner' ? tr('Власник') : user.role === 'guest' ? tr('Гість') : tr('Рієлтор')

  const roleOptions: UserRole[] = ['owner', 'realtor', ...(hasGuestAccess || user.role === 'guest' ? ['guest' as const] : [])]

  return (
    <div className="scr bg-violet">
      <div className="hdr">
        <div className="hdr-sp" />
        <div className="hdr-t">{tr('Профіль')}</div>
        <div className="hdr-sp" />
      </div>

      <div className="body" onFocusCapture={scrollFocusedIntoView}>
        {/* Profile card */}
        <div className="profile-c glass-s" style={{ margin: '0 var(--g3) var(--g3)' }}>
          <div className="profile-av">{initials}</div>
          <div className="profile-mn">
            <div className="profile-n">{user.first_name} {user.last_name}</div>
            <div className="profile-r">
              {user.tg_username && <span>@{user.tg_username}</span>}
              <span className="bdg bdg-info">{roleLabel}</span>
            </div>
          </div>
        </div>

        {/* Stats */}
        {user.role === 'owner' && (
          <div className="profile-stats">
            <div className="pstat glass-s">
              <div className="pstat-n">{databases.length}</div>
              <div className="pstat-l">{tr('Баз')}</div>
            </div>
            <div className="pstat glass-s">
              <div className="pstat-n">{totalProps}</div>
              <div className="pstat-l">{tr('Обʼєктів')}</div>
            </div>
            <div className="pstat glass-s">
              <div className="pstat-n">{user.plan === 'pro' ? 'Pro' : 'Free'}</div>
              <div className="pstat-l">{tr('Тариф')}</div>
            </div>
          </div>
        )}

        {/* Pro card — upgrade flow not yet available; shown as a teaser, not a button */}
        {user.plan !== 'pro' && (
          <div className="pro-card" style={{ cursor: 'default' }}>
            <GlassCrown size={32} />
            <div className="pro-mn">
              <div className="pro-t">prostir Pro</div>
              <div className="pro-s">{tr('Розширені можливості у розробці')}</div>
            </div>
            <span className="bdg bdg-info">{tr('Скоро')}</span>
          </div>
        )}

        {/* Contacts */}
        <div className="over"><span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconMail size={14} color="var(--info)" />{tr('Контакти')}</span></div>
        <div className="fg glass-s" style={{ margin: '0 var(--g3) var(--g4)' }}>
          <div className="fr">
            <IconMail size={16} color="var(--t3)" />
            <span className="fr-l" style={{ marginLeft: 'var(--g1-5)' }}>Email</span>
            <input aria-label="Email" ref={emailRef} className="fr-i" type="email" autoComplete="email" maxLength={EMAIL_MAX} placeholder={tr('Не вказано')} defaultValue={user.email ?? ''} onChange={(e) => { pendingContact.current.email = e.target.value }} onBlur={(e) => void saveContact('email', e.target.value)} />
          </div>
          <div className="fr">
            <IconPhone size={16} color="var(--t3)" />
            <span className="fr-l" style={{ marginLeft: 'var(--g1-5)' }}>{tr('Телефон')}</span>
            <input aria-label={tr('Телефон')} ref={phoneRef} className="fr-i" type="tel" inputMode="tel" autoComplete="tel" maxLength={PHONE_MAX} placeholder={tr('Не вказано')} defaultValue={user.phone ?? ''} onChange={(e) => { pendingContact.current.phone = e.target.value }} onBlur={(e) => void saveContact('phone', e.target.value)} />
          </div>
        </div>

        {/* Settings */}
        <div className="over"><span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconAdjustments size={14} color="var(--violet)" />{tr('Налаштування')}</span></div>
        <div className="fg glass-s" style={{ margin: '0 var(--g3) var(--g4)' }}>
          {/* Три ролі поруч із підписом — ~58px на «Власник», якому треба 60 (раннер
              CI, 360): обрізалось. Тоді підпис НАД сегментом, як «Тип» і «Статус». */}
          <div className={`fr ${roleOptions.length > 2 ? 'fr-stack' : ''}`}>
            {roleOptions.length > 2
              ? <span className="fr-l" style={{ display: 'flex', alignItems: 'center', gap: 'var(--g2-5)' }}><IconUser size={16} color="var(--t3)" /><span style={{ marginLeft: 'var(--g1-5)' }}>{tr('Роль')}</span></span>
              : <><IconUser size={16} color="var(--t3)" /><span className="fr-l" style={{ marginLeft: 'var(--g1-5)' }}>{tr('Роль')}</span></>}
            <div className="fr-seg" role="radiogroup" aria-label={tr('Роль')} style={{ maxWidth: roleOptions.length > 2 ? undefined : 220, opacity: savingRole ? 0.5 : 1, pointerEvents: savingRole ? 'none' : 'auto' }}>
              {roleOptions.map(r => (
                <button
                  type="button"
                  key={r}
                  role="radio"
                  aria-checked={user.role === r}
                  className={`fr-seg-b ${user.role === r ? 'on' : ''}`}
                  disabled={savingRole}
                  onClick={() => handleRoleChange(r)}
                >
                  {r === 'owner' ? tr('Власник') : r === 'realtor' ? tr('Рієлтор') : tr('Гість')}
                </button>
              ))}
            </div>
          </div>
          <div className="fr">
            <IconLanguage size={16} color="var(--t3)" />
            <span className="fr-l" style={{ marginLeft: 'var(--g1-5)' }}>{tr('Мова')}</span>
            <div className="fr-seg" style={{ maxWidth: 130, opacity: savingLang ? 0.5 : 1, pointerEvents: savingLang ? 'none' : 'auto' }}>
              {(['uk', 'en'] as const).map(lang => (
                <button
                  type="button"
                  key={lang}
                  className={`fr-seg-b ${(user.language_code ?? 'uk') === lang ? 'on' : ''}`}
                  // Обгортка гасить лише вказівник; клавіатурну активацію
                  // pointer-events не блокує — тож сегмент-кнопці потрібен disabled.
                  disabled={savingLang}
                  onClick={() => handleLangChange(lang)}
                >
                  {lang === 'uk' ? tr('Укр') : 'Eng'}
                </button>
              ))}
            </div>
          </div>
          <div className="fr">
            <IconCurrencyDollar size={16} color="var(--t3)" />
            <span className="fr-l" style={{ marginLeft: 'var(--g1-5)' }}>{tr('Валюта')}</span>
            <div className="fr-seg" style={{ maxWidth: 180, opacity: savingCur ? 0.5 : 1, pointerEvents: savingCur ? 'none' : 'auto' }}>
              {(['USD', 'UAH', 'EUR'] as const).map(cur => (
                <button
                  type="button"
                  key={cur}
                  className={`fr-seg-b ${(user.currency ?? 'USD') === cur ? 'on' : ''}`}
                  disabled={savingCur}
                  onClick={() => handleCurrencyChange(cur)}
                >
                  {cur}
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* Notifications */}
        <div className="over"><span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconBell size={14} color="#fbbf24" />{tr('Сповіщення')}</span></div>
        <div className="fg glass-s" style={{ margin: '0 var(--g3) var(--g4)' }}>
          <div className="fr">
            <span className="fr-l grow" style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconBellRing size={14} color="var(--t3)" />Telegram Push</span>
            <Toggle value={pushEnabled} onChange={handlePushToggle} label="Telegram Push" />
          </div>
          <div className="fr">
            <span className="fr-l grow" style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconChartLine size={14} color="var(--t3)" />{tr('Щотижневий звіт')}</span>
            <Toggle value={weeklyReport} onChange={handleWeeklyToggle} label={tr('Щотижневий звіт')} />
          </div>
          <div className="fr">
            <span className="fr-l grow" style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconEye size={14} color="var(--t3)" />{tr('Нові перегляди')}</span>
            <Toggle value={newViews} onChange={handleNewViewsToggle} label={tr('Нові перегляди')} />
          </div>
        </div>

        {/* Privacy */}
        {phoneOptAvailable && (<>
        <div className="over"><span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconEye size={14} color="var(--info)" />{tr('Приватність')}</span></div>
        <div className="fg glass-s" style={{ margin: '0 var(--g3) var(--g4)' }}>
          <div className="fr">
            <span className="fr-l grow" style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconPhone size={14} color="var(--t3)" />{tr('Показувати телефон на публічних сторінках')}</span>
            <Toggle value={publicPhone} onChange={handlePublicPhoneToggle} label={tr('Показувати телефон на публічних сторінках')} />
          </div>
          <div style={{ padding: '0 var(--pad-card) var(--pad-card)', fontSize: 'var(--fs-cap1)', color: 'var(--t4)' }}>
            {tr('Вимкнено — глядач бачить ваше імʼя та Telegram, але не номер. Посилання діють, доки ви їх не відкличете, тож номер, показаний раз, лишається видимим усім, хто зберіг лінк.')}
          </div>
        </div>
        </>)}

        {/* Support */}
        <div className="over"><span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconMessage size={14} color="var(--info)" />{tr('Підтримка')}</span></div>
        <div className="fg glass-s" style={{ margin: '0 var(--g3) var(--g4)' }}>
          {/* Своя форма, а не чат бота: бот на вільний текст відповідав
              довідкою, і повідомлення не зберігалось ніде (аудит 12/2026).
              Тепер воно лягає в базу (083) разом із версією збірки. */}
          <button type="button" className="fr fr-tap" onClick={() => navigate('feedback')}>
            <span className="fr-l">{tr('Написати нам')}</span>
            <span className="chev">›</span>
          </button>
        </div>

        {/* Logout — через confirmAction(), як решта незворотних дій: нативний
            попап Telegram несе авторитет платформи, а рукописна копія модалки
            була єдиним місцем, що з нього випадало. */}
        <button type="button" className="logout" onClick={handleLogout}>
          <IconLogout size={16} />
          {' '}{tr('Вийти з акаунту')}
        </button>

        {/* Право на стирання (Політика конфіденційності §5). Незворотно, тому
            підтвердження вимагає вписати слово — випадковий тап не спрацює, і
            саме тому воно лишається типізованим підтвердженням, а не нативним
            попапом: той має лише кнопки, без поля вводу. Сам крок — окремий
            екран (фаза 5), бо це форма з полем. */}
        <button type="button" className="del-acc" onClick={() => navigate('delete-account')}>
          <IconTrash size={14} />
          {' '}{tr('Видалити акаунт')}
        </button>

        {/* Юридичні документи мають лишатись досяжними і ПІСЛЯ входу — на
            welcome-екрані користувач їх уже не побачить. */}
        <div style={{ textAlign: 'center', fontSize: 'var(--fs-cap1)', paddingTop: 'var(--g1)', display: 'flex', justifyContent: 'center', gap: 14 }}>
          <a href="/privacy/" target="_blank" rel="noopener noreferrer" style={{ color: 'var(--t3)', textDecoration: 'none' }}>{tr('Конфіденційність')}</a>
          <a href="/terms/" target="_blank" rel="noopener noreferrer" style={{ color: 'var(--t3)', textDecoration: 'none' }}>{tr('Умови')}</a>
        </div>

        <div className="num" style={{ textAlign: 'center', fontSize: 'var(--fs-cap1)', color: 'var(--t4)', paddingTop: 'var(--g2-5)', paddingBottom: 80 }}>
          prostir v1.0.0 · {process.env.NEXT_PUBLIC_BUILD_SHA}
        </div>
      </div>

      <TabBar />

    </div>
  )
}
