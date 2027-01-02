'use client'

import { prefetchOnIdle } from '@/lib/prefetch'
import { loadRentProperty, loadPropertyForm, loadPaymentCalendar, loadPhotoUpload } from '@/lib/screenLoaders'
import { leaseLevel, leaseRemaining } from '@/components/ui/LeaseTrack'
import { cloneElement, useEffect, useRef, useState, type ReactElement } from 'react'
import { useAppSlice } from '@/store/appStore'
import { useFileDrop } from '@/hooks/useFileDrop'
import { isImage } from '@/lib/fileType'
import RetryState from '@/components/ui/RetryState'
import { hapticImpact, hapticNotify } from '@/lib/telegram'
import { offlineGuard } from '@/lib/offline'
import { confirmAction } from '@/lib/confirm'
import { useProperties } from '@/hooks/useProperties'
import { useMemberAccess } from '@/hooks/useMemberAccess'
import Header from '@/components/ui/Header'
import { IconEdit, IconShare, IconMapPin, IconRuler, IconBuildingSkyscraper, IconParking, IconLayers, IconPhoto, IconX, IconPlus, IconCamera, IconCircleCheck, IconCurrencyDollar, IconCarGarage, IconUser, IconKey, IconCalendar, IconFile, IconBuilding } from '@/components/Icons'
import CountUp from '@/components/ui/CountUp'
import FilesList from '@/components/ui/FilesList'
import FloatingButton from '@/components/ui/FloatingButton'
import SpaceOrb, { type OrbStatus } from '@/components/ui/SpaceOrb'
import { Photo } from '@/components/ui/Photo'
import { effectiveLandlord, formatPrice, calcRentUtils, hasArea, computedRentUnit, parkingTypeLabel, STATUS_LABELS, STATUS_COLORS, formatLeasePeriod, formatLeaseDate, photoUrl, daysUntil, pluralUk } from '@/lib/utils'
import { UTILITY_META } from '@/lib/utilityMeta'
import { supabase } from '@/lib/supabase'
import { recordPropertyView } from '@/lib/viewTracking'
import { useOwnerCurrency } from '@/hooks/useOwnerCurrency'
import { tr, locale } from '@/lib/i18n'


export default function PropertyDetailScreen() {
  const { screenParams, navigate, user, showToast, databases } = useAppSlice('screenParams', 'navigate', 'user', 'showToast', 'databases')
  const { properties, loading, error, loadSingleProperty, deletePhoto, updateProperty } = useProperties(screenParams.dbId)
  const fileInputRef = useRef<HTMLInputElement>(null)
  const filesSectionRef = useRef<HTMLDivElement>(null)

  const property = properties.find(p => p.id === screenParams.propertyId)
  // Власність рядка, а не роль акаунта — див. той самий шлюз у
  // DatabaseObjectsScreen. `property` ще може вантажитись: поки його немає,
  // поверхні редагування теж немає.
  const isMember = useMemberAccess((screenParams.dbId as string | undefined) ?? property?.db_id, property?.owner_id)
  const isOwner = (!!property && property.owner_id === user?.id) || isMember
  const isGuest = user?.role === 'guest'
  // Імʼя орендаря — приватне: його бачать власник, редактор команди і сам гість
  // (це його договір). Рієлтор — третя сторона, що продає чи здає обʼєкт: йому
  // досить строку договору, як і на картці в його базі (рішення власника 12/2026).
  const canSeeTenant = isOwner || isGuest

  // Fetch only this property on every mount — avoids loading the entire DB for detail view.
  // Component is remounted on every navigation so this fires exactly once per visit.
  useEffect(() => {
    if (screenParams.propertyId) loadSingleProperty(screenParams.propertyId)
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [screenParams.propertyId])

  // Куди звідси йдуть — їхній код наперед (див. `lib/prefetch.ts`).
  useEffect(() => prefetchOnIdle([loadRentProperty, loadPropertyForm, loadPaymentCalendar, loadPhotoUpload]), [])

  // Тип бази беремо зі стору, АЛЕ його наповнює лише `DatabaseListScreen` —
  // на холодному вході по deep-лінку (`prop_`, гість, редактор) стор порожній,
  // і `isParking` мовчки ставав false. Доти це псувало лише підписи; відколи
  // від нього залежить ГЕЙТ ЕКСПЛУАТАЦІЙНИХ, той самий промах дає паркінгу
  // ставку × площу замість пласкої суми — тобто хибну ЦИФРУ в картці.
  // Тягнемо один рядок за id: RLS сам вирішує видимість для будь-якої ролі
  // (той самий прийом, що self-heal у `DatabaseObjectsScreen`).
  const dbId = property?.db_id
  const storedRow = databases.find(d => d.id === dbId)
  const storedType = storedRow?.type
  const [fetchedDb, setFetchedDb] = useState<{ type: string; landlord_name?: string | null } | null>(null)
  useEffect(() => {
    if (!dbId || storedType) return
    let stale = false
    const apply = (data: { type: string; landlord_name?: string | null } | null) => {
      if (!stale && data) setFetchedDb(data)
    }
    supabase.from('databases').select('id,type,landlord_name').eq('id', dbId).maybeSingle()
      .then(async ({ data, error }) => {
        // Без міграції 064 PostgREST віддає 400 на ВЕСЬ запит — тобто впав би
        // і тип бази, від якого залежить гейт експлуатаційних.
        if (error) {
          const { data: pre } = await supabase.from('databases').select('id,type').eq('id', dbId).maybeSingle()
          apply(pre as { type: string } | null)
          return
        }
        apply(data as { type: string; landlord_name?: string | null } | null)
      })
    return () => { stale = true }
  }, [dbId, storedType])
  // ВАЛЮТА ВЛАСНИКА, а не глядача: рієлтор із гривнею бачив оренду доларового
  // власника як «₴2 160». З бази рієлтора вона приходить параметром (превʼю за
  // токеном), гостю й редактору її дає сервер (080, `useOwnerCurrency`).
  const cur = useOwnerCurrency(property?.db_id ?? (screenParams.dbId as string | undefined), property?.owner_id,
    typeof screenParams.currency === 'string' ? screenParams.currency : undefined)

  const dbType = storedType ?? fetchedDb?.type
  const dbLandlord = storedType ? (storedRow?.landlord_name ?? null) : (fetchedDb?.landlord_name ?? null)

  // Scroll to files section when opened via the card's "Файли" quick action.
  // Delay lets the screen finish its enter animation and the section render.
  useEffect(() => {
    if (screenParams.scrollTo !== 'files' || !property) return
    const t = setTimeout(() => filesSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 350)
    return () => clearTimeout(t)
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [property?.id])

  // Слід перегляду. Дедуп переїхав у `lib/viewTracking` — `useRef` тут ловив
  // лише повторний ефект ОДНОГО монтажу, тож десять відкриттів картки давали
  // десять рядків, і стрічка «хто переглядав» тонула б у них.
  useEffect(() => {
    if (property) recordPropertyView(property.id, property.owner_id, user ?? null)
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [property?.id])

  // Перетягування фото у смугу. Хук стоїть ДО ранніх `return`: інакше порядок
  // хуків між рендерами розходиться (`rules-of-hooks`), і React ламається на
  // переході «завантаження → дані». Шлях ТОЙ САМИЙ, що в інпута — інакше дві
  // копії конвеєра розійшлись би (урок дубльованого аплоуду
  // `PhotoUploadScreen` vs `useProperties`).
  const photoDrop = useFileDrop({
    disabled: !isOwner,
    // Той самий предикат, що й у черзі завантаження (`lib/fileType`).
    accept: isImage,
    onFiles: (files) => { if (property) navigate('photo-upload', { propertyId: property.id, files }) },
    onRejected: () => showToast({ type: 'error', title: tr('Це не зображення'), subtitle: tr('Перетягніть JPG, PNG або WebP') }),
  })

  if (!property && error) return (
    <div className="scr bg-blue">
      <Header title={tr('Обʼєкт')} backLabel={tr('Назад')} />
      <RetryState
        icon={<IconBuilding size={32} />}
        title={tr('Обʼєкт не знайдено')}
        subtitle={<>{tr('Можливо, його видалили.')}{' '}{error}</>}
        onRetry={() => screenParams.propertyId && loadSingleProperty(screenParams.propertyId)}
      />
    </div>
  )

  if (!property || loading) return (
    <div className="scr bg-blue">
      <Header title={tr('Обʼєкт')} backLabel={tr('Назад')} />
      <div className="loader-wrap">
        <div className="loader" />
      </div>
    </div>
  )

  const isParking = dbType === 'parking'
  const landlord = effectiveLandlord(property.landlord_name, dbLandlord)
  const { rent, utils, total } = calcRentUtils(property.area_useful, property.area_total, property.rent_rate, property.rent_type, property.utilities_rate, property.area_basis, isParking)
  // A daily rate can't be summed with a monthly utilities charge into a monthly
  // total — for per_day we show the line items but no combined "Разом на місяць".
  const isDaily = property.rent_type === 'per_day'
  const photos = property.photos ?? []

  const num = (n: number) => n.toLocaleString(locale(), { maximumFractionDigits: 2 })
  const primary = property.status === 'for_sale' && property.sale_price != null
    ? { kind: 'sale', label: tr('Ціна продажу'), amount: property.sale_price, unit: '' }
    : rent > 0
      ? (utils > 0 && !isDaily
          // З експлуатаційними головна цифра — те, що орендар платить щомісяця
          // РАЗОМ; оренда й послуги — рядками під нею. Інакше «Оренда» стояла
          // в картці двічі: великою цифрою і першим рядком розкладки.
          ? { kind: 'rent', label: tr('Разом на місяць'), amount: total, unit: tr('/міс') }
          : { kind: 'rent', label: tr('Оренда'), amount: rent, unit: computedRentUnit(property.rent_type) })
      : property.sale_price != null
        ? { kind: 'sale', label: tr('Ціна продажу'), amount: property.sale_price, unit: '' }
        : utils > 0 && !isDaily
          // Ставки оренди немає, а послуги є: головна — сума за місяць, інакше
          // картка казала «Ціну не вказано» над рядком «+X/міс». Підпис — що це
          // за сума: «Разом» із однієї частини читалось би як повна оренда.
          ? { kind: 'rent', label: tr('Експлуатаційні'), amount: utils, unit: tr('/міс') }
          : null
  const facts = [
    hasArea(property.area_useful) && { icon: <IconRuler size={12} />, label: isParking ? tr('Площа місця') : tr('Корисна'), value: `${num(property.area_useful)} ${tr('м²')}` },
    hasArea(property.area_total) && { icon: <IconRuler size={12} />, label: tr('Розрахункова'), value: `${num(property.area_total)} ${tr('м²')}` },
    property.floor && { icon: <IconBuildingSkyscraper size={12} />, label: tr('Поверх'), value: property.floor },
  ].filter((f): f is { icon: React.ReactElement; label: string; value: string } => !!f)
  const leaseEnd = property.lease_end_date
  // Обидві дати, коли відомі: «до 31.12» без дати укладання не каже, скільки
  // договір уже триває. Одна дата — тоді явне «Договір до …» / «від …».
  const leaseLine = property.lease_start_date && leaseEnd
    ? formatLeasePeriod(property.lease_start_date, leaseEnd)
    : leaseEnd ? tr('Договір до {0}', formatLeaseDate(leaseEnd)) : formatLeasePeriod(property.lease_start_date, null)
  const leaseDaysLeft = leaseEnd ? daysUntil(leaseEnd) : null
  const leaseProgress = property.lease_start_date && leaseEnd
    ? (() => {
        const start = new Date(property.lease_start_date).getTime()
        const end = new Date(leaseEnd).getTime()
        return end > start ? Math.min(100, Math.max(0, ((Date.now() - start) / (end - start)) * 100)) : null
      })()
    : null
  const chips: { text: string; icon: React.ReactNode }[] = []
  // Один факт — це не ряд, а окрема «полиця» з одним числом (на пристрої
  // «-1 / Поверх» займало пів екрана). Тоді він стає першим чипом.
  const loneFact = facts.length === 1 ? facts[0] : null
  if (loneFact) chips.push({
    text: property.floor && loneFact.value === property.floor ? tr('{0} поверх', property.floor) : `${loneFact.label} ${loneFact.value}`,
    icon: cloneElement(loneFact.icon as ReactElement<{ size: number }>, { size: 14 }),
  })
  if (property.has_parking && !isParking) chips.push({ text: `${property.parking_spaces} ${pluralUk(property.parking_spaces, tr('місце'), tr('місця'), tr('місць'))}`, icon: <IconParking size={14} /> })
  const pType = parkingTypeLabel(property.parking_type)
  if (pType) chips.push({ text: pType, icon: <IconLayers size={14} /> })
  if (property.ev_charger) chips.push({ text: tr('Зарядка EV'), icon: <IconCarGarage size={14} /> })
  // Експлуатаційні послуги — теж чипами в картці, а не окремим розділом із
  // підписом над голим градієнтом: там навіть білий підпис падав до 4.2:1,
  // а розділ додавав ще одну «полицю» на екран, що й так складався з плит.
  for (const uid of property.utilities ?? []) {
    const meta = UTILITY_META().find(m => m.id === uid)
    if (meta) chips.push({ text: meta.label, icon: <meta.Icon size={14} color={meta.color} /> })
  }
  // Розкладка. Кожна цифра — раз: добова оренда вже стоїть угорі картки, тож
  // під нею лише послуги; з розкладкою чип «Оренда …» у продажу зайвий.
  // Послуги без ставки оренди угорі картки стоять лише тоді, коли немає ціни
  // продажу; з нею вони мусять бути тут — інакше їх не видно ніде.
  const isSplit = rent > 0 && utils > 0 && primary?.kind === 'rent' && !isDaily
  const parts = utils > 0 && (rent > 0 || primary?.kind !== 'rent') ? [
    ...(rent === 0 || (primary?.kind === 'rent' && isDaily) ? [] : [{ id: 'rent', label: tr('Оренда'), amount: rent, unit: computedRentUnit(property.rent_type) }]),
    { id: 'utils', label: tr('Експлуатаційні'), amount: utils, unit: tr('/міс') },
  ] : []
  // Договір і орендар — лише для зайнятого: у вільного зі старими датами
  // картка показувала б «Договір оренди · Завершено».
  const occupied = property.status === 'occupied'
  const tenant = occupied && canSeeTenant ? property.tenant_name : null
  const lease = occupied && !!leaseLine
  if (primary?.kind === 'sale' && rent > 0 && parts.length === 0) chips.push({ text: `${tr('Оренда')} ${formatPrice(rent, cur)}${computedRentUnit(property.rent_type)}`, icon: <IconKey size={14} /> })
  if (primary?.kind === 'rent' && property.sale_price != null) chips.push({ text: `${tr('Продаж')} ${formatPrice(property.sale_price, cur)}`, icon: <IconCurrencyDollar size={14} /> })

  function openGallery(index: number) {
    navigate('photo-gallery', { photos, initialIndex: index })
  }


  function handleFreeProperty() {
    if (!property) return
    if (offlineGuard()) return
    // Reversible action → no confirm modal: act immediately and offer undo
    // in the toast. Undo restores the exact previous tenant/lease fields.
    const prev = {
      status: property.status,
      tenant_name: property.tenant_name,
      lease_start_date: property.lease_start_date,
      lease_end_date: property.lease_end_date,
    }
    updateProperty(property.id, {
      status: 'free',
      tenant_name: null,
      lease_start_date: null,
      lease_end_date: null,
    }, { optimistic: true, silent: true })
    hapticNotify('success')
    showToast({
      type: 'success',
      title: tr('Обʼєкт звільнено'),
      actionLabel: tr('Скасувати'),
      onAction: () => {
        updateProperty(property.id, prev, { optimistic: true, silent: true })
        hapticImpact('light')
      },
    })
  }

  async function askDeletePhoto(photo: { id: string; path: string }) {
    const ok = await confirmAction({
      title: tr('Видалити фото?'),
      message: tr('Фото буде видалено назавжди. Це незворотно.'),
      confirmLabel: tr('Видалити'),
      destructive: true,
    })
    if (!ok || offlineGuard()) return
    try {
      await deletePhoto(photo.id, photo.path)
    } catch {
      showToast({ type: 'error', title: tr('Не вдалося видалити фото') })
    }
  }

  function handleAddPhotos(e: React.ChangeEvent<HTMLInputElement>) {
    const files = Array.from(e.target.files ?? [])
    if (files.length === 0) return
    e.target.value = ''
    navigate('photo-upload', { propertyId: property!.id, files })
  }


  return (
    <div className="scr bg-blue">
      <Header
        title={property.name}
        backLabel={tr('Назад')}
        right={isOwner ? (
          <button
            className="hdr-a"
            aria-label={tr('Редагувати обʼєкт')}
            onClick={() => { hapticImpact('light'); navigate('property-form', { propertyId: property.id, dbId: screenParams.dbId ?? property.db_id, editMode: true }) }}
            
          >
            <IconEdit size={16} />
          </button>
        ) : <div className="hdr-sp" />}
      />

      <div className="body" style={{ animation: 'cascadeIn .2s ease both' }}>
        {/* Hero */}
        <div
          className={`obj-hero${photos.length > 0 ? '' : ' empty'}`}
          onClick={() => photos.length > 0 && openGallery(0)}
          style={{ cursor: photos.length > 0 ? 'pointer' : 'default' }}
        >
          {photos.length > 0 ? (
            <Photo
              key={photos[0].id}
              src={photoUrl(photos[0].storage_path)}
              alt={property.name}
              eager
              style={{ position: 'absolute', inset: 0, width: '100%', height: '100%', objectFit: 'cover' }}
              fallback={<span className="photo-miss" aria-hidden="true"><IconPhoto size={24} /></span>}
            />
          ) : (
            <SpaceOrb status={property.status as OrbStatus} />
          )}

          {/* Колір беремо з ЄДИНОГО джерела STATUS_COLORS: раніше пігулка була
              захардкоджено зелена для будь-якого статусу, крапка — з третьої
              палітри, а бейдж у сітці нижче показував ще інший колір. */}
          {/* Поверх ФОТО тонований бейдж нечитабельний: 18% тону над світлим
              небом дали 1.88:1 («Зайнято»). Тож на знімку бейдж — темне скло з
              білим підписом, а статус несе кольорова крапка. Знайдено, щойно
              харнес почав віддавати справжній знімок: доти під бейджем лежала
              бита картинка, тобто темний ґрунт героя. */}
          <div
            className={`obj-hero-bdg${photos.length > 0 ? ' on-photo' : ''}`}
            style={photos.length > 0 ? undefined : { background: STATUS_COLORS[property.status].bg, color: STATUS_COLORS[property.status].color }}
          >
            <span className="fdot" style={{ background: STATUS_COLORS[property.status].color }} />
            {STATUS_LABELS()[property.status]}
          </div>

          {/* For for_sale the bottom CTA is the share entry point — avoid a second one in the hero.
              Шаринг-аналітика керує токенами — лише справжній власник обʼєкта. */}
          {property.owner_id === user?.id && property.status !== 'for_sale' && (
            <div className="obj-hero-r">
              <button
                className="obj-hero-a"
                aria-label={tr('Поділитись обʼєктом')}
                onClick={(e) => { e.stopPropagation(); hapticImpact('light'); navigate('sharing-analytics', { propertyId: property.id, dbId: screenParams.dbId }) }}
              >
                <IconShare size={14} />
              </button>
            </div>
          )}

          {/* Назва вже стоїть у шапці — підпис поверх фото її лише дублював і
              закривав знімок. Лишається тільки лічильник фото. */}
          {photos.length > 0 && (
            <div className="obj-hero-meta">
              <div style={{ flex: 1, minWidth: 0 }} />
              <div className="obj-hero-photos" onClick={(e) => { e.stopPropagation(); openGallery(0) }}>
                <IconPhoto size={12} />
                {photos.length} {tr('фото')}
              </div>
            </div>
          )}
        </div>

        {/* Зведення обʼєкта. Була рівна сітка «підпис над значенням», де оренда
            мала ту саму вагу, що й поверх, підписи резервували два рядки, а
            оренда й строк договору повторювались нижче («Фінанси», окрема смуга
            договору). Тепер ієрархія: головна сума → три факти → орендар із
            терміном договору → додаткове чипами. Кожна цифра на екрані — раз. */}
        <div className="glass-s ps-card">
          <div className="ps-top">
            <div style={{ minWidth: 0 }}>
              {primary ? (
                <>
                  <div className="ps-cap">{primary.label}</div>
                  <div className="ps-price"><CountUp value={primary.amount} format={(n) => formatPrice(n, cur)} />{primary.unit && <small>{primary.unit}</small>}</div>
                </>
              ) : (
                <div className="ps-noprice">
                  <span className="ps-cap">{tr('Ціну не вказано')}</span>
                  {/* Порожній стан веде до дії, а не лише констатує: без ставки
                      обʼєкт не дає ні суми, ні платежів, ні доходу в зведенні. */}
                  {isOwner && (
                    <button type="button" className="ps-link" onClick={() => navigate('property-form', { propertyId: property.id, dbId: screenParams.dbId ?? property.db_id, editMode: true })}>
                      {tr('Вказати ставку')}
                    </button>
                  )}
                </div>
              )}
            </div>
          </div>

          {/* З чого складається сума. Смужка — ЛИШЕ коли обидві частини справді
              сумуються в цифру над нею: добова оренда з місячними послугами чи
              ціна продажу частками не діляться. */}
          {parts.length > 0 && (
            <div className="ps-fin">
              {isSplit && (
                <div className="ps-split" aria-hidden="true">
                  {parts.map(x => <i key={x.id} className={x.id} style={{ flexGrow: x.amount }} />)}
                </div>
              )}
              <div className="ps-legend">
                {parts.map(x => (
                  <div key={x.id} className={`ps-part ${x.id}`}>
                    <span className="ps-cap">{x.label}</span>
                    <b>{formatPrice(x.amount, cur)}{!isSplit && <small>{x.unit}</small>}</b>
                  </div>
                ))}
              </div>
            </div>
          )}

          {facts.length > 1 && (
            <div className="ps-facts" style={{ gridTemplateColumns: `repeat(${facts.length}, max-content)` }}>
              {facts.map(f => (
                <div key={f.label} className="ps-fact">
                  <b>{f.value}</b>
                  <span>{f.icon}{f.label}</span>
                </div>
              ))}
            </div>
          )}


          {(landlord || tenant || lease) && (
            <div className="ps-deal">
              {/* Хто здає і хто орендує — дві сторони одного договору: однакові
                  рядки, зʼєднані лінією. Доти орендодавець був дрібним рядком
                  упритул під орендарем і читався як його продовження. */}
              {landlord && (
                <div className={`ps-party${tenant ? ' linked' : ''}`}>
                  <div className="ps-avt key" aria-hidden="true"><IconKey size={18} /></div>
                  <div className="ps-party-t">
                    <div className="ps-cap">{tr('Орендодавець')}</div>
                    <div className="ps-ten-n">{landlord}</div>
                  </div>
                </div>
              )}
              {tenant && (
                <div className="ps-party tenant">
                  <div className="ps-avt" aria-hidden="true"><IconUser size={18} /></div>
                  <div className="ps-party-t">
                    <div className="ps-cap">{tr('Орендар')}</div>
                    <div className="ps-ten-n">{tenant}</div>
                  </div>
                </div>
              )}
              {lease && (
                <div className="ps-term">
                  {/* Імені орендаря немає (або його не можна показати рієлтору) —
                      голі дати без слова «договір» нічого не кажуть. */}
                  {!tenant && <div className="ps-cap">{tr('Договір оренди')}</div>}
                  <div className="ps-term-r">
                    <span className="ps-term-d"><IconCalendar size={14} />{leaseLine}</span>
                    {leaseDaysLeft !== null && (
                      // Текст і рівень — ті самі, що на картці в списку (`LeaseTrack`):
                      // там було «ще 27 міс.» і червоне «закінчився», тут — «ще 820 дн.».
                      <span className={leaseLevel(leaseDaysLeft) === 'over' ? 'ended' : leaseLevel(leaseDaysLeft) === 'soon' ? 'soon' : undefined}>
                        {leaseRemaining(leaseDaysLeft)}
                      </span>
                    )}
                  </div>
                  {leaseProgress !== null && (
                    <div className="ps-bar">
                      <div
                        className="anim-progress"
                        style={{ '--pw': `${leaseProgress}%`, background: leaseLevel(leaseDaysLeft) === 'over' ? 'var(--err)' : leaseLevel(leaseDaysLeft) === 'soon' ? 'var(--warn)' : 'var(--ok-light)' } as React.CSSProperties}
                      />
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {chips.length > 0 && (
            <div className="ps-chips">
              {chips.map((c, i) => (
                <span key={i}>{c.icon}{c.text}</span>
              ))}
            </div>
          )}
        </div>


        {/* Дії обʼєкта — чипами, а не трьома плитами на всю ширину. Кожен чип —
            `<button>` із зоною дотику 44px; «Гості» — САМЕ власник рядка (не
            редактор: роздача доступу — рівень власника, як шаринг і команда
            на рівні бази); календар — власник і гість, лише для зайнятого. */}
        {(property.address || property.owner_id === user?.id || ((isOwner || isGuest) && property.status === 'occupied')) && (
          <div className="ps-acts">
            {property.address && (
              <button
                type="button"
                className="ps-act ps-act-addr"
                aria-label={tr('Адреса на карті: {0}', property.address)}
                onClick={() => {
                  hapticImpact('light')
                  const url = `https://maps.google.com/?q=${encodeURIComponent(property.address!)}`
                  // `?.` поза Telegram — мовчазний no-op: чип виглядав би живим і не робив нічого.
                  if (window.Telegram?.WebApp?.openLink) window.Telegram.WebApp.openLink(url)
                  else window.open(url, '_blank', 'noopener')
                }}
              >
                <IconMapPin size={16} color="var(--info)" />
                <span>{property.address}</span>
              </button>
            )}
            {(isOwner || isGuest) && property.status === 'occupied' && (
              <button
                type="button"
                className={property.address ? 'ps-act ps-ic' : 'ps-act ps-act-grow'}
                aria-label={tr('Календар платежів')}
                title={tr('Календар платежів')}
                onClick={() => { hapticImpact('light'); navigate('payment-calendar', { propertyId: property.id, dbId: screenParams.dbId }) }}
              >
                <IconCalendar size={18} color="var(--ok-fg)" />
                {/* Без адреси рядок порожній, і самотня кругла іконка читалась як
                    забута — тоді дії стають пігулками з підписом і ділять рядок. */}
                {!property.address && <span>{tr('Платежі')}</span>}
              </button>
            )}
            {property.owner_id === user?.id && (
              <button
                type="button"
                className={property.address ? 'ps-act ps-ic' : 'ps-act ps-act-grow'}
                aria-label={tr('Гості')}
                title={tr('Гості')}
                onClick={() => { hapticImpact('light'); navigate('manage-guests', { propertyId: property.id }) }}
              >
                <IconUser size={18} color="var(--violet)" />
                {!property.address && <span>{tr('Гості')}</span>}
              </button>
            )}
          </div>
        )}

        {/* Photo strip with real images + delete + add */}
        {/* Заголовок — лише над фото. Порожню секцію пояснює сама пігулка
            «Додати фото»; заголовок над нею був зайвим поверхом. */}
        {photos.length > 0 && (
          <div className="over">
            <span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}>
              <IconCamera size={14} color="var(--violet)" />
              {tr('Фотографії')}
            </span>
          </div>
        )}
        <div className={`photos-strip${photoDrop.dropping ? ' dropping' : ''}`} {...photoDrop.dropProps}>
          {photos.map((photo, i) => (
            <div key={photo.id} className="photo-t ps-tile" style={{ position: 'relative' }}>
              {/* Відкриває галерею `<button>`, а не клікабельний `<img>`: до
                  картинки не дійти з клавіатури і читалка її не оголошує як дію.
                  Плитка лишається `<div>`, бо поруч кнопка видалення, а
                  `<button>` у `<button>` — невалідна розмітка. */}
              <button
                type="button"
                className="photo-open"
                aria-label={tr('Фото {0} з {1}', i + 1, photos.length)}
                onClick={() => openGallery(i)}
              >
                <Photo
                  src={photoUrl(photo.storage_path)}
                  alt=""
                  fallback={<span className="photo-miss" aria-hidden="true"><IconPhoto size={16} /></span>}
                />
              </button>
              {isOwner && (
                <button
                  aria-label={tr('Видалити фото')}
                  onClick={(e) => { e.stopPropagation(); hapticImpact('light'); void askDeletePhoto({ id: photo.id, path: photo.storage_path }) }}
                  className="photo-del"
                >
                  <span><IconX size={12} /></span>
                </button>
              )}
            </div>
          ))}
          {isOwner && (
            // `<button>`, а не `<div>`: на компʼютері клавіатура — основний
            // ввід, а клікабельний `<div>` до неї недосяжний і читалці не
            // оголошується. Підпис тут — гліф «+», тому потрібен `aria-label`.
            // Скидання UA-стилів явне, щоб вигляд плитки не змінився.
            <button
              type="button"
              aria-label={tr('Додати фото')}
              className={photos.length > 0 ? 'photo-t ps-tile' : 'ps-act ps-act-wide'}
              onClick={() => fileInputRef.current?.click()}
              style={photos.length > 0 ? { background: 'var(--glass-card)', color: 'var(--t3)', cursor: 'pointer', font: 'inherit', padding: 0 } : undefined}
            >
              {/* Порожня смуга — одна пігулка з підписом, а не плитка 80px із
                  порожнечею поруч: на пристрої дві порожні секції займали пів екрана. */}
              {photos.length > 0 ? <IconPlus size={20} /> : <><IconCamera size={16} /><span>{tr('Додати фото')}</span></>}
            </button>
          )}
        </div>

        {isOwner && (
          <input
            aria-label={tr('Додати фото')}
            ref={fileInputRef}
            type="file"
            accept="image/*"
            multiple
            style={{ display: 'none' }}
            onChange={handleAddPhotos}
          />
        )}

        {/* Files section */}
        {/* Гість документів не бачить: політика сховища гостьової гілки не має,
            тож список малювався б, а кожен тап давав «Не вдалося відкрити».
            Рядки файлів гостю теж не віддаються (078). */}
        {!isGuest && (
          <div ref={filesSectionRef}>
            <FilesList propertyId={property.id} isOwner={isOwner} />
          </div>
        )}

        {property.description && (
          <>
            <div className="over"><span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconFile size={14} color="var(--violet)" />{tr('Опис')}</span></div>
            <div className="descr glass-s ps-surf">
              <div className="descr-t">{property.description}</div>
            </div>
          </>
        )}

        <div style={{ height: 100 }} />
      </div>

      {isOwner && property.status === 'free' && (
        <FloatingButton
          variant="success"
          icon={<IconKey size={16} />}
          label={tr('Здати в оренду')}
          onClick={() => {
            hapticImpact('light')
            // Префіл ставок робить САМ екран із рядка обʼєкта — передавати їх
            // через screenParams означало б тримати друге джерело правди.
            navigate('rent-property', { propertyId: property.id, dbId: property.db_id })
          }}
        />
      )}
      {isOwner && property.status === 'occupied' && (
        <FloatingButton
          variant="danger"
          icon={<IconCircleCheck size={16} />}
          label={tr('Звільнити обʼєкт')}
          onClick={() => { hapticImpact('light'); handleFreeProperty() }}
        />
      )}
      {property.owner_id === user?.id && property.status === 'for_sale' && (
        <FloatingButton
          variant="info"
          icon={<IconShare size={16} />}
          label={tr('Поділитись')}
          onClick={() => { hapticImpact('light'); navigate('sharing-analytics', { propertyId: property.id, dbId: screenParams.dbId }) }}
        />
      )}


    </div>
  )
}
