'use client'

import { useState, useEffect, useRef, useMemo } from 'react'
import { useAppStore, useAppSlice } from '@/store/appStore'
import { hapticSelection, hapticNotify } from '@/lib/telegram'
import { offlineGuard } from '@/lib/offline'
import { confirmAction } from '@/lib/confirm'
import { useProperties, nextSortBase } from '@/hooks/useProperties'
import { useDbType } from '@/hooks/useDbType'
import { useLandlords } from '@/hooks/useLandlords'
import { useFolders } from '@/hooks/useFolders'
import Header from '@/components/ui/Header'
import RetryState from '@/components/ui/RetryState'
import SkeletonLoader from '@/components/ui/SkeletonLoader'
import Toggle from '@/components/ui/Toggle'
import AutoTextarea from '@/components/ui/AutoTextarea'
import { IconRuler, IconLayers, IconLayoutGrid, IconActivity, IconBuilding, IconCurrencyDollar, IconBolt, IconCarGarage, IconFile, IconUser, IconKey, IconMapPin, IconEdit, IconFolder, IconChevronRight, IconTrash, IconCheck, IconPlus, IconAlertTriangle } from '@/components/Icons'
import { UTILITY_META } from '@/lib/utilityMeta'
import FilesList from '@/components/ui/FilesList'
import { currencySymbol, formatPrice, calcRent, calcUtilities, basisArea, rentUnitLabel, nextCopyName, bulkCreateNames, objectsWord, scrollFocusedIntoView, caretEdit, editDecimal, editInt } from '@/lib/utils'
import type { PropertyStatus, RentType, ParkingType, AreaBasis } from '@/types'
import { tr, locale } from '@/lib/i18n'
import { lsRemove } from '@/lib/localState'
import { useClosingConfirmation } from '@/hooks/useTelegram'
import { useLeaveGuard } from '@/lib/leaveGuard'
import { useFormDraft } from '@/lib/formDraft'
import { useOwnerCurrency } from '@/hooks/useOwnerCurrency'

const PARKING_TYPES = (): { v: ParkingType; l: string }[] => ([
  { v: 'underground', l: tr('Підземний') },
  { v: 'covered', l: tr('Критий') },
  { v: 'open', l: tr('Просто неба') },
])

export default function PropertyFormScreen() {
  const { screenParams, backThenReplace, back, showToast, user, isOnline, databases } = useAppSlice('screenParams', 'backThenReplace', 'back', 'showToast', 'user', 'isOnline', 'databases')
  const { properties, loadProperties, createProperty, createProperties, updateProperty, deleteProperty, loading, error: loadError } = useProperties(screenParams.dbId)
  const { folders, loaded: foldersLoaded, unavailable: foldersUnavailable, loadFolders, createFolder } = useFolders(screenParams.dbId)

  const editId = screenParams.propertyId
  const isEdit = !!editId
  const existing = properties.find(p => p.id === editId)

  // Duplicate mode: prefill from a source object but stay in create mode.
  const duplicateId = screenParams.duplicateId as string | undefined
  const dupSource = properties.find(p => p.id === duplicateId)
  const dupFilledRef = useRef(false)
  const dupFilledStaleRef = useRef(false)
  // id обʼєкта, яким уже заповнено форму (щоб не префілити повторно)
  const prefilledRef = useRef<string | null>(null)
  // Префіл зроблено з кеш-рядка (`_stale`) — його треба переграти РІВНО ОДИН
  // раз, коли мережа підтвердить свіжий рядок.
  const prefilledStaleRef = useRef(false)
  // `updated_at` рядка, з якого заповнено форму. Запис іде лише якщо рядок з
  // того часу не змінювали (див. `ifUnchangedSince` у useProperties). Береться
  // В ТОЙ САМИЙ МОМЕНТ, що й значення полів, тож перегравання префілу зі
  // свіжого рядка оновлює й мітку — вони завжди з одного знімка.
  const baselineRef = useRef<string | undefined>(undefined)
  // Найсвіжіший `handleSave` для дії тоста: замикання, захоплене при показі
  // тоста, надіслало б значення полів на МОМЕНТ конфлікту, а не на момент тапу.
  const saveRef = useRef<(() => Promise<void>) | null>(null)
  useEffect(() => { saveRef.current = handleSave })
  // Користувач уже щось увів. Тоді переграння префілу СКАСОВУЄТЬСЯ: свіжий рядок
  // не має права затерти введене (саме так виглядає «зміни не зберігаються»).
  const touchedRef = useRef(false)
  // Спроба завантаження в режимі редагування ЗАВЕРШИЛАСЬ (успішно чи ні).
  // Без цього «обʼєкта немає в списку» і «список ще їде» нерозрізненні.
  const [editLoadDone, setEditLoadDone] = useState(false)

  // Parking DBs get a spot-oriented field set (number/area/level/type/EV, flat
  // utilities, monthly-or-daily rate) instead of the office/apartment layout.
  // Тип бази — через `useDbType`, а не зі стору: стор наповнює лише
  // `DatabaseListScreen`, тож на холодному вході (deep-лінк `prop_`, гість,
  // редактор) `isParking` мовчки ставав false — і паркомісце діставало
  // ставку × площу замість пласкої суми ПЛЮС запис у не ту гілку колонок.
  const { isParking } = useDbType(screenParams.dbId)
  // Дефолт бази — для плейсхолдера: порожнє поле має читатись як «успадковано»,
  // а не як «нікого». Пропозиції збираються з уже введених значень власника.
  const dbLandlord = databases.find(d => d.id === screenParams.dbId)?.landlord_name ?? ''
  // Ставку вводять у валюті ВЛАСНИКА бази: редактор команди інакше бачив свій
  // символ, а число лягало в базу, що рахує в іншій валюті (080).
  const cur = useOwnerCurrency(screenParams.dbId, databases.find(d => d.id === screenParams.dbId)?.owner_id)
  const { landlords: landlordSuggestions } = useLandlords()

  const [name, setName] = useState('')
  const [floor, setFloor] = useState('')
  const [status, setStatus] = useState<PropertyStatus>('free')
  const [areaUseful, setAreaUseful] = useState('')
  const [areaTotal, setAreaTotal] = useState('')
  // Which area the per-m² rate multiplies by; default розрахункова (total).
  const [areaBasis, setAreaBasis] = useState<AreaBasis>('total')
  const [rentType, setRentType] = useState<RentType>('per_m2')
  const [rentRate, setRentRate] = useState('')
  const [utilitiesRate, setUtilitiesRate] = useState('')
  const [hasParking, setHasParking] = useState(false)
  const [parkingSpaces, setParkingSpaces] = useState('1')
  const [parkingType, setParkingType] = useState<ParkingType | ''>('')
  const [evCharger, setEvCharger] = useState(false)
  const [description, setDescription] = useState('')
  const [salePrice, setSalePrice] = useState('')
  const [tenantName, setTenantName] = useState('')
  const [landlordName, setLandlordName] = useState('')
  const [leaseStartDate, setLeaseStartDate] = useState('')
  const [leaseEndDate, setLeaseEndDate] = useState('')
  const [address, setAddress] = useState('')
  const [utilities, setUtilities] = useState<string[]>([])
  // Папка призначення. Create-режим може успадкувати з контексту (FAB усередині
  // папки передає screenParams.folderId).
  const [folderId, setFolderId] = useState<string | null>((screenParams.folderId as string | undefined) ?? null)
  const [folderOpen, setFolderOpen] = useState(false)
  const [newFolderName, setNewFolderName] = useState('')
  const [addingFolder, setAddingFolder] = useState(false)

  // Створення ЗАВЕРШУЄ вибір: нова папка одразу стає обраною — так само, як
  // це робив пікер до переходу на інлайновий список.
  async function addFolder() {
    const name = newFolderName.trim()
    if (!name || addingFolder) return
    setAddingFolder(true)
    try {
      const created = await createFolder(name)
      if (created) { setFolderId(created.id); setNewFolderName(''); setFolderOpen(false) }
    } finally {
      setAddingFolder(false)
    }
  }
  // Bulk creation: how many objects to create from this one form (create mode
  // only). Names are auto-numbered from the entered name.
  const [count, setCount] = useState(1)
  // Per-row overrides for bulk mode: name '' means «use the auto-numbered
  // name», empty areas fall back to the shared «Площа» fields. Offices on the
  // same floor rarely share a footprint — this lets each row differ without
  // N separate form visits.
  const [bulkRows, setBulkRows] = useState<{ name: string; areaUseful: string; areaTotal: string }[]>([])
  // Створення тримає чернетку (див. нижче), тож вихід звідти нічого не губить.
  const formValues = {
    name, floor, status, areaUseful, areaTotal, areaBasis, rentType, rentRate, utilitiesRate,
    hasParking, parkingSpaces, parkingType, evCharger, description, salePrice, tenantName,
    landlordName, leaseStartDate, leaseEndDate, address, utilities, folderId,
  }
  // Чернетка РЕДАГУВАННЯ (створення має власну, нижче). Готова, коли форму
  // заповнено зі СВІЖОГО рядка. Кеш — лише якщо завантаження завершилось, а
  // рядок ТАК і лишився кешованим (мережа впала). Саме `editLoadDone` не
  // годиться: він стає true на кадр раніше, ніж форма перезаповниться свіжим
  // рядком, — і чернетка відновлювалась за СТАРОЮ версією, затираючи новіші
  // дані з іншого пристрою (спіймав CI, локально гонка не відтворювалась).
  const editDraftReady = isEdit && prefilledRef.current !== null
    && (!prefilledStaleRef.current || (editLoadDone && !!existing?._stale))
  const editDraft = useFormDraft({
    id: isEdit && user && editId ? `${user.id}:prop-edit:${editId}` : null,
    values: formValues,
    ready: editDraftReady,
    base: baselineRef.current ?? null,
    apply: (v) => {
      setName(v.name); setFloor(v.floor); setStatus(v.status); setAreaUseful(v.areaUseful)
      setAreaTotal(v.areaTotal); setAreaBasis(v.areaBasis); setRentType(v.rentType); setRentRate(v.rentRate)
      setUtilitiesRate(v.utilitiesRate); setHasParking(v.hasParking); setParkingSpaces(v.parkingSpaces)
      setParkingType(v.parkingType); setEvCharger(v.evCharger); setDescription(v.description)
      setSalePrice(v.salePrice); setTenantName(v.tenantName); setLandlordName(v.landlordName)
      setLeaseStartDate(v.leaseStartDate); setLeaseEndDate(v.leaseEndDate); setAddress(v.address)
      setUtilities(v.utilities); setFolderId(v.folderId)
      // Відновлене — уже «правка людини»: свіжий рядок не сміє її затерти.
      touchedRef.current = true
    },
  })
  useLeaveGuard(formValues, isEdit || !!duplicateId, { forceDirty: editDraft.restored, onDiscard: editDraft.discard })

  useEffect(() => {
    setBulkRows(prev => {
      if (count <= 1) return []
      const next = prev.slice(0, count)
      while (next.length < count) next.push({ name: '', areaUseful: '', areaTotal: '' })
      return next
    })
  }, [count])

  useEffect(() => {
    if (screenParams.dbId) loadFolders(screenParams.dbId)
  }, [screenParams.dbId, loadFolders])

  // Папку, якої вже немає (видалена, відколи збережено чернетку чи відкрито
  // обʼєкт-джерело копії), скидаємо: поле й так показує «Без папки», а збереження
  // слало б мертвий uuid і падало на зовнішньому ключі («Некоректні дані»).
  // Лише коли список ДІЙСНО приїхав — інакше порожній список скидав би вибір.
  useEffect(() => {
    if (foldersLoaded && folderId && !folders.some((f) => f.id === folderId)) setFolderId(null)
  }, [foldersLoaded, folders, folderId])

  useClosingConfirmation()

  // ── Draft autosave (new object only) ────────────────────────────────────────
  // Closing confirmation guards against an accidental swipe-down, but a crash
  // or webview kill still loses typed input — the draft in localStorage
  // survives that. Restored automatically; «Очистити» in the toast discards.
  // Похідне, не стан. Порівняння без регістру й країв — «офіс 101 » і
  // «Офіс 101» для людини та сама назва.
  const nameTaken = useMemo(() => {
    const n = name.trim().toLowerCase()
    if (!n) return false
    return properties.some((p) => p.id !== editId && p.name.trim().toLowerCase() === n)
  }, [name, properties, editId])

  const isNewBlank = !isEdit && !duplicateId
  const draftKey = user && screenParams.dbId ? `draft_v1:${user.id}:prop-new:${screenParams.dbId}` : null
  const draftReadyRef = useRef(false)
  const [draftRestored, setDraftRestored] = useState(false)

  useEffect(() => {
    if (!isNewBlank || !draftKey || draftReadyRef.current) return
    draftReadyRef.current = true
    try {
      const raw = localStorage.getItem(draftKey)
      if (!raw) return
      const d = JSON.parse(raw) as Record<string, unknown>
      if (!d || typeof d !== 'object' || !(d.name || d.description || d.rentRate)) return
      setName(String(d.name ?? ''))
      setFloor(String(d.floor ?? ''))
      setStatus((d.status as PropertyStatus) ?? 'free')
      setAreaUseful(String(d.areaUseful ?? ''))
      setAreaTotal(String(d.areaTotal ?? ''))
      setAreaBasis((d.areaBasis as AreaBasis) ?? 'total')
      setRentType((d.rentType as RentType) ?? 'per_m2')
      setRentRate(String(d.rentRate ?? ''))
      setUtilitiesRate(String(d.utilitiesRate ?? ''))
      setHasParking(Boolean(d.hasParking))
      setParkingSpaces(String(d.parkingSpaces ?? '1'))
      setParkingType((d.parkingType as ParkingType | '') ?? '')
      setEvCharger(Boolean(d.evCharger))
      setDescription(String(d.description ?? ''))
      setSalePrice(String(d.salePrice ?? ''))
      setTenantName(String(d.tenantName ?? ''))
      setLandlordName(String(d.landlordName ?? ''))
      setLeaseStartDate(String(d.leaseStartDate ?? ''))
      setLeaseEndDate(String(d.leaseEndDate ?? ''))
      setAddress(String(d.address ?? ''))
      setUtilities(Array.isArray(d.utilities) ? (d.utilities as string[]) : [])
      setFolderId((d.folderId as string | null) ?? null)
      // РЯДОК У ФОРМІ, а не тост — і це не смак. Тост стоїть зверху
      // (60px) і 5с ПОВНІСТЮ накривав поле назви разом із відновленим
      // значенням, а його «Очистити» лягала рівно в центр поля: людина, що
      // тапала назву, щоб дописати чернетку, СТИРАЛА її. Рядок нічого не
      // перекриває й не зникає по таймеру.
      setDraftRestored(true)
    } catch { /* corrupted draft — ignore */ }
  }, [isNewBlank, draftKey])

  const clearDraft = () => {
    if (draftKey) lsRemove(draftKey)
    setDraftRestored(false)
    setName(''); setFloor(''); setStatus('free'); setAreaUseful(''); setAreaTotal(''); setAreaBasis('total')
    setRentType('per_m2'); setRentRate(''); setUtilitiesRate(''); setHasParking(false)
    setParkingSpaces('1'); setParkingType(''); setEvCharger(false); setDescription('')
    setSalePrice(''); setTenantName(''); setLandlordName(''); setLeaseStartDate(''); setLeaseEndDate('')
    setAddress(''); setUtilities([]); setFolderId(null)
  }

  useEffect(() => {
    if (!isNewBlank || !draftKey || !draftReadyRef.current) return
    const t = setTimeout(() => {
      try {
        if (name.trim() || description.trim() || rentRate) {
          localStorage.setItem(draftKey, JSON.stringify({
            name, floor, status, areaUseful, areaTotal, areaBasis, rentType, rentRate,
            utilitiesRate, hasParking, parkingSpaces, parkingType, evCharger,
            description, salePrice, tenantName, landlordName, leaseStartDate, leaseEndDate,
            address, utilities, folderId,
          }))
        } else {
          localStorage.removeItem(draftKey)
        }
      } catch { /* quota — best-effort */ }
    }, 600)
    return () => clearTimeout(t)
  }, [isNewBlank, draftKey, name, floor, status, areaUseful, areaTotal, areaBasis, rentType,
      rentRate, utilitiesRate, hasParking, parkingSpaces, parkingType, evCharger,
      description, salePrice, tenantName, landlordName, leaseStartDate, leaseEndDate, address, utilities, folderId])

  useEffect(() => {
    // Префіл РІВНО ОДИН раз на обʼєкт. Ефект залежить від `existing`, а це
    // обʼєкт зі списку properties — будь-яке фонове оновлення списку давало
    // нову ідентичність, ефект перезапускався і ЗАТИРАВ уже введений текст
    // значеннями з БД (користувач бачив «зміни не зберігаються»).
    //
    // Виняток — рівно одне переграння: перший кадр списку може прийти з SWR-кешу
    // (`_stale`), і префіл з нього показав би СТАРУ ставку. Коли мережа
    // підтверджує рядок, заповнюємо ще раз — далі знову жодного разу. Але якщо
    // користувач уже почав правити, переграння скасовується: краще показати
    // введене ним, ніж «випадково» відкотити на серверне.
    const upgradeFromStale = prefilledStaleRef.current && !existing?._stale && !touchedRef.current
    if (isEdit && existing && (prefilledRef.current !== existing.id || upgradeFromStale)) {
      prefilledRef.current = existing.id
      prefilledStaleRef.current = !!existing._stale
      baselineRef.current = existing.updated_at
      setName(existing.name)
      setFloor(existing.floor ?? '')
      setStatus(existing.status)
      setAreaUseful(String(existing.area_useful ?? ''))
      setAreaTotal(String(existing.area_total ?? ''))
      setAreaBasis(existing.area_basis ?? 'total')
      setRentType(existing.rent_type)
      setRentRate(String(existing.rent_rate ?? ''))
      setUtilitiesRate(String(existing.utilities_rate ?? ''))
      setHasParking(existing.has_parking)
      setParkingSpaces(String(existing.parking_spaces))
      setParkingType(existing.parking_type ?? '')
      setEvCharger(existing.ev_charger ?? false)
      setDescription(existing.description ?? '')
      setAddress(existing.address ?? '')
      setUtilities(existing.utilities ?? [])
      setSalePrice(String(existing.sale_price ?? ''))
      setTenantName(existing.tenant_name ?? '')
      setLandlordName(existing.landlord_name ?? '')
      setLeaseStartDate(existing.lease_start_date ?? '')
      setLeaseEndDate(existing.lease_end_date ?? '')
      setFolderId(existing.folder_id ?? null)
    } else if (isEdit) {
      void loadProperties(screenParams.dbId).finally(() => setEditLoadDone(true))
    }
  }, [isEdit, existing, screenParams.dbId, loadProperties])

  // Create mode also needs the existing list: bulk naming skips taken names
  // and batch sort_order continues from the current maximum — both are wrong
  // against an empty list. SWR cache makes this paint-cheap.
  useEffect(() => {
    if (!isEdit && !duplicateId && screenParams.dbId) loadProperties(screenParams.dbId)
  }, [isEdit, duplicateId, screenParams.dbId, loadProperties])

  // Duplicate prefill — everything except tenant/lease/photos/files: a copy
  // starts free. Runs once (ref-guarded) so typing is never overwritten.
  useEffect(() => {
    if (isEdit || !duplicateId) return
    // Те саме одне переграння, що і в edit-режимі: копія, знята з кеш-рядка,
    // мусить оновитись, коли приїде свіже джерело.
    if (dupFilledRef.current && !(dupFilledStaleRef.current && !dupSource?._stale)) return
    if (!dupSource) { loadProperties(screenParams.dbId); return }
    dupFilledRef.current = true
    dupFilledStaleRef.current = !!dupSource._stale
    setName(nextCopyName(dupSource.name, properties.map(p => p.name)))
    setFloor(dupSource.floor ?? '')
    setStatus('free')
    setAreaUseful(String(dupSource.area_useful ?? ''))
    setAreaTotal(String(dupSource.area_total ?? ''))
    setAreaBasis(dupSource.area_basis ?? 'total')
    setRentType(dupSource.rent_type)
    setRentRate(String(dupSource.rent_rate ?? ''))
    setUtilitiesRate(String(dupSource.utilities_rate ?? ''))
    setHasParking(dupSource.has_parking)
    setParkingSpaces(String(dupSource.parking_spaces))
    setParkingType(dupSource.parking_type ?? '')
    setEvCharger(dupSource.ev_charger ?? false)
    setDescription(dupSource.description ?? '')
    setAddress(dupSource.address ?? '')
    setUtilities(dupSource.utilities ?? [])
    setSalePrice(String(dupSource.sale_price ?? ''))
    setFolderId(dupSource.folder_id ?? null)
  }, [isEdit, duplicateId, dupSource, properties, screenParams.dbId, loadProperties])

  // Parking rate is monthly-per-spot or daily — never $/m². Default a new
  // parking spot to a fixed monthly rate so the per_m2 office default never
  // leaks into a parking form (where that segment isn't even shown).
  useEffect(() => {
    if (isParking && !isEdit && rentType === 'per_m2') setRentType('fixed')
  }, [isParking, isEdit, rentType])

  // Only per_m2 needs a useful area to multiply; fixed (monthly) and per_day
  // (daily) are the rate itself, so don't gate them on area.
  const previewArea = basisArea(parseFloat(areaUseful) || undefined, parseFloat(areaTotal) || undefined, areaBasis)
  const rentCalc = parseFloat(rentRate) && (rentType !== 'per_m2' || previewArea)
    ? calcRent(previewArea, parseFloat(rentRate), rentType)
    : 0
  // Превʼю гейтилось на `areaTotal` — тобто на площі, якої обʼєкт із базою
  // «корисна» може не мати взагалі, і тоді форма показувала 0, картка $3, а
  // правильна відповідь була $125. ТРИ різні числа за той самий рядок.
  // Тепер обидві поверхні рахують ОДНИМ виразом: пласко для паркінга,
  // ставка × базова площа для решти.
  const utilsRateNum = parseFloat(utilitiesRate) || 0
  const utilsCalc = isParking
    ? utilsRateNum
    : (previewArea && utilsRateNum ? calcUtilities(previewArea, utilsRateNum) : 0)
  // A daily rate and a monthly utilities charge aren't the same unit — only sum
  // them into a monthly total when the rent itself is monthly.
  const total = rentType === 'per_day' ? 0 : rentCalc + utilsCalc

  function toggleUtility(id: string) {
    hapticSelection()
    setUtilities(prev =>
      prev.includes(id) ? prev.filter(u => u !== id) : [...prev, id]
    )
  }

  const canSave = name.trim().length > 0

  const BULK_MAX = 50
  const bulkNames = useMemo(
    () => (!isEdit && count > 1 && name.trim()
      ? bulkCreateNames(name, count, properties.map(p => p.name))
      : null),
    [isEdit, count, name, properties],
  )
  const saveLabel = isEdit
    ? tr('Зберегти зміни')
    : count > 1 ? tr('Додати {0} {1}', count, objectsWord(count)) : tr('Додати обʼєкт')

  // Returns the numeric value, or undefined if string is empty/invalid.
  // Avoids the `parseFloat('0') || undefined` pitfall where 0 is silently dropped.
  function numOrUndef(s: string): number | undefined {
    if (s.trim() === '') return undefined
    const n = parseFloat(s)
    return isNaN(n) ? undefined : n
  }

  async function handleDeleteProperty() {
    if (!editId) return
    const ok = await confirmAction({
      title: tr('Видалити обʼєкт?'),
      message: tr('Обʼєкт «{0}» буде видалено. Це незворотно.', name),
      confirmLabel: tr('Видалити'),
      destructive: true,
    })
    if (!ok || offlineGuard()) return
    await deleteProperty(editId, screenParams.dbId!)
  }

  async function handleSave() {
    if (!canSave || !screenParams.dbId) return
    if (!isOnline) hapticNotify('error')
    if (offlineGuard()) return

    // Reject non-numeric values the browser's number input allows on some Android keyboards
    if (areaUseful && numOrUndef(areaUseful) === undefined) {
      showToast({ type: 'error', title: tr('Некоректне значення'), subtitle: tr('Корисна площа — лише число') }); return
    }
    if (areaTotal && numOrUndef(areaTotal) === undefined) {
      showToast({ type: 'error', title: tr('Некоректне значення'), subtitle: tr('Розрахункова площа — лише число') }); return
    }
    if (rentRate && numOrUndef(rentRate) === undefined) {
      showToast({ type: 'error', title: tr('Некоректне значення'), subtitle: tr('Орендна ставка — лише число') }); return
    }
    if (utilitiesRate && numOrUndef(utilitiesRate) === undefined) {
      showToast({ type: 'error', title: tr('Некоректне значення'), subtitle: tr('Ставка експлуатаційних — лише число') }); return
    }

    if (status === 'for_sale' && salePrice && numOrUndef(salePrice) === undefined) {
      showToast({ type: 'error', title: tr('Некоректне значення'), subtitle: tr('Ціна продажу — лише число') }); return
    }

    const au = numOrUndef(areaUseful) ?? 0
    const at = numOrUndef(areaTotal) ?? 0
    const rr = numOrUndef(rentRate) ?? 0
    const ur = numOrUndef(utilitiesRate) ?? 0
    const sp = numOrUndef(salePrice) ?? 0
    if (au < 0 || at < 0 || rr < 0 || ur < 0 || sp < 0) {
      showToast({ type: 'error', title: tr('Значення не може бути відʼємним') })
      return
    }
    if (au > 0 && at > 0 && au > at) {
      showToast({ type: 'error', title: tr('Корисна площа більша за розрахункову') })
      return
    }
    if (status === 'occupied' && leaseStartDate && leaseEndDate && leaseEndDate < leaseStartDate) {
      showToast({ type: 'error', title: tr('Дата закінчення оренди раніше початку') })
      return
    }
    // Хаптик успіху свідомо НЕ тут: раніше він спрацьовував ДО запиту, тобто
    // рука відчувала «збережено» ще до того, як сервер про це дізнався.
    // ПОРОЖНЄ ПОЛЕ В РЕЖИМІ РЕДАГУВАННЯ — ЦЕ `null`, А НЕ `undefined`.
    // `JSON.stringify` викидає ключі зі значенням `undefined`, тобто такий ключ
    // просто НЕ ПОТРАПЛЯЄ в тіло PATCH, і колонка лишається старою. Форма при
    // цьому рапортує «Збережено», а після повторного відкриття значення
    // повертається — очистити поверх раз заповнене поле було неможливо взагалі.
    // У create-режимі `undefined` навпаки правильний: він віддає колонку її
    // DEFAULT-у.
    const blank = <T,>(v: T | undefined): T | null | undefined => (isEdit ? (v ?? null) : v)
    const payload = {
      db_id: screenParams.dbId!,
      name: name.trim(),
      floor: blank(floor.trim() || undefined),
      address: blank(address.trim() || undefined),
      status,
      // Пропускаємо, коли папки недоступні на бекенді (043 не застосовано) —
      // useProperties однаково зріже folder_id, але не варто слати зайве.
      folder_id: foldersUnavailable ? undefined : folderId,
      area_useful: blank(numOrUndef(areaUseful)),
      // A parking spot has a single area; the office useful/total split doesn't apply.
      area_total: isParking ? blank(undefined) : blank(numOrUndef(areaTotal)),
      // A parking spot has one area, so its basis is always that area (useful).
      area_basis: isParking ? 'useful' : areaBasis,
      rent_type: rentType,
      rent_rate: blank(numOrUndef(rentRate)),
      utilities_rate: blank(numOrUndef(utilitiesRate)),
      // A parking spot never "has parking" of its own and carries no utility tags.
      has_parking: isParking ? false : hasParking,
      // Clearing the field leaves parkingSpaces '' → parseInt is NaN; floor to 1.
      parking_spaces: !isParking && hasParking ? Math.max(1, parseInt(parkingSpaces, 10) || 1) : 0,
      parking_type: isParking ? (parkingType || null) : null,
      ev_charger: isParking ? evCharger : false,
      utilities: !isParking && utilities.length > 0 ? utilities : null,
      description: blank(description.trim() || undefined),
      sale_price: status === 'for_sale' ? blank(numOrUndef(salePrice)) : null,
      tenant_name: status === 'occupied' ? blank(tenantName.trim() || undefined) : null,
      // БЕЗ статусного гейта і БЕЗ нулювання: орендодавець переживає і зміну
      // орендаря, і звільнення обʼєкта. Порожнє поле = «як у базі» (успадкування),
      // тож пишемо undefined→null через `blank`, а не порожній рядок.
      landlord_name: blank(landlordName.trim() || undefined),
      lease_start_date: status === 'occupied' ? blank(leaseStartDate || undefined) : null,
      lease_end_date: status === 'occupied' ? blank(leaseEndDate || undefined) : null,
    }

    if (isEdit && editId) {
      // Результат ПЕРЕВІРЯЄТЬСЯ. Раніше він ігнорувався, тож на невдалому
      // збереженні користувача викидало з форми (втрачаючи всі правки) на
      // екран деталей зі СТАРИМИ значеннями — а єдиний тост зі скаргою
      // встигав зникнути. Гілки СТВОРЕННЯ поруч завжди перевіряли `ok`.
      const ok = await updateProperty(editId, payload, {
        ifUnchangedSince: baselineRef.current,
        onConflict: (latest) => {
          // Нова мітка — і повторне збереження перезапише чужі зміни СВІДОМО:
          // користувач бачив повідомлення. Тап по головній кнопці робить те саме.
          baselineRef.current = latest
          showToast({
            type: 'error',
            title: tr('Обʼєкт змінили в іншому місці'),
            subtitle: tr('Збереження перезапише ці зміни'),
            actionLabel: tr('Перезаписати'),
            onAction: () => { void saveRef.current?.() },
          })
        },
      })
      if (!ok) return
      editDraft.clear()
      hapticNotify('success')
      // Повертаємось РІВНО туди, звідки відкрили форму.
      // • з екрана обʼєкта → backThenReplace: знімає попередній (той самий)
      //   екран деталей і ставить свіжий, щоб у history не було дубля;
      // • зі списку обʼєктів (кнопка «Редагувати» на картці) → просто back:
      //   раніше тут теж стояв backThenReplace('property-detail') і він ЗʼЇДАВ
      //   зі стека сам список — Back з деталей стрибав аж у список баз.
      if (useAppStore.getState().history.at(-1)?.screen === 'property-detail') {
        backThenReplace('property-detail', { propertyId: editId, dbId: screenParams.dbId })
      } else {
        back()
      }
    } else if (count > 1 && bulkNames) {
      // Bulk: shared fields + per-row overrides (name, areas). Empty row
      // fields fall back to the shared values from the form.
      const finalNames = bulkNames.map((auto, i) => (bulkRows[i]?.name.trim() || auto))
      const existingNames = new Set(properties.map(p => p.name))
      const seen = new Set<string>()
      for (const n of finalNames) {
        if (seen.has(n) || existingNames.has(n)) {
          showToast({ type: 'error', title: tr('Імʼя повторюється'), subtitle: tr('«{0}» вже існує або вжито двічі', n) })
          return
        }
        seen.add(n)
      }

      const rows: { au?: number; at?: number }[] = []
      for (let i = 0; i < count; i++) {
        const rawAu = bulkRows[i]?.areaUseful ?? ''
        const rawAt = bulkRows[i]?.areaTotal ?? ''
        if (rawAu && numOrUndef(rawAu) === undefined) {
          showToast({ type: 'error', title: tr('Некоректне значення'), subtitle: tr('{0}: площа — лише число', finalNames[i]) }); return
        }
        if (rawAt && numOrUndef(rawAt) === undefined) {
          showToast({ type: 'error', title: tr('Некоректне значення'), subtitle: tr('{0}: площа — лише число', finalNames[i]) }); return
        }
        const rowAu = numOrUndef(rawAu) ?? numOrUndef(areaUseful)
        const rowAt = isParking ? undefined : (numOrUndef(rawAt) ?? numOrUndef(areaTotal))
        if ((rowAu ?? 0) < 0 || (rowAt ?? 0) < 0) {
          showToast({ type: 'error', title: tr('Значення не може бути відʼємним'), subtitle: finalNames[i] }); return
        }
        if (rowAu && rowAt && rowAu > rowAt) {
          showToast({ type: 'error', title: tr('Корисна площа більша за розрахункову'), subtitle: finalNames[i] }); return
        }
        rows.push({ au: rowAu, at: rowAt })
      }

      // The whole batch shares one created_at (single INSERT), so give rows
      // explicit sort_order — otherwise their list order is arbitrary.
      const sortBase = nextSortBase(properties)
      const ok = await createProperties(finalNames.map((n, i) => ({
        ...payload,
        name: n,
        area_useful: rows[i].au,
        area_total: rows[i].at,
        sort_order: sortBase + (i + 1) * 100,
      })))
      if (ok) hapticNotify('success')
      if (ok && draftKey) lsRemove(draftKey)
    } else {
      // Той самий рахунок, що в масовому: без нього рядок діставав 0 і після
      // ручного впорядкування (100, 200, …) новий обʼєкт стрибав на початок.
      const ok = await createProperty({ ...payload, sort_order: nextSortBase(properties) + 100 })
      if (ok) hapticNotify('success')
      if (ok && draftKey) lsRemove(draftKey)
    }
  }

  // РЕДАГУВАННЯ БЕЗ ДАНИХ — НЕ ФОРМА. Доти тут малювались ПОРОЖНІ поля з
  // плейсхолдерами («Офіс 101», «47»), що виглядали як справжні значення,
  // статусом «Вільно» і активним «Зберегти зміни». Один дотик слав PATCH, де
  // кожне незаповнене поле — `null`: площі, ставки, орендар, договір і опис
  // стирались, а тригер архіву ще й закривав оренду. Видалення з порожньої
  // форми теж було доступне. Тож поки рядка немає — заглушка, а коли спроба
  // завантаження завершилась без нього — повтор із поясненням.
  if (isEdit && !existing) {
    return (
      <div className="scr bg-blue">
        <Header title={tr('Редагування')} backLabel={tr('Назад')} />
        <div className="body">
          {editLoadDone && !loading ? (
            <RetryState
              title={tr('Не вдалося завантажити обʼєкт')}
              subtitle={loadError ?? tr('Обʼєкт не знайдено')}
              onRetry={() => {
                setEditLoadDone(false)
                void loadProperties(screenParams.dbId).finally(() => setEditLoadDone(true))
              }}
            />
          ) : (
            <SkeletonLoader rows={5} />
          )}
        </div>
      </div>
    )
  }

  return (
    <div className="scr bg-blue">
      <Header
        title={isEdit ? tr('Редагування') : tr('Новий обʼєкт')}
        backLabel={isEdit ? tr('Назад') : tr('База')}
        right={
          isEdit ? (
            <button
              className="hdr-a"
              aria-label={tr('Видалити обʼєкт')}
              onClick={handleDeleteProperty}
              style={{ color: 'var(--err)' }}
            >
              <IconTrash size={16} />
            </button>
          ) : <div className="hdr-sp" />
        }
      />

      <div
        className="body has-flow-cta"
        onFocusCapture={scrollFocusedIntoView}
        onInputCapture={() => { touchedRef.current = true }}
      >
        {editDraft.restored && (
          <div className="draft-note" role="status">
            <span className="draft-note-t">
              {tr('Чернетку відновлено')}
              <span className="draft-note-s">{tr('Незбережені зміни з минулого разу')}</span>
            </span>
            <button type="button" className="draft-note-act" onClick={() => { hapticSelection(); editDraft.discard() }}>
              {tr('Скасувати зміни')}
            </button>
          </div>
        )}
        {draftRestored && (
          <div className="draft-note" role="status">
            <span className="draft-note-t">
              {tr('Чернетку відновлено')}
              <span className="draft-note-s">{tr('Незбережений обʼєкт з минулого разу')}</span>
            </span>
            <button type="button" className="draft-note-act" onClick={() => { hapticSelection(); clearDraft() }}>
              {tr('Очистити')}
            </button>
          </div>
        )}
        {/* Basic */}
        <div className="over"><span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconBuilding size={14} color="var(--info)" />{tr('Основне')}</span></div>
        <div className="fg glass-s" style={{ margin: '0 var(--g3) var(--g4)' }}>
          <div className="fr">
            <span className="fr-l" style={{ display: 'flex', alignItems: 'center', gap: 5 }}><IconEdit size={14} color="var(--t3)" />{isParking ? tr('Номер місця') : tr('Назва')}</span>
            <input aria-label={isParking ? tr('Номер місця') : tr('Назва обʼєкта')} className="fr-i" placeholder={isParking ? '№ 42, A-15' : tr('Офіс 101')} maxLength={100} value={name} onChange={e => setName(e.target.value)} autoFocus={!isEdit} />
          </div>
          {/* ПОПЕРЕДЖЕННЯ, А НЕ ЗАБОРОНА: два «Комора» в одній базі бувають
              законно. Але імпорт із CSV дублікати ПРОПУСКАЄ і перелічує
              поіменно, а ручне введення досі мовчки клало другий такий самий
              рядок — тобто той самий застосунок відповідав на те саме питання
              двома різними способами. Дешево, бо список у режимі створення вже
              завантажений (для `bulkCreateNames`). */}
          {nameTaken && (
            <div className="fr-note" role="status">
              <IconAlertTriangle size={14} color="var(--warn-fg)" />
              {tr('Обʼєкт із такою назвою вже є в базі')}
            </div>
          )}
          {!isEdit && (
            <div className="fr">
              <span className="fr-l" style={{ display: 'flex', alignItems: 'center', gap: 5 }}>
                <IconLayoutGrid size={14} color="var(--t3)" />{tr('Кількість')}
              </span>
              {/* marginLeft:auto — контрол праворуч, як інпути/сегменти сусідніх рядків */}
              <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--g2-5)', marginLeft: 'auto' }}>
                <button
                  className="step-btn"
                  aria-label={tr('Менше обʼєктів')}
                  onClick={() => { hapticSelection(); setCount(c => Math.max(1, c - 1)) }}
                  disabled={count <= 1}
                >−</button>
                <span className="num" style={{ minWidth: 28, textAlign: 'center', fontSize: 'var(--fs-call)', fontWeight: 'var(--fw-semi)', color: 'var(--t1)' }}>{count}</span>
                <button
                  className="step-btn"
                  aria-label={tr('Більше обʼєктів')}
                  onClick={() => { hapticSelection(); setCount(c => Math.min(BULK_MAX, c + 1)) }}
                  disabled={count >= BULK_MAX}
                >+</button>
              </div>
            </div>
          )}
          <div className="fr">
            <span className="fr-l" style={{ display: 'flex', alignItems: 'center', gap: 5 }}><IconLayers size={14} color="var(--t3)" />{isParking ? tr('Рівень / поверх') : tr('Поверх')}</span>
            <input aria-label={isParking ? tr('Рівень') : tr('Поверх')} className="fr-i" type="text" inputMode="text" placeholder={isParking ? tr('-1, 2, підвал') : tr('1, 2, B-1, МП')} maxLength={20} value={floor} onChange={e => setFloor(e.target.value)} />
          </div>
          <div className="fr">
            <span className="fr-l" style={{ display: 'flex', alignItems: 'center', gap: 5 }}><IconMapPin size={14} color="var(--t3)" />{tr('Адреса')}</span>
            <input aria-label={tr('Адреса')} className="fr-i" type="text" placeholder={tr('вул. Хрещатик, 1')} maxLength={200} value={address} onChange={e => setAddress(e.target.value)} />
          </div>
          <div className="fr">
            <span className="fr-l" style={{ display: 'flex', alignItems: 'center', gap: 5 }}><IconActivity size={14} color="var(--t3)" />{tr('Статус')}</span>
            <div className="fr-seg" style={{ maxWidth: 220 }}>
              {([
                { v: 'free', l: tr('Вільно') },
                { v: 'occupied', l: tr('Зайнято') },
                { v: 'for_sale', l: tr('Продаж') },
              ] as const).map(({ v, l }) => (
                <button type="button" key={v} className={`fr-seg-b ${status === v ? 'on' : ''}`} onClick={() => { hapticSelection(); setStatus(v) }}>{l}</button>
              ))}
            </div>
          </div>
          {/* Вибір папки — ІНЛАЙНОВИЙ, а не шит і не окремий екран. Причина
              структурна: значення потрібне НЕЗБЕРЕЖЕНІЙ формі, а перехід на
              інший маршрут розмонтував би її разом з усіма правками (чернетка
              є лише в режимі створення). Оверлея тут теж не треба — це
              звичайне поле форми, і клавіатура для «нової папки» працює як у
              будь-якого іншого поля екрана. */}
          {!foldersUnavailable && (
            <>
              <button
                type="button"
                className="fr fr-tap"
                aria-expanded={folderOpen}
                onClick={() => { hapticSelection(); setFolderOpen(o => !o) }}
              >
                <span className="fr-l" style={{ display: 'flex', alignItems: 'center', gap: 5 }}><IconFolder size={14} color="var(--t3)" />{tr('Папка')}</span>
                <div style={{ marginLeft: 'auto', display: 'flex', alignItems: 'center', gap: 'var(--g1)', color: 'var(--t1)', fontSize: 'var(--fs-call)' }}>
                  <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: 180 }}>
                    {folders.find(f => f.id === folderId)?.name ?? tr('Без папки')}
                  </span>
                  <span style={{ display: 'flex', transform: folderOpen ? 'rotate(90deg)' : 'none', transition: 'transform var(--dur-sm) var(--ease-out)' }}>
                    <IconChevronRight size={16} color="var(--t4)" />
                  </span>
                </div>
              </button>
              {folderOpen && (
                <>
                  <button
                    type="button"
                    className="fr fr-tap fr-sub"
                    onClick={() => { hapticSelection(); setFolderId(null); setFolderOpen(false) }}
                  >
                    <span className="fr-l">{tr('Без папки')}</span>
                    {folderId === null && <span style={{ marginLeft: 'auto', display: 'flex' }}><IconCheck size={16} color="var(--ok)" /></span>}
                  </button>
                  {folders.map(f => (
                    <button
                      key={f.id}
                      type="button"
                      className="fr fr-tap fr-sub"
                      onClick={() => { hapticSelection(); setFolderId(f.id); setFolderOpen(false) }}
                    >
                      <span className="fr-l">{f.name}</span>
                      {folderId === f.id && <span style={{ marginLeft: 'auto', display: 'flex' }}><IconCheck size={16} color="var(--ok)" /></span>}
                    </button>
                  ))}
                  <div className="fr fr-sub">
                    <span className="fr-l" style={{ display: 'flex', alignItems: 'center', gap: 5 }}><IconPlus size={14} color="var(--t3)" />{tr('Нова')}</span>
                    <input
                      className="fr-i"
                      aria-label={tr('Назва нової папки')}
                      placeholder={tr('Назва папки…')}
                      value={newFolderName}
                      maxLength={40}
                      onChange={(e) => setNewFolderName(e.target.value)}
                      onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); void addFolder() } }}
                    />
                    <button
                      type="button"
                      className="fr-add"
                      aria-label={tr('Додати папку')}
                      disabled={!newFolderName.trim() || addingFolder}
                      onClick={() => void addFolder()}
                    >
                      <IconCheck size={16} />
                    </button>
                  </div>
                </>
              )}
            </>
          )}
          {/* ОРЕНДОДАВЕЦЬ — той, хто ЗДАЄ. Свідомо ПОЗА гілкою
              `status === 'occupied'`: це властивість самого простору, а не
              орендних відносин, тож він лишається й на вільному обʼєкті, і на
              виставленому на продаж. З тієї ж причини його НЕ нулює збереження
              поза статусом «Зайнято» (на відміну від орендаря нижче).

              Порожнє поле означає «як у базі» — плейсхолдер показує успадковане
              значення, тож стан читається без окремого підпису.

              Підпис саме «Орендодавець», а не «Найменування»: рядок орендаря
              нижче вже так називається, і два ВІЗУАЛЬНО ІДЕНТИЧНІ підписи в
              одній формі розрізнялись би лише оверлайном секції. Заодно рядок
              живе тут, а не власною секцією: та зсувала весь блок площі нижче в
              градієнті, який світлішає донизу, — і «м²» падало під WCAG AA.

              Плейсхолдер КОРОТКИЙ («ТОВ або ФОП», не «ТОВ «Назва» або ФОП»)
              через довгий підпис: `.fr-l` має `flex:0 0 auto`, тож бере скільки
              треба, і полю лишалось 175px при потребі 174 — ОДИН піксель. У
              Chromium раннера (148 проти 141 тут) метрики шрифту інші, і той
              піксель зникав: кадр показував «…або ФО». Гард не бреше — він
              міряє те, що є, — просто 1px запасу не переживає зміну збірки.

              А ОСТАННІМ рядком секції він стоїть з тієї ж причини, заміряної
              вдруге: поставлений вище (одразу після Адреси) він зсував пікер
              папок на 48px, і «Без папки» падало на 4.22:1. Тобто місце рядка
              у формі — це не смак, а бюджет контрасту для всього, що НИЖЧЕ. */}
          <div className="fr">
            <span className="fr-l" style={{ display: 'flex', alignItems: 'center', gap: 5 }}><IconUser size={14} color="var(--t3)" />{tr('Орендодавець')}</span>
            <input
              aria-label={tr('Орендодавець')}
              className="fr-i"
              placeholder={dbLandlord || tr('ТОВ або ФОП')}
              maxLength={200}
              value={landlordName}
              onChange={e => setLandlordName(e.target.value)}
              list={landlordSuggestions.length > 0 ? 'landlord-options' : undefined}
            />
            {landlordSuggestions.length > 0 && (
              <datalist id="landlord-options">
                {landlordSuggestions.map((l) => <option key={l} value={l} />)}
              </datalist>
            )}
          </div>
        </div>

        {/* Bulk rows: per-object name + areas; everything else is shared.
            Empty fields inherit the auto name / shared «Площа» values shown
            as placeholders. */}
        {bulkNames && (
          <>
            <div className="over">
              <span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}>
                <IconLayoutGrid size={14} color="var(--info)" />{tr('Буде створено')}
              </span>
              <span className="over-a">{count} {objectsWord(count)}</span>
            </div>
            <div
              className="fg glass-s"
              style={{
                margin: '0 var(--g3) var(--g4)', padding: 'var(--g1) 0',
                maxHeight: 332, overflowY: 'auto',
                overscrollBehavior: 'contain', WebkitOverflowScrolling: 'touch',
              }}
            >
              {bulkNames.map((auto, i) => {
                const row = bulkRows[i] ?? { name: '', areaUseful: '', areaTotal: '' }
                const setRow = (patch: Partial<typeof row>) =>
                  setBulkRows(prev => prev.map((r, j) => (j === i ? { ...r, ...patch } : r)))
                // 62px вміщали лише «85»: «1250.75» показувалось як «50.75» —
                // площа обрізалась ЗЛІВА, і помилку не видно (`_field-fit`).
                // Площі не стискаються, ужимається назва (у неї є плейсхолдер).
                const inputStyle: React.CSSProperties = {
                  width: 84, flexShrink: 0, padding: '7px var(--g1-5)', textAlign: 'right',
                  fontSize: 'var(--fs-call)', color: 'var(--t1)',
                  background: 'var(--glass-2)', border: '.5px solid var(--glass-bd)',
                  borderRadius: 'var(--r-xs)',
                }
                return (
                  <div key={i} style={{ display: 'flex', alignItems: 'center', gap: 'var(--g2)', padding: '5px var(--g3)' }}>
                    <input
                      aria-label={tr('Назва обʼєкта {0}', i + 1)}
                      style={{ ...inputStyle, flex: 1, flexShrink: 1, width: 'auto', minWidth: 0, padding: '7px var(--g2)', textAlign: 'left' }}
                      placeholder={auto}
                      maxLength={100}
                      value={row.name}
                      onChange={e => setRow({ name: e.target.value })}
                    />
                    <input
                      aria-label={tr('Корисна площа обʼєкта {0}', i + 1)}
                      className="num"
                      style={inputStyle}
                      type="text" inputMode="decimal"
                      placeholder={areaUseful || '—'}
                      value={row.areaUseful}
                      onChange={e => setRow({ areaUseful: caretEdit(e, editDecimal) })}
                    />
                    {!isParking && (
                      <>
                        <span style={{ color: 'var(--t4)', fontSize: 'var(--fs-cap1)' }}>/</span>
                        <input
                          aria-label={tr('Розрахункова площа обʼєкта {0}', i + 1)}
                          className="num"
                          style={inputStyle}
                          type="text" inputMode="decimal"
                          placeholder={areaTotal || '—'}
                          value={row.areaTotal}
                          onChange={e => setRow({ areaTotal: caretEdit(e, editDecimal) })}
                        />
                      </>
                    )}
                    <span style={{ color: 'var(--t3)', fontSize: 'var(--fs-cap1)', flexShrink: 0 }}>{tr('м²')}</span>
                  </div>
                )
              })}
            </div>
          </>
        )}

        {/* Sale price — shown only when for_sale */}
        {status === 'for_sale' && (
          <>
            <div className="over"><span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconCurrencyDollar size={14} color="var(--ok-fg)" />{tr('Продаж')}</span></div>
            <div className="fg glass-s" style={{ margin: '0 var(--g3) var(--g4)' }}>
              <div className="fr">
                <span className="fr-l" style={{ display: 'flex', alignItems: 'center', gap: 5 }}><IconCurrencyDollar size={14} color="var(--t3)" />{tr('Ціна продажу')}</span>
                <input aria-label={tr('Ціна продажу')} className="fr-i" type="text" inputMode="decimal" maxLength={12} placeholder="150000" value={salePrice} onChange={e => setSalePrice(caretEdit(e, editDecimal))} />
                <span className="fr-u">{currencySymbol(cur)}</span>
              </div>
            </div>
          </>
        )}

        {/* Tenant info — shown only when occupied */}
        {status === 'occupied' && (
          <>
            <div className="over"><span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconUser size={14} color="var(--violet)" />{tr('Орендар')}</span></div>
            <div className="fg glass-s" style={{ margin: '0 var(--g3) var(--g4)' }}>
              <div className="fr">
                <span className="fr-l" style={{ display: 'flex', alignItems: 'center', gap: 5 }}><IconUser size={14} color="var(--t3)" />{tr('Найменування')}</span>
                <input aria-label={tr('Орендар')} className="fr-i" placeholder={tr('ТОВ або ФОП')} maxLength={200} value={tenantName} onChange={e => setTenantName(e.target.value)} />
              </div>
              <div className="fr">
                <span className="fr-l" style={{ display: 'flex', alignItems: 'center', gap: 5 }}><IconKey size={14} color="var(--t3)" />{tr('Договір з')}</span>
                <input aria-label={tr('Договір від')} className="fr-i" type="date" lang={locale()} value={leaseStartDate} onChange={e => setLeaseStartDate(e.target.value)}
                  style={{ colorScheme: 'dark' }} />
              </div>
              <div className="fr">
                <span className="fr-l" style={{ display: 'flex', alignItems: 'center', gap: 5 }}><IconKey size={14} color="var(--t3)" />{tr('Договір до')}</span>
                <input aria-label={tr('Договір до')} className="fr-i" type="date" lang={locale()} value={leaseEndDate} onChange={e => setLeaseEndDate(e.target.value)}
                  style={{ colorScheme: 'dark' }} />
              </div>
            </div>
          </>
        )}

        {/* Area */}
        <div className="over"><span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconRuler size={14} color="var(--info)" />{tr('Площа')}</span></div>
        <div className="fg glass-s" style={{ margin: '0 var(--g3) var(--g4)' }}>
          <div className="fr">
            <span className="fr-l" style={{ display: 'flex', alignItems: 'center', gap: 5 }}><IconRuler size={14} color="var(--t3)" />{isParking ? tr('Площа місця') : tr('Корисна')}</span>
            <input aria-label={tr('Корисна площа, м²')} className="fr-i" type="text" inputMode="decimal" placeholder={isParking ? '13.5' : '47'} value={areaUseful} onChange={e => setAreaUseful(caretEdit(e, editDecimal))} />
            <span className="fr-u">{tr('м²')}</span>
          </div>
          {!isParking && (
            <div className="fr">
              <span className="fr-l" style={{ display: 'flex', alignItems: 'center', gap: 5 }}><IconRuler size={14} color="var(--t3)" />{tr('Розрахункова')}</span>
              <input aria-label={tr('Розрахункова площа, м²')} className="fr-i" type="text" inputMode="decimal" placeholder="52" value={areaTotal} onChange={e => setAreaTotal(caretEdit(e, editDecimal))} />
              <span className="fr-u">{tr('м²')}</span>
            </div>
          )}
          {/* Which area the per-m² rate (rent AND expenses) multiplies by.
              `fr-stack` — підпис НАД сегментом, не поруч. Заміряно: у рядку
              349px підпис зʼїдає 120, сегменту лишається 191, тобто 84px на
              підпис, який потребує 93 — і ellipsis різав саме те слово, яким
              обирають базу розрахунку («Розрахунково…»). `maxWidth` тут не
              допомагає в принципі: він обмежує згори, а не додає ширини. */}
          {!isParking && (
            <div className="fr fr-stack">
              <span className="fr-l" style={{ display: 'flex', alignItems: 'center', gap: 5, minWidth: 0 }}><IconRuler size={14} color="var(--t3)" />{tr('Рахувати від')}</span>
              <div className="fr-seg">
                <button type="button" className={`fr-seg-b ${areaBasis === 'useful' ? 'on' : ''}`} onClick={() => { hapticSelection(); setAreaBasis('useful') }}>{tr('Корисної')}</button>
                <button type="button" className={`fr-seg-b ${areaBasis === 'total' ? 'on' : ''}`} onClick={() => { hapticSelection(); setAreaBasis('total') }}>{tr('Розрахункової')}</button>
              </div>
            </div>
          )}
        </div>

        {/* Rent */}
        <div className="over"><span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconCurrencyDollar size={14} color="var(--ok-fg)" />{tr('Орендна ставка')}</span></div>
        <div className="fg glass-s" style={{ margin: '0 var(--g3) var(--g4)' }}>
          <div className="fr">
            <span className="fr-l">{tr('Тип')}</span>
            <div className="fr-seg" style={{ maxWidth: 180 }}>
              {isParking ? (
                <>
                  <button type="button" className={`fr-seg-b ${rentType === 'fixed' ? 'on' : ''}`} onClick={() => { hapticSelection(); setRentType('fixed') }}>{tr('За місяць')}</button>
                  <button type="button" className={`fr-seg-b ${rentType === 'per_day' ? 'on' : ''}`} onClick={() => { hapticSelection(); setRentType('per_day') }}>{tr('Подобово')}</button>
                </>
              ) : (
                <>
                  <button type="button" className={`fr-seg-b ${rentType === 'per_m2' ? 'on' : ''}`} onClick={() => { hapticSelection(); setRentType('per_m2') }}>{currencySymbol(cur)} {tr('за м²')}</button>
                  <button type="button" className={`fr-seg-b ${rentType === 'fixed' ? 'on' : ''}`} onClick={() => { hapticSelection(); setRentType('fixed') }}>{tr('Фікс. сума')}</button>
                </>
              )}
            </div>
          </div>
          <div className="fr hi-row">
            <span className="fr-l">{rentType === 'per_m2' ? tr('Ставка') : tr('Сума')}</span>
            <input aria-label={rentType === 'per_m2' ? tr('Орендна ставка за м²') : tr('Сума оренди')} className="fr-i" type="text" inputMode="decimal" placeholder={rentType === 'per_day' ? '150' : '18'} value={rentRate} onChange={e => setRentRate(caretEdit(e, editDecimal))} />
            <span className="fr-u">{currencySymbol(cur)}{rentUnitLabel(rentType)}</span>
          </div>
          {rentCalc > 0 && (
            <div className="fr" style={{ background: 'rgba(34,158,217,.08)' }}>
              <span className="fr-l" style={{ color: 'var(--t3)', fontSize: 'var(--fs-cap1)' }}>{rentType === 'per_m2' ? tr('Розрахунок') : tr('Ставка')}</span>
              <span style={{ flex: 1, textAlign: 'right', fontWeight: 'var(--fw-bold)', fontSize: 'var(--fs-sub)', color: 'var(--info-fg)' }}>
                {formatPrice(rentCalc, cur)}{rentUnitLabel(rentType === 'per_m2' ? 'fixed' : rentType)}
              </span>
            </div>
          )}
        </div>

        {/* Utilities */}
        <div className="over"><span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconBolt size={14} color="#fbbf24" />{tr('Експлуатаційні')}</span></div>
        <div className="fg glass-s" style={{ margin: '0 var(--g3) var(--g4)' }}>
          <div className="fr">
            <span className="fr-l">{isParking ? tr('Сума') : tr('Ставка')}</span>
            <input aria-label={isParking ? tr('Сума експлуатаційних') : tr('Ставка експлуатаційних за м²')} className="fr-i" type="text" inputMode="decimal" placeholder={isParking ? '30' : '2.5'} value={utilitiesRate} onChange={e => setUtilitiesRate(caretEdit(e, editDecimal))} />
            <span className="fr-u">{currencySymbol(cur)}{isParking ? tr('/міс') : tr('/м²')}</span>
          </div>
          {!isParking && utilsCalc > 0 && (
            <div className="fr" style={{ background: 'rgba(34,158,217,.08)' }}>
              <span className="fr-l" style={{ color: 'var(--t3)', fontSize: 'var(--fs-cap1)' }}>{tr('Розрахунок')}</span>
              <span style={{ flex: 1, textAlign: 'right', fontWeight: 'var(--fw-bold)', fontSize: 'var(--fs-sub)', color: 'var(--info-fg)' }}>
                {formatPrice(utilsCalc, cur)}{tr('/міс')}
              </span>
            </div>
          )}
        </div>

        {/* Parking spot attributes — parking DBs only */}
        {isParking && (
          <>
            <div className="over"><span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconCarGarage size={14} color="#fb923c" />{tr('Місце')}</span></div>
            <div className="fg glass-s" style={{ margin: '0 var(--g3) var(--g4)' }}>
              {/* `fr-stack`, як у статусу: три варіанти поруч із підписом мали
                  ~69px кожен — «Просто неба» й «Underground» обрізались (`_fit-all`). */}
              <div className="fr fr-stack">
                <span className="fr-l">{tr('Тип')}</span>
                <div className="fr-seg">
                  {PARKING_TYPES().map(({ v, l }) => (
                    <button type="button" key={v} className={`fr-seg-b ${parkingType === v ? 'on' : ''}`} onClick={() => { hapticSelection(); setParkingType(parkingType === v ? '' : v) }}>{l}</button>
                  ))}
                </div>
              </div>
              <div className="fr">
                <span className="fr-l grow" style={{ display: 'flex', alignItems: 'center', gap: 5 }}><IconBolt size={14} color="var(--t3)" />{tr('Зарядка для електромобіля')}</span>
                <Toggle value={evCharger} onChange={setEvCharger} label={tr('Зарядка для електромобіля')} />
              </div>
            </div>
          </>
        )}

        {/* Parking (office/apartment DBs) */}
        {!isParking && (
          <>
            <div className="over"><span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconCarGarage size={14} color="#fb923c" />{tr('Паркінг')}</span></div>
            <div className="fg glass-s" style={{ margin: '0 var(--g3) var(--g4)' }}>
              <div className="fr">
                <span className="fr-l grow">{tr('Є паркінг')}</span>
                <Toggle value={hasParking} onChange={setHasParking} label={tr('Є паркінг')} />
              </div>
              {hasParking && (
                <div className="fr">
                  <span className="fr-l">{tr('Місць')}</span>
                  <input aria-label={tr('Кількість місць')} className="fr-i" type="text" inputMode="numeric" maxLength={3} value={parkingSpaces} onChange={e => setParkingSpaces(caretEdit(e, editInt))} />
                </div>
              )}
            </div>

            {/* Utility services */}
            <div className="over"><span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconBolt size={14} color="#fbbf24" />{tr('Експлуатаційні послуги')}</span></div>
            <div className="glass-s" style={{ margin: '0 var(--g3) var(--g4)', borderRadius: 'var(--r-md)' }}>
              <div className="util-tags">
                {UTILITY_META().map(({ id, label, Icon, color }) => {
                  const on = utilities.includes(id)
                  return (
                    <button
                      key={id}
                      className={`util-tag${on ? ' on' : ''}`}
                      onClick={() => toggleUtility(id)}
                      style={on ? { color } : undefined}
                    >
                      <Icon size={14} />
                      {label}
                    </button>
                  )
                })}
              </div>
            </div>
          </>
        )}

        {/* Description */}
        <div className="over"><span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconFile size={14} color="var(--violet)" />{tr('Опис')}</span></div>
        <div className="glass-s" style={{ margin: '0 var(--g3) var(--g4)', borderRadius: 'var(--r-md)', padding: 'var(--g2-5) 14px' }}>
          <AutoTextarea
            ariaLabel={tr('Опис обʼєкта')}
            placeholder={tr('Додатковий опис обʼєкта...')}
            value={description}
            onChange={setDescription}
            maxLength={2000}
          />
        </div>

        {/* Files — only in edit mode (property exists in DB) */}
        {isEdit && editId && (
          <FilesList propertyId={editId} isOwner={true} />
        )}

        {/* Sum */}
        {total > 0 && (
          <div className="sum-bar glass-s" style={{ margin: '0 var(--g3) var(--g4)' }}>
            {rentCalc > 0 && (
              <div className="sum-r">
                <span>{tr('Оренда')}</span>
                <span>{formatPrice(rentCalc, cur)}{tr('/міс')}</span>
              </div>
            )}
            {utilsCalc > 0 && (
              <div className="sum-r">
                <span>{tr('Експлуатаційні')}</span>
                <span>{formatPrice(utilsCalc, cur)}{tr('/міс')}</span>
              </div>
            )}
            <div className="sum-tot">
              <span className="sum-tot-l">{tr('Разом на місяць')}</span>
              <span className="sum-tot-v">{formatPrice(total, cur)}</span>
            </div>
          </div>
        )}

        {/* CTA — ВСЕРЕДИНІ тіла, що прокручується, а не окремим блоком під ним.
            Знизу від `.body` вона лежала в СМУЗІ голого градієнта: щойно
            клавіатура піднімалась, тіло стискалось і над кнопкою проявлявся шов —
            видима «широка лінія» на межі панелі форми, а сама кнопка виглядала
            наклеєною на чужу смугу. У потоці тіла вона просто йде за останнім
            полем, на тому самому фоні. Ховається під шитом вибору папки — його
            власна кнопка мусить лишатись єдиною первинною дією на екрані. */}
        {(
          <button
            className={`mbtn success mbtn-flow ${!canSave || loading ? 'disabled' : ''} ${loading ? 'is-loading' : ''}`}
            onClick={handleSave}
            disabled={!canSave || loading}
            aria-busy={loading}
          >
            {saveLabel}
          </button>
        )}

      </div>


    </div>
  )
}
