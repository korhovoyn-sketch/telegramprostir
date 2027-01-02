# CLAUDE.md

> **Role:** You are a senior full-stack developer building a production Telegram Mini App.
> Stack: Next.js 15 + React 19 + TypeScript strict, Supabase (RLS + Edge Functions Deno), Zustand, Zod.
> Every response must be production-grade: secure by default, typed, no placeholders.

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
npm run dev          # local dev server (localhost:3000)
npm run build        # static export to out/
npm run lint         # ESLint via next lint
npm run type-check   # tsc --noEmit
npm run test         # vitest — unit + component (tests/unit, tests/components)
npx playwright test  # e2e — герметичний мок-бекенд, проєкт iphone-se (375×667)
bash scripts/verify-migrations.sh                           # усі міграції на справжній Postgres 16 + поведінкові/RLS/пентест-перевірки
UPDATE_SCHEMA_SNAPSHOT=1 bash scripts/verify-migrations.sh  # перезняти supabase/schema-snapshot.json після нової міграції
```

Повна верифікація перед пушем: type-check → lint → test → build → playwright.
Chromium для Playwright уже встановлений (`PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers`) — НЕ запускай `playwright install`.
Міняв геометрію — `CI_FONT=1 npx playwright test devices`: шрифт раннера (DejaVu) ширший за шрифт пісочниці, і рядок, що
тут вміщається, там заходить під сусідній контрол.

## Історія рішень — поза контекстом

Хронологія раундів, розбір інцидентів і «чому так» живуть у `docs/` і **не вантажаться в контекст сесій**:

- `docs/changelog/` — 122 записи за липень–грудень 2026, по місяцях (`README.md` — зміст);
- `docs/migrations-history.md` — що лікує кожна міграція, порядок накату, інциденти;
- `docs/history/modal-era-keyboard.md` — правила для видаленого `Modal.tsx` (`kbFallback`, подвійний ліфт);
  `keyboard-2026-12.md` — чому три фікси клавіатури поспіль лікували не те, і правила, які вони залишили.

Шукаєш, чому щось зроблено саме так: `grep -rn "<слово>" docs/`. Правила й інваріанти, що випливають із цієї
історії, **вже вбудовані в розділи нижче**. Новий раунд: хронологію — у `docs/changelog/YYYY-MM.md`, а ПРАВИЛО
(коротко, з причиною) — у відповідний розділ цього файлу. Не дописуй changelog сюди: саме так файл виріс до 833 КБ.

## СТАНДАРТ ЯКОСТІ ПЕРЕВІРОК — ЧИТАТИ ПЕРЕД КОЖНОЮ ПЕРЕВІРКОЮ

Повний текст — `docs/quality-standard.md` (написаний за пропусками, які знаходив власник, а не я). Мінімум:

1. **Ніколи не кажу «перевірено все».** Звіт = що саме покрито (екрани, стани, ролі, ширини, мови, кількість
   контролів) + чого перевірка НЕ бачить. Дефект, знайдений власником, = сліпа зона мого методу: закриваю її.
2. **Екран — це всі його стани:** ролі, дані (порожньо/довгі/є-немає доступу), режими, варіанти, шити, ВСЯ
   прокрутка, укр.+англ., ширини 360/375/390/412/430/744/1280. Стан поза обходом не перевіряє ніхто.
3. **«Вміщається» міряю на кожному КОНТРОЛІ** (`helpers/controlFit.ts`), не на контейнерах: картка з
   `overflow:hidden` сама ховає те, що з неї вилазить.
4. **Знахідку зонда підтверджую кадром до правки коду** — зонди теж брешуть.
5. **Кожну нову перевірку фальсифікую на старому коді** + антивакуум-лічильник.
6. **Після дефекту шукаю весь клас** по застосунку.
7. **Кадри дивлюсь очима**, з прокруткою.

## Architecture

**prostir** (formerly PropSpace; the npm package name and the `@telegram.propspace.app` identity anchor keep the old name on purpose) is a Telegram Mini App for real estate management. It is a **static SPA** (Next.js 15 `output: 'export'`) deployed to Vercel. Because it is fully static, all `NEXT_PUBLIC_*` environment variables are baked in at build time — changing them requires a Vercel redeploy.

### Client-side navigation

There is **no Next.js router**. Navigation is a simple state machine in `src/store/appStore.ts` (Zustand). `src/app/page.tsx` renders a `switch` over `store.screen` and lazy-loads the matching screen component. `store.history` is a stack; `store.back()` pops it. The Telegram `BackButton` is wired to `store.back()` in `page.tsx`.

To navigate: `useAppStore().navigate('db-list', { dbId: '...' })`.  
To read params: `useAppStore().screenParams.dbId`.

**Ледачий екран — через `whenOnline(() => import(...))`** (`lib/chunkRetry.ts`). Без мережі чанк не приходить, а
ErrorBoundary брав це за «застарілий білд» і перезавантажував сторінку — офлайн це сторінка помилки браузера
замість застосунку (кадр: ERR_INTERNET_DISCONNECTED). Тепер завантаження чекає на `online`; ErrorBoundary без
мережі теж не перезавантажує. Гард — `offline-lazy.spec.ts`.

### Screen pattern

Every file in `src/screens/` is a self-contained screen component. Screens pull their own data (Supabase hooks) and call `navigate()` / `back()` directly. There are no layout wrappers — each screen renders its full UI including header and bottom bar.

**Екран обʼєкта — кожна цифра один раз.** Головна сума (оренда, для продажу — ціна) стоїть
угорі картки-зведення (`.ps-*` у `PropertyDetailScreen`), статус — лише на героїчному блоці, строк
договору — лише під сторонами договору. Розкладка суми зʼявляється тільки коли є експлуатаційні, бо без них «Разом на місяць» = оренда і та сама сума стояла на екрані тричі. Новий
блок на цьому екрані спершу питає: чи ця цифра вже є вище? Розбір — docs/changelog/2026-12.md.
**Орендодавець і орендар — рівні рядки `.ps-party`, зʼєднані лінією; смужка `.ps-split` — лише коли обидві частини
сумуються в цифру над нею.** Поля бувають незаповнені в будь-якому поєднанні: нова секція картки = новий вимір у
матриці `property-summary.spec.ts` (32 стани зайнятого + 48 «кожна внесена сума — рівно раз» по всіх СТАТУСАХ:
поки їх не було, послуги обʼєкта на продаж не показувались ніде). Анімація із затримкою + `backwards` мусить гаснути в
`prefers-reduced-motion` явно (`animation:none`): глобальне правило вкорочує тривалість, а не затримку.
**«Паряща» система — ДВІ форми на екран, і все.** Поверхня (картка, рядок списку, файл,
плитка фото, опис): `--r-lg` + темне скло + `--shadow-float`, БЕЗ `border`. Контрол (кнопка,
чип): пігулка, `--shadow-float-sm` (лише верхній відблиск). Діє на екрані обʼєкта і «Мої бази»
(класи `.ps-*`, `.dl-*`). Тінь свідомо ЛЕГКА: важка темна (`.55`) на синьому градієнті
читалась як бруд — власник це забракував. Іконкова кнопка шапки (`.hdr-a`) — без рамки:
інлайновий `border: var(--bd)` без радіуса давав КВАДРАТ навколо олівця на пристрої (стояв у
дев'яти місцях). Решта екранів поки має `.glass-s` з контуром — поширювати свідомо, всім
карткам разом, із перезйомкою бейслайнів.

**Liquid Glass: обідок замість контуру скрізь, лінза — лише Chromium.** `.glass/.glass-s/.glass-d`
не мають `border`: край скла малює `--shadow-rim` (світліший зверху-зліва, тьмяніший знизу-справа,
плюс внутрішнє світло знизу) — так читається товща скла, а не рамка. Блюр знижено (28→16 на
картках), щоб фон просвічував. Справжнє ЗАЛОМЛЕННЯ — `lib/liquidLens.ts`: SVG-фільтр із картою
зсуву в `backdrop-filter: url()` на `.fbtn/.mbtn/.btn-glass` (чипи `.ps-act` — БЕЗ лінзи й без обідка: власник просив їх зовсім без обводки, а заломлення по краю читається саме як обводка). WebKit (Telegram iOS і
macOS) такого фільтра не застосовує (WebKit #245510, відкрито з 2022) — там кнопки лишаються
на CSS-рецепті; `CSS.supports` цього не виявляє, тож вибір за UA (`lensSupported`). Фільтр
ПЕРЕНОСИТЬ blur/saturate/brightness із computed-рецепта кнопки: інакше лінза освітлила б ґрунт
під білим підписом (brightness .52 тримає AA). Лінзи немає на картках із текстом свідомо:
чіткий «живий» фон під цифрами гірше читається — Apple так само лишає прозоре скло для
контролів. **e2e-проєкт емулює iPhone, тож решта гардів бачить ЛИШЕ гілку без лінзи**;
Chromium-гілку тримає `liquid-lens.spec.ts`.

**Стан завантаження — заглушка мусить мати геометрію того, що її замінить.**
`SkeletonLoader` приймає `rowHeight` і екран передає СВОЮ висоту рядка: список баз
66, картка обʼєкта 112 (два блоки, 12/2026), компактний рядок 69, гостьовий дім 69; спільний дефолт 48
лишається для дрібних списків (`SkeletonList` — сповіщення, гості, команда).
Інакше прихід даних не «проявляє» екран, а перебудовує його: заглушка 48px стояла
на місці картки 178–228px. **Блока статистики в лоадері свідомо НЕМА** — усі пʼять
екранів малюють свій `.stat-g` ПОЗА гілкою `loading`, тож три плиткові заглушки
або дублювали справжні плитки (бази, дашборд рієлтора, гостьовий дім), або малювали
фантомний блок там, де статистики немає взагалі (обʼєкти бази, база рієлтора).
Гард — `loading-states.spec.ts`; CLS цього класу дефектів НЕ бачить (див. Testing).
**Зведення «Моїх баз» памʼятає свою ФОРМУ** (`ps_dl_shape`, без терміну — це не дані, а «чи є
рядок суми / експлуатаційних / команда»). На холодному старті (кеш старший за добу) картка
малювалась без суми й з нулями, а прихід даних розсував її на 61px; тепер — заглушка суми тієї
самої геометрії і «—» замість «0». Аватарки людей із доступом вищі за колонку суми (64 проти
49px) і вантажаться окремим запитом — місце під них резервується (`.dl-top.has-access`), але ЛИШЕ
коли люди є чи були минулого разу (`onCount` → прапорець `p`): резерв «про всяк випадок» давав 15px
порожнечі під сумою кожному власнику без команди. Без резерву вони штовхали факти, пошук і список
на 15px навіть на теплому старті. Тут CLS ПРАЦЮЄ (факти й
пошук переживають прихід даних) — гард `db-list-stability.spec.ts`; міряти `offsetTop`, а не
`getBoundingClientRect`: перший кадр іде під `screenEnter` (transform).

### Auth flow

1. `SplashScreen` calls `restoreSession()` from `useAuth` → tries `supabase.auth.getSession()`, links session to `public.users` via `tg_id` extracted from the email `{tgId}@telegram.propspace.app`.
2. If no session → `WelcomeScreen` calls `loginViaTelegram(window.Telegram.WebApp.initData)`.
3. The Edge Function (`supabase/functions/telegram-auth/index.ts`) validates the HMAC-SHA256 Telegram signature, upserts the user in `public.users`, then uses `admin.generateLink` + `verifyOtp` to produce a real Supabase JWT.
4. On return: `setSession(access_token, refresh_token)` → `setUser(user)` → navigate based on `user.role`.

`public.users.id` (UUID) ≠ `auth.users.id`. The link is `tg_id` stored as the auth email prefix.

**Сесія, що протухла ПОСЕРЕД роботи, відновлюється тихо — `silentReauth()` (useAuth).** Telegram згорнули на
години, а refresh-токен за цей час витратив інший пристрій (CloudStorage спільна): доти SIGNED_OUT робив
`navigateRoot('welcome')` посеред форми разом із введеним, а запит із простроченим JWT (401 PGRST301) падав
«Спробуйте ще раз» без кінця. Тепер SIGNED_OUT посеред роботи → вхід через initData без переходу (Welcome — лише
якщо й він не вдався); 401 на `/rest/v1/` → той самий вхід і повтор запиту РІВНО раз (`timedFetch`). Один вхід на
всі запити, що впали разом. На старті (сплеш/Welcome) — старий шлях: два setSession сплітаються на замку GoTrue.
Гард — `session-resume.spec.ts`. **Тестова пастка:** `jsonRoute` проєктує тіло за `select=`, тож тіло ПОМИЛКИ
віддавай через `route.fulfill` — інакше PATCH з `select=id` дістане `{}` замість коду.

### Supabase client & type safety

`src/lib/supabase.ts` exports a lazy `supabase` proxy. It initialises `createClient` only once on first property access, avoiding SSR issues. Always import from `@/lib/supabase`, never construct a client inline.

**Холодне зʼєднання з базою коштує 2–3 с, тож поки застосунок відкритий, зʼєднання гріються** (`lib/keepWarm.ts`).
Заміряно логами Supabase (30.12.2026, 243 запити за добу): у сесії запит 40–300 мс, перша пачка після паузи 30+ с —
1.5–3.7 с на КОЖЕН запит, після довгого простою — 5–8 с. Повільний не SQL (у `pg_stat_statements` запитів застосунку
серед повільних немає), а нове зʼєднання: PostgREST закриває простійні за ~30 с, тайм-аут на хостингу не
налаштовується. Тому: якщо 20 с не було запитів (`msSinceRest()` у `timedFetch`), а застосунок на екрані й онлайн —
чотири найлегші HEAD-запити ПАРАЛЕЛЬНО (одне зʼєднання на запит; екран вантажиться кількома одразу). Гард —
`keep-warm.test.ts`. Корінь — безкоштовний інстанс; платний compute це прибрав би без підігріву.
**Екран обʼєкта малюється з кешу списку бази** (`loadSingleProperty` — той самий SWR, що й список): доти він щоразу
стояв на спінері до відповіді сервера, після «Зберегти» це ~3 с порожнього екрана. **Код сусідніх екранів —
наперед** (`lib/prefetch.ts`: з бази — обʼєкт і форма, з обʼєкта — оренда, форма, платежі, фото): інакше перехід
показував порожню заглушку, поки вантажився чанк. Два заміряні правила (`lib/screenLoaders.ts`): (1) **один `import()`
на екран** і в `page.tsx`, і в підвантаженні — два виклики webpack кладе в РІЗНІ чанки з тим самим модулем, і
підвантажене перехід не використовує; (2) **підвантажений екран рендериться напряму** (`prefetchableScreen`), повз
лінивий — той призупиняється на першому рендері й із готовим кодом, а показану заглушку React тримає ≥300 мс; вибір
раз на монтування. Гард обох — `perceived-speed.spec.ts`; `offline-lazy` відтворює недовантажений екран, глушачи idle.

**Запит PostgREST має межу 30 с** (`REST_TIMEOUT_MS`, власний `fetch` клієнта). Сигнал, що пропав посеред запиту,
лишав TCP висіти хвилину й довше — кнопка крутилась, форма стояла заблокованою. Завантаження у сховище має
бюджет ЗА РОЗМІРОМ (15 с + 1 с на 50 КБ — той самий, що в документів): фіксована межа вбивала б великий файл на
повільному звʼязку, а без жодної завислий аплоуд крутив «0%» без кінця. Auth і edge тут межі не мають.
`humanizeDbError` читає `TimeoutError` як помилку звʼязку. Гарди — `network-drop`, `upload-interrupt`.
**Процес, що йде (завантаження), — `useLeaveConfirm(when, copy)`**: «Назад» питає, а після згоди черга
ЗУПИНЯЄТЬСЯ. Доти черга жила в замиканні після розмонтування — фото вантажились мовчки, а екран обʼєкта їх не
показував, і людина додавала їх удруге. Невдала партія НЕ повертає сама — лишається з «Повторити».

**Типи запитів — як це влаштовано насправді.** Клієнт створено БЕЗ `<Database>`: рядки приходять нетипізованими, а їхню форму задано руками в `src/types/index.ts` (звідси касти `as unknown as Property[]`). `src/types/supabase.ts` — **застаріла підмножина** (10 із 20 таблиць, 3 із 14 RPC, жодної колонки з міграцій 063–078) і ніде в `src` не імпортується; не покладайся на нього й не «регенеруй» навмання. Повна типізація недосяжна: списки колонок збираються з констант і шаблонів із `OPTIONAL_COLUMNS`, а парсер типів supabase-js такого не розбирає (`ParserError`). Узгодженість клієнта зі схемою тримає не компілятор, а гард — див. «Клієнт ↔ схема» нижче.

**Zod 4: id — `z.guid()`, не `z.string().uuid()`.** Друге в Zod 4 вимагає RFC-версію й
варіант, і на `72000000-0000-…` (тестові фікстури, сід-рядки) падає, а `parse` кидає —
екран оплати мовчки не записував платіж. `guid` — та сама форма 8-4-4-4-12, що була в Zod 3.

RPC-відповіді, форму яких клієнт читає, валідуй Zod-ом на межі (приклади — `ShareSheet`, `QRScannerScreen`, `useAuth.deleteAccount`):

```typescript
import { z } from 'zod'
const ClaimGuestSchema = z.object({
  property_id: z.guid().nullable(),
  db_id: z.guid().nullable(),
  error: z.string().nullable(),
})
const { data } = await supabase.rpc('claim_guest_link', { p_token })
const result = ClaimGuestSchema.parse(data)
```

### Клієнт ↔ схема: знімок і гард

Невідома колонка в `select()`/фільтрі/тілі запису — це 400 на ВЕСЬ запит, невідомий аргумент RPC — PGRST202, а мок-харнес e2e цього не бачить (фікстуру написано руками). Так у проді «не зберігалось нічого» до накату 064. Тому:

- **`supabase/schema-snapshot.json`** — знімок `public` (таблиці, колонки, FK, сигнатури функцій), який робить `scripts/dump-schema-snapshot.sql`. Стенд міграцій (`scripts/verify-migrations.sh`) знімає його зі справжньої бази й вимагає збігу **байт у байт** — протухнути він не може. Нова міграція ⇒ `UPDATE_SCHEMA_SNAPSHOT=1 bash scripts/verify-migrations.sh` (режим виходить одразу після дампу), diff іде в коміт.
- **`tests/unit/schema-contract.test.ts`** + `tests/unit/helpers/schemaContract.ts` розбирають ВИХІДНИКИ (`src/**`, `supabase/functions/**`) компілятором TS, розгортають рядкові константи/шаблони/умови/імпорти/обʼєктні літерали й звіряють: таблиці, `select` (вкладені — зі звʼязком FK і його однозначністю, PGRST201), перший аргумент фільтрів, `or()`/`match()`, ключі `insert`/`update`/`upsert` та `onConflict`, `rpc(імʼя, аргументи)`. Покриття заміряно: 152 ланцюги, ~1500 колонок, 26 rpc; антивакуум-пороги в самому тесті.
- **Нерозв'язне статично — ЗНАХІДКА, а не мовчазний пропуск** (параметр функції, невідомий виклик). Виняток — лише маркер `// schema-ok: <причина ≥30 символів, що вказує на tests/unit/schema-contract.test.ts>` поруч із ланцюгом. Маркер пропускає ЦІЛИЙ ланцюг, тож пару «таблиця ↔ колонки» тоді мусить тримати явний контракт у тесті (як для `AccessList.COPY`).
- Новий запит нічого додатково не потребує: пиши літерал або константу. Нова таблиця чи колонка без перезйомки знімка валить стенд.
- Фальсифіковано: нова колонка в списку, перейменований аргумент RPC, хибний фільтр, «видалена міграцією» колонка, зламаний вкладений вибір, колонка в `insert` edge-функції, протухлий знімок, міграція без перезйомки.

### Edge Functions

All Edge Functions run on Deno v2. Use `Deno.serve(async (req) => { ... })` — the old `serve()` from `deno.land/std@0.168.0` is incompatible and causes EarlyDrop.

#### telegram-auth

`supabase/functions/telegram-auth/index.ts` validates Telegram `initData` via HMAC-SHA256, upserts the user in `public.users`, and returns a signed JWT. 

Key points:
- Pass `tg_id` to Supabase queries as `parseInt(tgUser.id, 10)` (BIGINT column rejects string comparisons)
- Session creation uses `admin.createUser({ email, password, email_confirm: true })` + `signInWithPassword` (not `generateLink`/`verifyOtp`)
- Password derived deterministically via `HMAC(SERVICE_KEY, email)` — never exposed to client
- Always validate HMAC with constant-time comparison to prevent timing side-channels
- **Гілка «запис не наш → видалити й створити» — ЛИШЕ на `invalid_credentials`**
  (`_shared/authErrors.ts`, тест `edge-auth-errors.test.ts`). Усі входи йдуть з IP
  edge-функції, тож ліміт GoTrue спільний на всіх: 429/5xx/мережа раніше вели
  сюди й видаляли акаунт справжнього користувача разом із сесіями на всіх
  пристроях. Перед видаленням — повторний вхід нашим паролем (паралельний перший
  вхід міг щойно створити НАШ запис); `email_exists` при створенні й 23505 на
  `users` — це гонка, а не збій.

#### validate-upload

`supabase/functions/validate-upload/index.ts` validates file uploads before storage. Called by `usePropertyFiles.ts`:

```typescript
// In your hook:
const validateRes = await fetch(`${supabaseUrl}/functions/v1/validate-upload`, {
  method: 'POST',
  body: JSON.stringify({ propertyId, fileName, mimeType, fileSize }),
})
const { uploadUrl, storagePath } = await validateRes.json()
// Upload file to uploadUrl via signed POST
```

Validates:
- File MIME type (allowlist: PDF, DOC, DOCX)
- File size (max 20 MB)
- File count per property (max 10)
- User ownership of property

#### Deploying Edge Functions

Push to `main` with changes under `supabase/functions/**` triggers `.github/workflows/deploy-edge-function.yml`, which deploys **all four** functions (telegram-auth, validate-upload, telegram-bot, send-reminders). Requires `SUPABASE_ACCESS_TOKEN` + `SUPABASE_PROJECT_REF` secrets.

### Database schema & migrations

`supabase/migrations/` holds three files: `001_schema.sql` (canonical fresh schema), `002_rls.sql` (RLS + the `current_app_user_id()` helper), and `003_reconcile.sql` (idempotent — brings any existing/legacy DB up to spec and removes legacy artifacts).

Two non-obvious things that broke auth historically and must stay correct:
1. **`current_app_user_id()` resolves identity from the JWT *email* claim**, not a `tg_id` claim (Supabase doesn't add custom claims here). Email is `{tgId}@telegram.propspace.app`; the helper parses tg_id from it. A `tg_id`-claim version silently returns NULL → every RLS check fails → empty data everywhere.
   **З 076 email — лише підказка, а не доказ.** Такий самий email може
   отримати не наша edge-функція (самореєстрація в Auth, зміна email, зокрема
   анонімного акаунта), тож обидва резолвери додатково вимагають
   `auth.users.raw_app_meta_data.tg_id`, яку пише лише службовий ключ, і щоб
   вона збігалась із email. Нова міграція, що переозначить резолвер без цього,
   повертає захоплення акаунта (гард — `idor.test.ts`). Фікстури перевірок
   створюють користувачів через `auth.shim_create_user` (модель
   `admin.createUser`), а не голим INSERT: голий рядок моделює самозванця.
2. **No `handle_new_user` trigger may exist on `auth.users`.** The Supabase starter template installs one that inserts into `public.users` with stale column names; it makes GoTrue fail with "Database error creating new user". `003_reconcile.sql` drops it. The edge function is the only thing that writes `public.users`.

The container running Claude Code on the web has **no outbound network** (Supabase host returns 403), so migrations cannot be pushed from here **через psql/CLI**. Але якщо власник підключив **конектор Supabase (MCP)**, живу базу видно: `execute_sql`, `get_advisors`, `list_edge_functions` тощо. Накат через нього — `execute_sql` із вмістом файлу, **не** `apply_migration`: друге пише версію в історію міграцій, а вона досі порожня, тож майбутній baseline у `migrate.yml` наткнувся б на «віддалену версію, якої немає локально». Будь-яку зміну проду — лише з явного дозволу власника; перед нею — сухий прогін у транзакції з `ROLLBACK`. `.github/workflows/migrate.yml` applies `supabase/migrations/**` on push to `main` (needs `SUPABASE_ACCESS_TOKEN`, `SUPABASE_PROJECT_REF`, `SUPABASE_DB_PASSWORD` secrets). **One-time baseline required**: усі міграції до 040 застосовувались вручну, тож перед першим використанням запусти workflow вручну з `baseline=true` — він позначить наявні файли як застосовані без виконання SQL. До baseline міграції застосовуються в Dashboard SQL Editor; `supabase/verify_release.sql` перевіряє їхній стан одним запитом.

### Сповіщення: похідні блоки проти рядків у таблиці

`notifications` наповнює ВИКЛЮЧНО edge-функція `send-reminders`, і лише
`rent_reminder` і `lease_reminder` (тригерів у БД немає, клієнтський INSERT заборонений
035). Звідси головне правило екрана: **усе, що є СТАНОМ, а не подією, туди не
пишеться, а рахується на клієнті.**

Три таких блоки, закріплені НАД датованими групами (платежі, договори, перегляди) і без кнопки
видалення (поки стан триває, прибирати нічого):

| блок | хук | джерело |
|---|---|---|
| «Терміни договорів» | `useLeaseAlerts` | `properties.lease_end_date`, вікно 30 днів |
| «Найближчі платежі» | `useUpcomingPayments` | `rent_payments` + `rent_payment_records`, вікно 14 днів |
| «Хто переглядав» | `useViewerActivity` | `property_views`, вікно 7 днів |

**Чому платежі саме так, а не рядком у `notifications`.** Рядок зʼявився б лише
в день нагадування і лише якщо відпрацював крон — тобто вкладка «Платежі» була
порожня решту місяця В ПРИНЦИПІ. Це і була скарга власника. Похідний блок
натомість: працює без крону й міграцій, не дублюється при повторних прогонах
функції, і ЗНИКАЄ САМ, щойно платіж підтверджено (запис `paid` на цю дату).

**Дві пастки цього хука, обидві вже враховані:**
1. **Сума — не `rent_rate`.** Для `per_m2` це ставка ЗА МЕТР: показати її як суму
   до сплати означає намалювати $18 замість $1 800. Нормалізує `monthlyRent()` —
   той самий клас помилки вже ловили на картці календаря.
2. **День місяця обмежується довжиною місяця.** 31-е число в лютому інакше дає
   3 березня — платіж «поза своїм місяцем» і хибний порядок у списку.

**Тестова пастка:** платіжні гарди МУСЯТЬ морозити час (`clock.setFixedTime`).
Хук бере день місяця з розкладу, тож «через 3 дні» на 29-те число означало б уже
наступний місяць, а перша неоплачена дата лишалась би в цьому — той самий тест
читав би «прострочено на 28 днів» раз на місяць.

**Планувальник `send-reminders` — п'ять слотів на день, і це не надмір.** GitHub
затримує запланований запуск на ГОДИНИ (заміряно: медіана 8.2, максимум 19.1), а RPC
шукають рівно СЬОГОДНІШНЮ дату — запуск, що переповз північ UTC, губить свій день цілком
(так пропали 01.12 і 14.12.2026). Зайві слоти холості завдяки дедупу; `concurrency` у
воркфлоу не прибирати — без нього два прогони разом пройдуть повз дедуп і надішлють
двічі. Повернути «один раз на добу» = знову губити дні.

**Рівні терміновості спільні для обох блоків** — `.notif-i.lvl-soon/-critical/
-overdue` (inset-смуга 3px). Назва була `lease-*`; коли поруч став другий блок
із тими самими трьома рівнями, копіювати рецепт було б рівно тим самим дрейфом.

**Рядок закріпленого блоку — `<button>`, не `<div>`** (те саме правило, що для
`.sheet-row`). У рядка сповіщення дія (`.notif-go`) і хрестик — СУСІДИ: кнопка в кнопці —
невалідна розмітка, і читалка хрестика не бачила.

**ВИДАЛЕННЯ — ЦЕ ПРИХОВАННЯ (`hidden_at`, 086), і DELETE з клієнта тут заборонений.** Рядок сповіщення — він же
позначка планувальника «це вже надіслано»: поки його стирали, те саме нагадування приходило вдруге того ж дня.
Тому ж є «Скасувати» (повертає пачку за її часом) і не потрібне питання «точно?». «Очистити» бере ВСЕ, не новіше
за показане, і лише типи поточної вкладки: «за списком id» чистило 50 завантажених. Кілька нагадувань про той самий
строк — один рядок (`subjectOf`), і хрестик прибирає їх усі.

**Текст рядка — з `type` + `data` (`lib/notificationText.ts`), а не з `title`/`body` сервера:** готовий текст
лишався мовою моменту розсилки і казав «завтра» через тиждень. Новий тип = гілка там і поля в `data`.

**Блок = `useFeed` (`hooks/useFeed.ts`): `settled` і `failed`, і збій мусить КИНУТИ.** Мовчазний порожній блок
читався як «платити нічого». Скелетон один на всі джерела, інакше блоки вистрибують по одному під пальцем.
Прочитаним позначається лише ПОКАЗАНЕ після вдалого завантаження; позначка нового (`fresh`) живе до виходу з екрана.

**«Хто переглядав»** — ЛИШЕ моє (власник рядка — я) і без моїх відкриттів: власні не пишуться взагалі
(`viewTracking.ts`; у проді їх було 799 із 809). Аноніми — рядком «За посиланням»; фільтр мусить мати
`viewer_id.is.null`, бо голий `neq` їх відкидає. Тап розкриває, що саме відкривали.

**Розсилка (`_shared/reminders.ts`, тести `edge-reminders.test.ts`): одна людина — одне повідомлення**, її мовою, з
кнопкою `notif_open`. Вимикач «Повідомлення в Telegram» гасить бота, але НЕ рядок у застосунку; так само відмова
400/403 (бота заблоковано чи дозволу немає). 429/5xx — рядка не ставимо, наступний слот повторить. Бот не пише
першим без дозволу — його питає `ensureWriteAccess()` при вмиканні й після збереження розкладу. Вимикач, за яким
ніхто не стоїть, — дефект («Щотижневий звіт» прибрано саме тому).

**Вкладки — лише ролям, у яких вони можуть наповнитись**, а порожній стан каже про свою вкладку й роль. Гість
відкриває календар платежів із нагадування, тож той має режим читання (`canEdit`).

**Гонка двох завантажувачів — і чому порядку в екрані НЕ досить.** `loadNotifications` викликають ДВОЄ: лічильник
бейджа в `page.tsx` (на idle) і сам екран, обидва пишуть у стор УВЕСЬ список. Виграє той, хто відповів ОСТАННІМ: екран
позначив усе прочитаним, а бейдж повернувся. Тому в `useNotifications` два модульні правила: відповідь, старіша за
показану, викидається (`issued`/`shown`), а зроблене людиною (`readIds`/`hiddenIds`) накладається на БУДЬ-ЯКУ
відповідь. Анулювати всі запити в дорозі не можна: разом зі старим станом губились нові рядки.

**Гард на це ЛЕГКО зробити вакуумним, і перша версія такою й була.** Вона
робила найповільнішим ПЕРШИЙ запит, припускаючи, що перший — глобальний. Якщо
idle-колбек не встигав спрацювати до кліку, першим виявлявся запит екрана, він
же відповідав останнім — і тест був зелений НА ЗЛАМАНОМУ КОДІ. Робоча версія
гарантує порядок: чекає 2.5с (таймаут `requestIdleCallback` — 2000мс, тобто
глобальний запит точно випущений), тримає його 6с, і окремо перевіряє, що
запит справді був (`gets > 0`) — інакше вакуумність вернулась би мовчки.

### Збої, зворотний звʼязок, активність, бекапи (12/2026)

- **Збої йдуть у ВЛАСНУ базу** — `app_events` (083) через `log_app_event`: `reportError` шле
  туди завжди, з DSN Sentry чи без (без DSN прод доти був сліпий). Текст і стек — після
  `scrubText`; однаковий збій за сесію — один раз, не більше 10 (`lib/appEvents.ts`).
- **«Написати нам» — форма `FeedbackScreen` → `log_app_event('feedback')`.** Доти кнопка
  вела в чат бота, а бот на вільний текст відповідав довідкою — повідомлення не
  зберігалось НІДЕ. Бот тепер теж пише вільний текст особистого чату в `app_events`
  (службовим ключем, 10/год на чат) і відповідає «отримали».
- **Активність** — одне `open` на користувача на добу (idle-слот `page.tsx`), DAU/WAU/MAU.
  Звіт і воронка — `docs/metrics.sql` (лише читання).
- Таблицю клієнт НЕ читає зовсім (жодної політики, крім service_role); RPC — лише
  залогіненим (anon-ключ у бандлі = кран для сміття). `ps_open_day` — у `SESSION_PREFIXES`.
- **Бекапи.** Supabase на безкоштовному тарифі, а там бекапів для відновлення НЕМАЄ.
  `backup-db.yml` щоночі дампить `public`, шифрує `BACKUP_PASSPHRASE` і тримає артефакт 30
  днів; без секретів падає свідомо. Відновлення — `docs/backup-restore.md`.
  **`SUPABASE_DB_PASSWORD` вмикає й `migrate.yml`** — тому там запобіжник «історія міграцій
  на проді порожня → db push скасовано» (baseline ще не робили; накат з 001 по проду).

### Експорт (PDF / XLSX / CSV): модулі, колонки і як це перевіряти

Генератори живуть у `src/lib/export/`; `ExportScreen` (~230 рядків) лише збирає
параметри й викликає їх. Було навпаки: 640 рядків PDF/XLSX/CSV усередині одного
обробника кліку, які перевірялись очима на готовому файлі.

| модуль | що там |
|---|---|
| `table.ts` | ЧИСТІ перетворення «обʼєкти → рядки»: `tableColumns(cur)`, `propertyRow`, `objectsSheetData`, `summarySheetData`, `buildCsvText`, `columnLetter`, `exportRows`, `isFlat`. Тут усі грошові рішення |
| `xlsx.ts` | `buildWorkbook(XLSX, …)` — SheetJS приходить ПАРАМЕТРОМ: динамічний імпорт лишається в `generateExcel`, критичний шлях не росте |
| `csvExport.ts`, `share.ts` | CSV; єдиний шлях віддачі файлу (`shareFile`) |
| `pdf.ts` | `renderPdf(doc, GState, opts, shots)` без DOM і мережі + секції `drawCover/drawStats/drawSummaryTable/drawDetailPage`; `generatePDF` — оболонка (шрифти, фото, шеринг) |
| `theme.ts`, `photos.ts`, `select.ts` | шаблони PDF; кроп і завантаження фото; `EXPORT_SELECT` (його ж читає гард колонок) |

**Колонка таблиці — ОДИН запис** `{ id, header, width, summed?, value }`:
заголовок, ширина, ознака «підсумовується» і те, як рахується комірка, не можуть
розійтись, а колонку шукають за `id`, а НЕ за текстом заголовка. Це не
естетика: поки ширини й гіперпосилання на фото знаходили колонку за
`'Фото'`/`'Назва'`, в англійській версії рядок не збігався — посилання зникало,
а кожна колонка ставала по 14, і жоден тест цього не питав. Гард —
паритет uk/en в `export-xlsx.test.ts` (ширини, посилання, формули однакові в обох
мовах + антивакуум, що в українській вони непорожні).
Заголовки — ще й КОНТРАКТ З ІМПОРТОМ (`ImportObjectsScreen.FIELDS[].aliases`
зіставляє колонки за цими словами), тому `export-table.test.ts` тримає їхній
ТОЧНИЙ список в обох мовах: перейменування — свідоме, разом з аліасами імпорту.

**Тести — `tests/unit/export-{table,csv,xlsx,pdf}.test.ts`, фікстури —
`helpers/exportFixtures.ts`.** Числа в очікуваннях РАХУЮТЬСЯ РУКАМИ з умови
(100 м² × 18 = 1 800, а не 18 і не 2 160), а не списуються з виводу коду. PDF
рендериться на справжньому jsPDF з реальними Roboto; що надруковано, читається зі
шпигуна на `doc.text` (він же пише шрифт КОЖНОГО рядка: усі мусять бути `Roboto` —
стандартні шрифти jsPDF WinAnsi без кирилиці й ₴). Стара примітка «з готового PDF
текст не витягти» хибна: Roboto вбудовано з ToUnicode, `pdftotext`/`pdffonts`
(poppler у пісочниці є) читають кирилицю, «лапки», ʼ і м² без втрат — так і
перевіряється КОДУВАННЯ. Огляд очима: `PERF=1 SHOTS_DIR=… npx playwright test
_pdf-preview` (+ `PDF_LANG=en` — інтерфейс І ДАНІ англійською, тож кирилиця в
документі = неперекладений підпис) → `pdftoppm -r 80 -png`.
**Формат грошей у PDF один:** ставка — як кожна сума (`$18/м²`, `$25 000/міс`), у
таблиці теж (було «18/м²» і «25 000» без валюти, а англійською «18 $/m²»). Блок
«Разом (оренда + експлуатаційні)» — ЛИШЕ коли є експлуатаційні: без них він
повторював «Оренда на місяць». Поле «Поверх» — значенням («5», «МП»), без повтору
підпису; паркінг «Так/Ні»; дата картки підписана («Оновлено …») і у форматі дат
договору (англійською ISO, а не «9/1/2025»).
CSV-гарди дивляться на СИРИЙ текст файлу (`rawFields`), а не на `parseCsv`: той сам
знімає апостроф-префікс формульного захисту, і гард через нього проходив би на
файлі без жодного захисту. Фальсифіковано 42 мутаціями коду експорту — кожна
вбита окремим тестом.

**Рефакторинг експорту перевіряється ПОБАЙТОВО, а не очима.**
`PERF=1 SHOTS_DIR=<тека> npx playwright test _pdf-preview` генерує п'ять PDF
(усі шаблони, «лише вільні», без контактів), XLSX і CSV детермінованого вигляду
(заморожений годинник, колір фото — з хешу URL). Порівняння: PDF після
нормалізації `/CreationDate` і `/ID`, XLSX — за розпакованим XML аркушів (без
`docProps`), CSV — байти. Еталон знімається ДО змін і сам перевіряється на
відтворюваність. Так винос 640 рядків дав ідентичні файли; pdf.js для
PNG-превʼю потрібен лише оку й ставиться поза репозиторієм.

**Межа, названа свідомо.** Нескінченність (`Infinity`, у JS її дає JSON-число
`1e999`) у площі, ставці чи ціні друкується як «Infinity»/«∞» — у PDF, XLSX і
CSV; `NaN` відсікається скрізь. Чиста база таких рядків не містить, а 078 ставить
`CHECK`-межі на ці колонки, тож це окрема робота «санітизація вихідних чисел», а
не дрібна правка в генераторі, який мусить лишатись побайтово тотожним.

### Roles

- `owner` — creates and manages property databases; sees `db-list` after login.
- `realtor` — subscribes to owner databases via share token; sees `realtor-dashboard` after login.
- New users get `role: 'owner'` by default but are sent to `role-select` if `user.role` is falsy.
- **Роль перемикається в Профілі в обидва боки** (085): Власник / Ріелтор, а «Гість» — лише якщо є активний гостьовий лінк. Після запису — `navigateRoot(homeScreenFor(role))` (`lib/roles.ts`). Перемикання нічого не відкриває й не забирає на сервері. На «Моїх базах» видно все: власні бази, бази команди, а підписки й гостьові обʼєкти — у блоці «Інший доступ». Домашні екрани ріелтора й гостя власних баз не показують, але ті нікуди не діваються — повернення до «Власника» їх відкриває. Гарди — `role-switch.spec.ts`, `verify-rls.sql` (085).

**Імʼя орендаря рієлтору НЕ показується — і на СЕРВЕРІ** (рішення власника 12/2026, міграція
082): рієлтор продає/здає обʼєкт третім особам, і хто там зараз сидить — не його інформація.
Рієлтор **не читає `properties` взагалі** (політику прибрано), а читає представлення
`properties_realtor`: ті самі колонки, але `tenant_name` і `share_token` завжди NULL. Тому:
- **Новий запит рієлтора за обʼєктами = `from('properties_realtor')`**, не `properties`
  (його база, лічильник дашборда, підбірки, екран обʼєкта — `loadSingleProperty` пробує
  представлення на PGRST116, `prop_`-лінк). `properties` порожній для нього МОВЧКИ.
- Представлення обходить RLS, тож єдиний фільтр — його `WHERE` (підписані бази), а писати в
  нього не можна: Supabase дає нові обʼєкти `anon/authenticated` з ALL, і без `REVOKE` проста
  в'юха АВТООНОВЛЮВАНА — рієлтор змінив би чужий обʼєкт. Стенд тримає `has_table_privilege`.
- Вкладені вибори (`photos:property_photos`, `property:properties_realtor(...)` з підбірок)
  PostgREST розвʼязує за ключами базової таблиці — перевірено на справжньому PostgREST.
  Знімок схеми (`dump-schema-snapshot.sql`) дублює такі ребра для представлень, інакше гард
  колонок вважав би вибір без звʼязку.
- Імʼя з префіксом `properties` навмисне: мок-харнес ловить `rest/v1/properties**`.
- Екран теж ховає (`canSeeTenant`), пошук рієлтора по `tenant_name` прибрано.
Гарди — `verify-rls.sql` (082), `owner-currency.spec.ts` (мок повторює сервер: прямий
`properties` рієлтору порожній). Хто що бачить по всіх ролях — `docs/access-matrix.md`.

**Запис редактора: `owner_id` мусить бути ВЛАСНИКА бази, і це не всюди надійно.**
`WITH CHECK` у 041 форсить це на сервері, але клієнт мусить проставити значення
сам. Два різні патерни в коді, і надійність у них різна: платежі
(`PaymentCalendarScreen`) і файли (`usePropertyFiles`) беруть `owner_id` з РЯДКА
обʼєкта — це стійко; `useProperties.createProperty/createProperties/moveToDatabase`
і `useFolders.createFolder` беруть його зі СТОРУ з фолбеком `?? user.id`, який
для редактора хибний за побудовою. Ланцюг тримає self-heal у
`DatabaseObjectsScreen` (екран сам довантажує свій рядок бази в стор) — гіпотезу
«холодний вхід ламає owner_id» перевірено і НЕ підтверджено, але гард на
інваріант поставлено (`team-writes.spec.ts`), і він упаде, якщо self-heal колись
приберуть як зайвий запит. Наслідок хибного `owner_id` на живому бекенді — саме
те, на що скаржаться: «створив обʼєкт, а він не зберігся».

**`property_views` для редактора — окремий випадок «мовчазної порожнечі».** RLS
на цій таблиці не віддає помилки за відсутності політики: вбудований підзапит
просто приходить порожній, тож `_view_count` стає 0. Редактор і власник дивляться
на ту саму базу й бачать різні цифри без жодного натяку чому. Лікує міграція 047
(`views_editor_select`).

**Team editors (не роль, а membership — 041).** `db_members` дає користувачу
право редагувати чужу базу (CRUD об'єктів, фото, файли, платежі), не змінюючи
`users.role`. Потік: власник створює інвайт у TeamScreen → deep link
`team_<invite_token>` → `claim_team_invite()` (SECURITY DEFINER, ідемпотентний).
Клієнт: `useDatabases` другим запитом тягне member-бази (тегує `_member: true`,
ids → `appStore.memberDbIds`), `isOwner`-шлюзи в екранах розширені
`memberDbIds.includes(dbId)`. **Owner-only лишаються**: шаринг-аналітика,
гості, команда — gated `db.owner_id === user?.id` (для об'єкта —
`property.owner_id`), НЕ через `isOwner`. Інваріант даних: усе, що створює
редактор, отримує `owner_id` власника бази (RLS `WITH CHECK` це форсить;
клієнт передає `owner_id` бази явно в `useProperties`/календарі). На бекенді
без 041 запит `db_members` падає — `useDatabases` це толерує (команда просто
вимкнена), тож фронт можна деплоїти до міграції.

### Environment variables

| Variable | Where used |
|---|---|
| `NEXT_PUBLIC_SUPABASE_URL` | frontend fetch + supabase client |
| `NEXT_PUBLIC_SUPABASE_ANON_KEY` | frontend supabase client |
| `SUPABASE_SERVICE_ROLE_KEY` | Edge Function only (Deno env) |
| `TELEGRAM_BOT_TOKEN` | Edge Function HMAC validation |
| `ALLOWED_ORIGIN` | Edge Functions CORS (Supabase dashboard) — прод-домен Vercel |
| `SUPABASE_DB_PASSWORD` | лише GitHub Actions secret — для `migrate.yml` (db push) |
| `NEXT_PUBLIC_BUILD_SHA` | інжектиться `next.config.ts` з `VERCEL_GIT_COMMIT_SHA`; показується у футері Профілю («prostir v1.0.0 · abc1234») — щоб бачити, який білд відкрито на пристрої |
| `NEXT_PUBLIC_TELEGRAM_BOT_USERNAME` | Vercel — юзернейм бота для deep links (`buildDeepLink`); без нього лінки = «#» |
| `NEXT_PUBLIC_TELEGRAM_APP_NAME` | Vercel — **ЛИШЕ short name Mini App з BotFather (/newapp)**, напр. `prostir` — НЕ повний URL. КРИТИЧНО для шарингу: без нього deep links мають форму `t.me/bot?startapp=…`, яка ГУБИТЬ параметр, якщо в BotFather не налаштований Main Mini App — одержувач бачить порожній чат бота замість бази. **Реальний прод-інцидент:** змінну задали як `https://t.me/bot/prostir` → `buildDeepLink` видавав здвоєний лінк `t.me/bot/https://t.me/bot/prostir?startapp=…`, усі шери 404-или в Telegram. `tgHandle()` у `lib/telegram.ts` (і в edge `telegram-bot`) тепер нормалізує будь-який такий ввід до short name, але правильне значення — все одно голий short name |
| `TELEGRAM_BOT_USERNAME`, `TELEGRAM_APP_NAME` | Supabase Edge (Deno) — ті самі значення для `telegram-bot`: його рятувальна відповідь на `/start db_…` будує кнопку тим же `t.me/bot/app?startapp=` форматом |

Frontend env vars must be set in Vercel project settings before building. Edge Function env vars are set in the Supabase dashboard under Project Settings → Edge Functions.

### OWASP Top-10 checklist (verify every endpoint/mutation)

Before finalising any backend change, mentally run through:

| # | Threat | Mitigation in this project |
|---|--------|---------------------------|
| A01 | Broken Access Control | RLS on every table; `current_app_user_id()` is the only identity source |
| A02 | Cryptographic Failures | Passwords via `HMAC(SERVICE_KEY, email)` — never stored plaintext; tokens in Supabase JWT |
| A03 | Injection | PostgREST parameterised queries — no raw SQL. Zod validates all Edge Function inputs |
| A04 | Insecure Design | Share tokens server-enforced expiry; `prevent_privilege_escalation` trigger (тариф; роль — не привілей, 085) |
| A05 | Security Misconfiguration | `SERVICE_ROLE_KEY` Edge Function only; `ANON_KEY` read-only on client |
| A06 | Vulnerable Components | Pin `@supabase/supabase-js` and Zod versions in imports |
| A07 | Auth Failures | HMAC-SHA256 `initData` validation; 24h replay window (Telegram reuses initData across restarts); 20 req/min rate limit |
| A08 | Data Integrity | Cascade deletes tested; storage orphan cleanup on DB failure |
| A09 | Logging | Edge Function logs to Supabase Logs — never log tokens or user PII |
| A10 | SSRF | No server-side HTTP fetch to user-supplied URLs |

### Security rules (enforce always)

1. **Never expose internal errors to clients.** Edge Function 500 responses must not include stack traces or `detail` fields — log server-side only.
2. **RLS on every table.** Every `CREATE TABLE` must be followed by `ALTER TABLE … ENABLE ROW LEVEL SECURITY`. Use `current_app_user_id()` (not `auth.uid()`) — the JWT email claim is the identity source.
3. **No self-escalation — для ТАРИФУ.** Тригер `prevent_privilege_escalation` повертає `plan` до старого значення на будь-якому клієнтському UPDATE. **Роль — не привілей** (085, рішення власника 12/2026): права дає власність рядка (`owner_id`, `db_members`, `realtor_subscriptions`, `guest_links`), а `users.role` вибирає лише домашній екран і вкладки, тож перемикається вільно в обидва боки — рядком «Роль» у Профілі через `useAuth.switchRole`. `updateProfile` роль і далі вирізає: змінити її можна лише явно, не побічно разом із профілем. Блок 031 (realtor→owner, guest→*) нічого не захищав, зате лишав людину назавжди без «Моїх баз». Нова перевірка доступу, що читає `users.role`, — дефект: роль тепер задає сам користувач.
4. **initData must be HMAC-validated server-side.** Never trust `initDataUnsafe` alone. The Edge Function validates the full Telegram HMAC-SHA256 signature before issuing any JWT.
5. **Share tokens expire server-side.** The `db_share_lookup` RLS policy enforces `share_expires_at > now()`. Client-side expiry checks are UX only.
6. **Storage paths are per-property.** Upload paths are `{propertyId}/{timestamp}_{rand}.{ext}`. Never allow user-controlled path segments.
7. **SQL injections are impossible** via PostgREST parameterised queries — never build raw SQL strings with user input.
8. **Мутація мусить ДОВЕСТИ, що зачепила рядки.** PostgREST під RLS не вважає
   заблокований запис помилкою: `.delete()`/`.update()`, що не пройшли політику,
   повертають **порожній набір і NULL у `error`** — тобто «зробив» і «не мав
   права» на дроті нерозрізненні. Тому кожна мутація завершується `.select('id')`
   + `assertAffected(rows, expected, …)` з `lib/dbWrite.ts` (`.single()` —
   виняток: він сам падає з PGRST116). Гарди: `tests/unit/rls-silent.test.ts`
   (контракт) і `db-lifecycle`/`db-objects-ops` (на рендері).
9. **Спершу видали рядок, і лише ПОТІМ файли.** Наслідок №8 і найдорожчий урок
   цього класу: `deleteDatabase`, `batchDeleteProperties` і `deleteProperty`
   стирали storage ПЕРЕД рядком — заблокований DELETE давав тост «Базу
   видалено», база лишалась жива, а всі фото були знищені безповоротно. Правильний
   порядок: прочитати шляхи (після каскаду їх не дістати) → видалити рядок і
   довести це → чистити storage. Знищений при живому рядку файл — незворотна
   втрата даних.
   **Але останній крок на клієнті НЕ ПРАЦЮВАВ НІКОЛИ, і «осиротілий файл витоком
   не є» було неправдою.** Політики видалення сховища питають про ІСНУЮЧИЙ
   обʼєкт, тож після каскаду `remove()` не матчить нічого й мовчить, а бакет
   фото ПУБЛІЧНИЙ — читання за URL іде повз політики. Фото видаленого обʼєкта
   лишались доступні за посиланнями з /v назавжди. З 077 файли прибирає СЕРВЕР
   (тригер `trg_purge_deleted_property_files`) у тій самій транзакції, що й
   рядок, і лише для рядків, які RLS дала видалити; клієнтський виклик лишився
   безпечним запасним. Прямий DELETE зі `storage.objects` у SQL мусить
   ставити `storage.allow_delete_query` — див. docs/changelog/2026-11.md («захист після пентесту: сховище й лімітер») і docs/migrations-history.md §0zh.
10. **Права дає ВЛАСНІСТЬ рядка, а не роль акаунта.** `user.role === 'owner'`
    істинне для будь-якого власника незалежно від того, ЧИЯ база відкрита: акаунт
    із роллю owner, що прийшов у чужу базу гостьовим лінком, отримував FAB,
    «Редагувати» й «Дублювати». Шлюз — `row.owner_id === user?.id ||
    memberDbIds.includes(dbId)`. Гард: `db-menu-roles.spec.ts`.
11. **Політика на таблиці посилань мусить перевіряти, що ЦІЛЬ твоя.**
    `guest_links` мала лише `owner_id = current_app_user_id()` — тобто рядок із
    ЧУЖИМ `db_id` створювався легально, а після клейму третьою особою
    `is_guest_of_property()` віддавав усю базу жертви. Пор. `db_members` (041),
    де це виражено правильно: `db_id IN (SELECT get_owner_db_ids(...))`.
    Виправляти треба ОБИДВА боки — і запис (політика), і читання (предикат),
    інакше вже посаджені рядки продовжують діяти (міграція 046).
    **Другий інстанс, знайдений пізніше і гірший, — `properties` самі (053).**
    `props_owner_all` питала лише «owner_id — це я?», не питаючи, чи база моя,
    тож обʼєкт вставлявся в ЧУЖУ базу і зʼявлявся на публічній `/v` жертви та
    в усіх її рієлторів, лишаючись НЕВИДИМИМ для неї. Показово, що
    редакторські політики 041/043, написані пізніше, роблять перевірку
    правильно — тобто правило вже знали, просто не застосували назад до
    власницького боку. **Тому перевіряти треба ОБИДВА боки кожної пари
    політик, а не лише свіжіший.**
12. **`GRANT ... TO service_role` НЕ робить функцію службовою.** Postgres
    вішає на КОЖНУ нову функцію дефолтний грант PUBLIC; перший явний `GRANT`
    його не скасовує, а лише матеріалізує в ACL — `{=X/postgres,...}`, де
    порожній грантополучач і є PUBLIC. Тобто «функція для крона» лишається
    викликабельною з anon-ключа, що за задумом лежить у клієнтському бандлі.
    Так `get_due_reminders_today()` (SECURITY DEFINER, віддає `owner_id`,
    `tg_id`, назву обʼєкта та ІМʼЯ ОРЕНДАРЯ по ВСІХ власниках, без жодного
    параметра) і `mark_overdue_payments()` (глобальний UPDATE) були доступні
    без автентифікації. Кожна не-клієнтська функція мусить мати явний
    `REVOKE ALL ON FUNCTION … FROM PUBLIC` ПЕРЕД своїм `GRANT` — так це вже
    зроблено в 013/014/020/023/026/027, ці дві просто пропустили.
    **Джерельним гардом це не ловиться:** у тексті міграції видно лише
    `GRANT`, а не те, що з нього вийшло. Ловить `scripts/verify-behaviour.sql`
    — він питає `has_function_privilege('anon', …)` у справжньої БД і
    порівнює з allowlist-ом свідомо публічних, тож падає і на функції, якої
    ще не існує.
    **На Supabase цього правила ДОВГО не вистачало, і видно це було лише на
    живій базі.** Платформа тримає `ALTER DEFAULT PRIVILEGES … GRANT EXECUTE
    ON FUNCTIONS TO anon, authenticated`, тобто нова функція одразу дістає
    ПРЯМИЙ грант, і `REVOKE … FROM PUBLIC` його не знімає. Так 065 і 073
    відкрили `get_due_lease_reminders` (PII усіх власників) і
    `log_db_activity` (запис у журнал чужої бази). 075 прибрала ці гранти з
    default privileges, тож для НОВИХ функцій правило знову правдиве, — але
    службову функцію все одно пиши з `REVOKE ALL … FROM PUBLIC, anon,
    authenticated`: це не залежить від стану default privileges. Стенд
    тепер емулює цю поведінку (`pg-shim.sql`), тож без 075 він показує рівно
    той список відкритих функцій, що був у проді.
13. **pgcrypto на Supabase — у схемі `extensions`, не `public`.** SECURITY
    DEFINER-функція з `SET search_path = public`, що кличе `gen_random_bytes`/
    `digest`, на проді падає з «function … does not exist» — так `manage_share`
    не працювала з 069 по 084 (оновлення й відкликання посилань). Пиши
    `SET search_path = public, extensions` або `extensions.gen_random_bytes(…)`.
    Стенд (`pg-shim.sql`) ставить pgcrypto туди ж, тож такі функції падають і там.

### TypeScript & Type Safety Rules

- **Strict mode**: `tsconfig.json` has `"strict": true`. Every value, parameter, and return must be typed.
- **No `any` type**: Except in `useTelegram.ts` where Telegram SDK types are partial; annotate with `// deno-lint-ignore no-explicit-any`.
- **Supabase queries**: форму рядка бери з `src/types/index.ts`; колонки в `select`/фільтрах/тілі запису мусять існувати в схемі — це перевіряє `tests/unit/schema-contract.test.ts` (див. «Клієнт ↔ схема»). `src/types/supabase.ts` застарів і не використовується.
- **RPC validation**: Always wrap RPC results with Zod schemas before using them.
  ```typescript
  const { data } = await supabase.rpc('claim_guest_link', { p_token })
  const validated = z.object({ error: z.string().nullable() }).parse(data)
  ```
- **Telegram SDK types**: Extend `TelegramWebApp` interface in `useTelegram.ts` when using new API methods (e.g., `setHeaderColor`, `setBackgroundColor`).

### Telegram Mini App Integration Rules

- **SSR Safety**: Never access `window.Telegram` directly in render. Use `useTelegram()` hook or `useEffect` with `typeof window !== 'undefined'` guard.
- **initDataUnsafe**: Safe for identity matching (cache key), NOT for access control. Always validate server-side via HMAC.
- **Dynamic theme**: Use `tg.themeParams.secondary_bg_color` and `var(--tg-theme-*)` CSS variables, not hardcoded colors.
- **Mobile-first**: 
  - Input `font-size: 16px` minimum (prevents iOS autozooming)
  - `overscroll-behavior: contain` on scroll containers (prevents chaining to Telegram webview)
  - `-webkit-overflow-scrolling: touch` for iOS momentum scrolling
  - Safe area: `--safe-top`, `--safe-bottom` CSS variables set by Telegram SDK

### Code style

- **No inline Supabase**: Always `import { supabase } from '@/lib/supabase'`, never `createClient()` inline.
- **Explicit columns**: Use `select('id,role,email')` not `select('*')`. This enforces RLS intent.
- **Error handling at boundaries**: Validate user input at API endpoints; trust internal code (RLS will reject bad access).
- **Derive state**: Use computed values (`const isAdmin = user.role === 'owner'`) instead of extra `useState` booleans.
- **No inline Supabase client construction** — always import from `@/lib/supabase`.
- **Explicit column lists in SELECT** — avoid `select('*')` in list views; fetch only columns the screen renders.
- **Derive state, don't sync it** — prefer computed values from existing state over extra `useState` booleans (e.g. `done = queue.every(...)`).
- **No comments that describe what code does** — only comments that explain non-obvious WHY (hidden constraints, workarounds).
- **Error handling at boundaries only** — validate at API/user-input boundaries; trust internal code and RLS.

### Remote session (Claude Code on the web)

The session-start hook (`.claude/hooks/session-start.sh`) runs `npm install` and, if `GH_PAT` env var is set, rewrites the git remote to embed the token so pushes work. Set `GH_PAT` in session Environment Variables via the Claude Code web UI.

---

## Testing

- **Unit/component**: vitest 3 + jsdom + Testing Library (`tests/unit`, `tests/components`). Утиліти в `src/lib/utils.ts` покриті прицільно — плюрали, санітайзери, bulk-імена, розрахунки оренди. Число не вгадувати — `npx vitest run` (на грудень 2026: 755).
- **E2e**: Playwright, один проєкт `iphone-se` (375×667), **774 тести** у 132 файлах (на грудень 2026; частина `screenshots*` пропускається в пісочниці — їх знімає ТІЛЬКИ раннер). Число не вгадувати — `npx playwright test --list | tail -1`. Проєкт один, але `devices.spec.ts` створює власні контексти з іншими геометріями — див. нижче. Харнес `tests/e2e/helpers/harness.ts` — стаб `window.Telegram.WebApp` (initData, CloudStorage, BackButton) + повний мок Supabase REST/Auth через `page.route`. Тести НЕ ходять у мережу. **У CI e2e йдуть ЧОТИРМА шардами (`e2e-shard`, кожен на власному раннері; було одне завдання на ~40 хв), і файли шарда дає `scripts/e2e-shard-files.js`, а НЕ `--shard=N/4`.**
Шарди пишуть blob-звіти (`PW_BLOB=1`), а робота `e2e (Playwright)` зливає їх в один HTML і падає, якщо впав будь-який шард — ім'я перевірки лишилось тим самим, щоб не зламати branch protection. Інші CI-прогони (напр. `update-snapshots.yml`) лишаються на HTML-звіті без `PW_BLOB`.
  **Чому не `--shard`: заміряно першим реальним прогоном.** Playwright 1.60 ділить за КІЛЬКІСТЮ тестів суцільними шматками алфавітного списку (режиму за тривалістю немає), а важкі «обходи екранів» (`devices` 809 с, `design-system-runtime` 398, `contrast` 328, `desktop-layout` 280…) лежать поруч. Усі шарди мали по 149 тестів, але шард 1 — 2534 с із 4709 с (54%) і 22 хв 52 с проти 6,5–8,5 хв в інших: три шарди простоювали, чекаючи четвертий.
  **Як тепер.** Жадібне пакування (LPT) цілими ФАЙЛАМИ за вагами з `tests/e2e/shard-weights.json` (сума тривалостей тестів спека з логів CI); спек без ваги бере медіану. Усе детерміноване — чотири завдання рахують розподіл незалежно й доходять одного. Заміряне навантаження: 1176–1178 с на шард при ідеалі 1177; на раннері тестовий час шардів вийшов 1182/1227/1189/1194 с, wall усього CI 12 хв 53 с (було 23 хв 26 с на `--shard` і 40 хв 46 с одним завданням — з них 39,4 хв самі тести). Інваріант, на якому все стоїть, — **кожен спек рівно в одному шарді**: пропущений = e2e, що мовчки перестав бігати. Його тримає `tests/unit/e2e-shards.test.ts` (порівнює з файлами на диску незалежним обходом; порожній шард — помилка, бо `playwright test` без аргументів запускає ВСЕ). Ваги — лише оцінка: застарілі псують баланс, не покриття, тож це не гард «свіжості».
  **Оновити ваги** (коли шарди помітно розійшлись у часі на вкладці Actions): `gh api repos/<repo>/actions/jobs/<id>/logs > shardN.log` для кожного шарда → `node scripts/e2e-shard-weights.js shard1.log … shard4.log`. Логи, а не blob-артефакти: хост сховища артефактів із пісочниці закритий проксі, а логи завершених завдань доступні й несуть ті самі тривалості (`list`-репортер).
- **Спільні хелпери харнеса** (імпортуй, НЕ передекларовуй у спеку — легасі-копії в старих спеках мігруються поступово): `jsonRoute` (fulfill JSON), `skipCoachmarks` (сідить `ob_v1`), `seedSession` (сідить `ps_user` → Fast Path 0; без сесії Splash веде `db_`/`guest_` на публічний превʼю-екран замість useDeepLink-гілки — deep-link тести МУСЯТЬ сідити сесію).
- **Опційні API Telegram у харнесі — вимкнені за замовчуванням**, бо саме так виглядає слабший клієнт, і фолбеки мусять лишатись покритими: `__tgEnablePopups(answer)` вмикає `showPopup` (`'ok' | 'cancel' | null`, відповідь асинхронна; виклики в `__tgPopups`), `__tgEnableMainButton(withSecondary)` — MainButton/SecondaryButton (стан у `__tgMain`/`__tgSecondary`, тап через `__tgMainClick()`/`__tgSecondaryClick()`). Без них екрани малюють DOM `.mbtn` і скляну модалку — і решта спеків перевіряє саме цей шлях.
- **`native-client-sweep.spec.ts` — обхід усіх екранів із УВІМКНЕНОЮ нативною смугою і попапами.** Решта спеків ганяє слабший клієнт (DOM-фолбеки), а прод працює саме з нативними API — цей прохід закриває прогалину, через яку падіння форми створення не бачив жоден зі 150 тестів. Перевіряє: ЖОДЕН екран не в ErrorBoundary, підписи нашої CTA (`.mbtn`) по екранах, що вона не «протікає» на наступний екран після unmount, і що нативна смуга НЕ вмикається навіть коли клієнт її пропонує. Новий екран із первинною дією = новий крок тут.
- **`design-system-runtime.spec.ts` — єдність системи по РЕНДЕРУ.** Джерельні
  гарди (`design-tokens`, `icon-system`) читають CSS/TSX як текст і принципово не
  бачать двох «майже однакових» блюрів, радіуса з інлайн-стилю чи розміру шрифту
  поза шкалою — усе це існує лише в computed style. Три інваріанти: (1) РЕЦЕПТ
  скла (`backdrop-filter`) один на родину — фон і радіус свідомо НЕ змішуються,
  бо фон несе семантику (зелена плитка доходу — це `--ok-bg`), а радіус
  контекстний; (2) кожен однорідний радіус і кожен фіксований `font-size` — зі
  шкали `:root` (шкали ПАРСЯТЬСЯ з globals.css, не дублюються в тесті);
  (3) неактивна кнопка не через `opacity`. Allowlist-и виводяться з джерела:
  плавні розміри (`clamp(...)`/`vw`) знаходяться в CSS автоматично, похідна
  геометрія (2px на 3px-смузі, 9px усередині 11px-обгортки) перелічена з причиною.
  Знайшов і виправив цим гардом 4 дрейфи: `borderRadius: 99` замість `--r-pill`
  (описка на смузі прогресу), два інлайнові `borderRadius: 7`, і 14px на бейджі
  hero замість пігулки.
  **Ходить УСІМА екранами через `helpers/screens.ts`, і кожна роль — у власному
  контексті.** Різні ролі потребують різних мок-відповідей і `addInitScript`, а
  зняти вже зареєстровані роути в межах однієї сторінки не можна. Але збірка
  лишається СПІЛЬНОЮ на всі 25 кроків: рецепт скла, що розійшовся між екраном
  власника і екраном рієлтора, — це рівно той дрейф, заради якого гард писався,
  і розділивши тести по ролях, ми б його втратили. Плюс лічильник відвіданих
  проти списку — інакше «дрейфу не знайдено» означало б «маршрут обірвався».
  Два допуски, додані вже розширеним обходом (обидва — НЕ інтерфейс):
  превʼю форматів експорту (`.tmpl-bar` 1px, `.tmpl-block` 3px — це мініатюра
  ДОКУМЕНТА, радіус масштабований разом із макетом сторінки) і емодзі-гліфи
  («📷» 48px у сканері, «👁️»/«📋» у порожніх станах — ілюстрація, яку
  типографічна шкала не описує в принципі).
- **`helpers/screens.ts` — ЄДИНИЙ обхід усіх досяжних екранів** (25 кроків,
  4 ролі: власник, рієлтор, гість, онбординг). До нього `contrast` і
  `design-system-runtime` мали власні майже однакові маршрути з ЧОТИРЬОХ екранів
  (`db-list → db-objects → property-detail → profile`) — тобто **24 екрани з 28
  не міряв ані на WCAG AA, ані на шкалу радіуса/шрифту ніхто**. Скріншотами це
  не закривається принципово: кадр ловить ЗМІНУ проти бейслайна, а значення,
  хибне від початку, бейслайн БЛАГОСЛОВЛЯЄ.
  Кроки СВІДОМО самодостатні (кожен починається з `page.goto('/')`): без цього
  `contrast` тут не працює взагалі — його замір робить текст прозорим
  НЕОБОРОТНО. Заодно крок, що впав, не забирає з собою чергу.
  **Пастка, вже наступана:** перемикач «Картки/Компактно» зберігається в
  localStorage per user+db, тож крок `db-objects-compact` міняв стан для ВСІХ
  наступних — `property-detail` шукав `.obj-card`, якого вже не було, і висів до
  таймауту. Тому `atDbObjects()` нормалізує вигляд, а не сподівається на нього.
  **НОВИЙ ЕКРАН = НОВИЙ КРОК ТУТ, ТИМ САМИМ ДИФОМ.** Це записано після того, як
  клас повторився ВДРУГЕ: фази 2-3 переробки модалок додали три повноекранні
  маршрути й не додали жодного кроку, тобто три екрани застосунку знову не
  міряв ані на WCAG AA, ані на радіус, ані на пʼятьох ширинах НІХТО. Разом із
  кроком тут потрібні ще два: крок у `native-client-sweep` (первинна дія) і
  кадр у `screenshots.spec.ts` (вигляд). Крок дешевий, прогалина — ні.
  Якщо екран має кілька СТАНІВ рендера (як `create-invite`: форма й показ
  готового лінка), це різні кроки, а не один.
  **ЕКРАН ЗБОЮ, ЕКРАН ПІСЛЯ ОНБОРДИНГУ І ДАНІ, ЯКИХ НЕМАЄ У ФІКСТУРАХ — ТЕЖ.** Четвертий інстанс (12/2026):
  `ErrorBoundary`, `EmptyStateScreen` і рядок файлу обʼєкта (фікстури тримали `property_files` порожнім) не
  бачив жоден гард — і всі три мали дефекти. Кроки `error-boundary`, `owner-empty-state`, `property-files`,
  `file-preview`. Дія без тесту — крок у `rare-actions.spec.ts`; інвентар — `scripts/untested-labels.py`.
  **РЕЖИМ, ШИТ І ВАРІАНТ — ТЕЖ СТАН.** Третій інстанс класу (12/2026): обхід
  знав екрани, але не режими всередині них — режим порядку жив у старій мові
  дизайну (квадратна «Готово», бейджі, сіра колонка стрілок 44×26), у режимі
  виділення тап по сумі відкривав розкладку замість вибору, пігулки панелі
  мали 36px — і жоден гард цього не бачив, бо туди не заходив. Знайшов
  власник на пристрої. Тепер у обході є `db-menu`, `obj-actions`,
  `select-mode`, `reorder-mode`, `property-detail-free`/`-sale`. Новий режим
  (виділення, перестановка, редагування на місці), шит дій чи статусний
  варіант картки = новий крок тут, а не «це той самий екран».
  **Інструмент `_state-audit.spec.ts`** (у прогін не входить):
  `PERF=1 SHOTS_DIR=… npx playwright test _state-audit` обходить усі кроки +
  ~20 додаткових станів (фільтри, сортування, пошук без результатів, розкладка
  суми, поширення, дублювання), знімає кожен у кадр і шукає залишки старої
  мови (залитий контрол із гострими кутами, інлайновий білий-з-альфою, старі
  бейджі статусу). Кадри переглядати ОЧИМА — частину дефектів видно лише так.
  **Крок мусить чекати на текст, УНІКАЛЬНИЙ для свого екрана.** `guest-database`
  чекав на «Офіс 101», що є і на домашньому екрані гостя, — і роками проходив
  на тості помилки, тож екран запрошення не міряв ніхто. Екрани, досяжні лише
  без сесії (превʼю запрошення, превʼю бази за `db_`), знімають `ps_user` у
  власному init-скрипті.
  Крок, якому потрібні інші дані, реєструє свій `page.route` ВСЕРЕДИНІ `go`
  (Playwright бере обробник, зареєстрований останнім) — спільні фікстури
  лишаються незмінними, інакше сусідні кроки поїдуть разом із ним.
- **`layering.spec.ts` — шар у РАНТАЙМІ.** Джерельний гард доводить, що сирих
  чисел не лишилось; чого він не бачить — одруківки в НАЗВІ: `var(--z-tabbr)`
  виглядає як звичайний токен, але властивість стає невалідною, тобто
  `z-index:auto`, і елемент тихо провалюється на свій рівень у потоці.
  **Тут же задокументована спростована гіпотеза, щоб її не «знаходили» знову:**
  `.batchbar` мала `z-index:100` проти `50` у `.modal-overlay`, з чого читається
  очевидний дефект «панель обраних поверх шита, відкритого з неї ж самої».
  Фальсифікація його НЕ підтвердила — тест проходив і зі старим числом, і коли
  панель примусово підняли до `position:fixed`, і коли портал шита перенесли в
  `#app-root`. Причина: **`#app-root` має `position:fixed`, а фіксований елемент
  у Chromium СТВОРЮЄ контекст накладання**, тож будь-який z-index усередині
  оболонки структурно не здатен накрити портал у `<body>`. Тест про панель
  прибрано: гард, який не падає на зламаному коді, гірший за відсутній.
- **`screenshots.spec.ts` — ВІЗУАЛЬНИЙ БЕЙСЛАЙН, а не тур.** 27 кадрів усіх
  досяжних екранів порівнюються з PNG у `screenshots.spec.ts-snapshots/` (3.0 МБ,
  `deviceScaleFactor: 1` — для виявлення регресії масштаб не важить, а вага
  падає вчетверо). Поріг `maxDiffPixelRatio: 0.01` у конфігу: 3px зсуву
  `--pad-card` дають 0.02 і гард падає.
  **БЕЙСЛАЙНОМ ВОЛОДІЄ CI, і локально його НЕ ПЕРЕЗНІМАТИ — ніколи, ні з `CI=1`,
  ні без.** Причина двошарова, і плутати шари НЕ МОЖНА (розібрано на живому
  інциденті нижче): різниця середовищ не СТВОРЮЄ падінь — вона ХОВАЄ їх локально.
  Порівняння кадрів залежить від ЗБІРКИ Chromium, а вони різні по боках:
  пісочниця Claude Code ганяє предвстановлений і заморожений браузер
  (**141.0.7390.37**; з листопада 2026 — **153.0.8010.12** за симлінком
  `/opt/pw-browsers/chromium`, `playwright install` там заборонений), CI ставить
  свій (**148.0.7778.96**). Шлях збірки пісочниці не можна зашивати: коли
  контейнер оновив браузер, `IN_SANDBOX` мовчки став false і кожен прогін
  падав на «Executable doesn't exist» — `helpers/env.ts` тепер перебирає
  кандидатів, симлінк першим. Сім мажорів різниці = інша растеризація тексту: кадр,
  знятий у пісочниці, на раннері дає **ratio 0.02 при порозі 0.01 БЕЗ жодного
  зсуву геометрії**, тобто виглядає як «дизайн поїхав», хоч CSS ніхто не чіпав.
  Бейслайни іменуються по ПЛАТФОРМІ (`…-iphone-se-linux.png`), а не по збірці
  браузера, тож розбіжність невидима, доки не побіжить CI.
  **Живий інцидент, розібраний до кінця — `main` простояв червоним три мерджі
  (#92–#94), і кожен наступний PR успадковував чуже падіння.** Кадр
  `db-objects-compact` востаннє писався в #91 (той PR був ЗЕЛЕНИЙ), а падати почав
  з #92, який жодного PNG не чіпав. Бо #92 додав
  `.fbtn.compact{height:46px;…font-size:var(--fs-foot)}` — тобто СПРАВЖНЮ зміну
  дизайну на тому екрані, чий бейслайн ніхто не оновив. У пісочниці та сама зміна
  міряється НИЖЧЕ 0.01 і локальний прогін лишався зеленим; на раннері — 0.02 і
  падіння. Тобто гард спрацював правильно, а різниця браузерів лише сховала його
  сигнал від мене. **Звідси головне правило експлуатації: `update-snapshots` — НЕ
  штамп.** Він перезнімає кадри беззастережно і так само радо «благословить»
  регресію. Перед запуском переконайся, що діф відповідає зміні, яку ти справді
  зробив (артефакт `playwright-report` із CI має `-diff.png` на кожен кадр).
  Тому пісочниця спеку `screenshots` ПРОПУСКАЄ
  (`IN_SANDBOX` у `tests/e2e/helpers/env.ts`; у звіті це видно як «6 skipped» —
  не `testIgnore`, щоб пропуск не був тихим), а після СВІДОМОЇ зміни дизайну
  бейслайн перезнімає dispatch воркфлоу `.github/workflows/update-snapshots.yml`
  на своїй гілці — він комітить кадри туди ж. Ціна рішення прийнята свідомо:
  оновити бейслайн «на місці» більше не можна, зате правда одна, а не дві, що
  тихо розходяться. Порогу це НЕ лікується: 0.03 осліпило б гард рівно на той
  клас (3px по `--pad-card` = 0.02), для якого його й писали.
  Попередній інцидент того ж роду, але по іншій осі: dev-регенерація перезаписала
  `share-sheet` кадром, що відрізнявся від прод-рендера на ~8px по вертикалі —
  через це CI і ганяє прод-білд під `serve`, а не dev-сервер.
  Детермінізм тримається трьома речами, і жодну не можна знімати: `reducedMotion`
  + `animations:'disabled'`, `clock.setFixedTime` (інакше `formatDate` дає «щойно»,
  а бейджі протермінування рахуються від справжнього сьогодні й поїдуть за
  місяць), фіксовані дати у фікстурах (`new Date()` у Node під clock сторінки не
  підпадає). Раніше замість цього був `tryShot`, що ГЛУШИВ помилки навігації
  через catch — саме тому тур ніколи нічого не ловив.
- **`modal-sweep.spec.ts` — спільний контракт УСІХ 16 інстансів `<Modal>`.**
  `modals.spec.ts` покриває три глибоко (оренда, розклад, папки); решта тринадцяти
  не перевірялись навіть на те, що відкриваються. Тут не глибина, а ПОВНОТА:
  заголовок і `aria-labelledby` на нього, нуль горизонтального переповнення,
  sticky-екшени в межах шита, кнопка дії ≥44px, неактивна кнопка не через
  `opacity`, поля з доступними назвами, закриття бекдроп-тапом, Escape лише для
  верхньої в стеку. Новий `<Modal>` = новий крок тут.
  **Дві пастки заміру, обидві вже наступані:** (1) `modalSlideUp` виїжджає з-під
  низу екрана, тож без очікування кнопка «вилазить на 219px за низ шита» — це
  замір під час анімації, а не дефект верстки (`animations:'disabled'` з конфігу
  глушить рух ЛИШЕ для скріншотів); (2) поки попередній шит виходить (клас
  `closing`, ~320мс), `.modal` останній ПЕРЕРІШУЄТЬСЯ між викликами — очікування
  діставалось старому, замір новому. Тому: спершу `.modal.closing → 0`, потім
  ОДИН `elementHandle` на очікування й замір.
  **Два інваріанти ВИГЛЯДУ, які тут зʼявились після наскрізного аудиту 18 шитів
  (кожен знайшов реальні дефекти, обидва falsification-проведені):**
  (1) **обрізаний текст** — для `ellipsis+nowrap+hidden` єдиний надійний критерій
  `scrollWidth > clientWidth` НА НОСІЇ тексту; leaf-фільтри його гублять, бо підпис
  поля — це іконка + текстовий вузол (спочатку саме так і не знайшлось нічого).
  Спіймало «Експлуатаційні, $/м²» у шиті оренди: ellipsis зʼїдав саму ОДИНИЦЮ, тож
  користувач не бачив, що вводить — ставку за м² чи фіксовану суму.
  (2) **підпис кнопки дії не вилазить за кнопку** — у `.modal-btn` немає ellipsis,
  тож перевірка (1) їх НЕ бачить: довгий підпис не обрізається, а вилазить за
  край. Половинна кнопка при 375px — це ~167px, і на цьому спалилось ШІСТЬ
  підписів (гірший, «Поділитись в Telegram», на 31px). Звідси правило: **підпис
  кнопки шита — короткий ДІЄСЛОВО**, обʼєкт дії каже заголовок («Підтвердити», а
  не «Підтвердити оплату»; «Створити», а не «Створити посилання»; «У Telegram»).
  Міряти треба `Range.getBoundingClientRect()` по вмісту кнопки проти її
  clientWidth мінус падінги — `scrollWidth` тут брехливий, бо текст не клiпається.
- **`_modal-audit.spec.ts` — інструмент, не гард** (як `_perf`/`_contrast`, у
  прогін не входить): `SHOTS_DIR=… PERF=1 npx playwright test _modal-audit`
  обходить УСІ 18 досяжних шитів, знімає кожен у файл для очного огляду і ганяє
  кожен через ТРИ шляхи закриття (бекдроп, Escape, кнопка). **Пастка заміру, вже
  наступана: перед заміром геометрії треба ЗНЯТИ фокус із поля.** Будь-який
  сфокусований інпут запускає `kbFallback`, а в безголовому браузері клавіатури
  немає — шит підіймається на 320px над порожнім місцем, і замір «шит
  притиснутий до низу» стає лотереєю. Історично джерелом фокуса був автофокус
  самих шитів (інвайт-шит проходив лише тому, що його таймер на 400мс не
  встигав добігти до порога); зараз автофокуса в шитах немає взагалі (див.
  Form & input rules), але сам обхід ТАПАЄ по полях — тож правило лишається.
- **`_layout-audit.spec.ts` — інструмент КОМПОЗИЦІЇ, не гард** (у прогін не
  входить): `PERF=1 SHOTS_DIR=<тека> npx playwright test _layout-audit` обходить
  усі кроки `helpers/screens.ts` на 375×667 і пише кадр + JSON на екран: ліві
  лінії вирівнювання тексту, поля й вертикальні проміжки блоків верхнього рівня,
  внутрішні поля карток, висоту шапки і чи виїжджає останній вміст з-під
  плаваючої кнопки. Замір грудня 2026: зовнішнє поле 12px витримане скрізь, а
  всередині — 7 різних полів карток (8–20), 4 висоти шапки (44/53/54/62), до 10
  ліній тексту на екран; плаваюча кнопка не накриває вміст ніде (запас 52–213px).
  Будь-яка правка сітки/ритму = прогін до і після, порівняння JSON.
- **`modal-a11y.spec.ts` — діалогова МЕХАНІКА, якої не бачив жоден інший тест.**
  `Modal.tsx` має повний набір APG-механіки (фокус усередину, повернення на
  опенер, Tab/Shift+Tab заперті, scroll-lock, свайп), і на все це не було ЖОДНОГО
  гарда: у `tests/` ніхто не натискав Tab і не читав `activeElement`. Тобто
  рефакторинг ламав її МОВЧКИ — і вже зламав: фокус не переходив у діалог ніколи
  (див. `mounted` у Form & input rules). Покрито: фокус усередину + повернення на
  опенер, замкнена пастка Tab, scroll-lock зі ВІДНОВЛЕННЯМ (протікле
  `overflow:hidden` лишає застосунок незгортним назавжди), свайп нижче порога без
  залишкових інлайнових стилів, свайп із тіла шита, тап по бекдропу під час
  запиту, клавіатурна досяжність рядків, `disabled` замість мертвого тапу,
  локальний Escape у полі. Два обовʼязкові антивакуумні прийоми: перевіряти, що
  фокусованих вузлів у шиті БІЛЬШЕ за два (інакше пастка тримає контейнер і тест
  порожній), і чекати понад 320мс перед «шит на місці» (див. Form & input rules).
- **`loading-states.spec.ts` — стани завантаження й стабільність лейауту.**
  **CLS тут майже сліпий, і це заміряно:** Layout Instability API рахує лише рух
  елементів, що ПЕРЕЖИЛИ кадр, а перехід скелетон → контент замінює піддерево
  цілком (заглушки видаляються, картки додаються) — під час реального
  завантаження `getEntriesByType('layout-shift').length === 0`, тоді як штучний
  зсув персистентного елемента дає 0.139. Тож CLS лишився на один клас (рух
  хрому), а решта міряється прямо: позиції `.hdr/.display/.stat-g/.seg/.tabbar/.fbtn`
  до і після приходу даних мусять збігтись, і висота заглушки мусить бути в межах
  ±30% від того, що її замінить. Плюс матриця станів: скелетон → контент,
  порожній стан, `RetryState` із РОБОЧОЮ кнопкою повтору.
  **Позиції хрому міряються НЕ на першому екрані, і це принципово.** Старт
  застосунку осідає САМ, один раз: `#app-root` живе на `var(--tg-vh, 100svh)`,
  тож поки mount-ефект `page.tsx` не запише реальну висоту від Telegram, лейаут
  стоїть на висоті вікна. Момент цього запису **залежить від середовища** —
  локально він встигає ДО першого скелетона, на CI (прод-білд під `serve`) —
  ПІСЛЯ. Поки замір «до» робився на db-list, у порівняння потрапляло саме це
  осідання: гард падав у CI на `.tabbar 593 → 512`, хоч локально був зелений
  10/10. **Два «очевидні» фікси не працюють, обидва перевірені:** очікування
  самої змінної `--tg-vh` локально є no-op (вона вже виставлена на момент
  скелетона), а очікування «стабільного кадру» завершується ДО осідання, якщо
  те запізнюється. Робоче рішення — спершу дати застосунку завантажитись
  ПОВНІСТЮ (дочекатись даних db-list), і тільки потім входити в базу й міряти
  db-objects, де хром уже осів і єдина змінна — прихід списку. Плюс гард від
  ВАКУУМНОСТІ: після заміру «до» скелетон мусить бути ще на місці, інакше
  `before === after` завжди і тест не перевіряє нічого.
- **`payment-calendar-order.spec.ts` — ЩО показуємо першим.** Блок «Немає
  розкладу» стояв ПЕРЕД місячними секціями, тобто екран «Календар платежів»
  відкривався списком СПРАВ, а сам календар ішов за фолд — на пристрої це
  читалось як «платежів немає взагалі». Гард міряє ВЕРТИКАЛЬНУ ПОЗИЦІЮ, а не
  порядок у DOM: користувач бачить саме геометрію, і вона не залежить від того,
  як блоки згруповані в розмітці. Другий тест — антивакуумний: блок «немає
  розкладу» мусить лишатись досяжним, інакше гард порядку можна «пройти»,
  прибравши блок узагалі.
- **`devices.spec.ts` — ПʼЯТЬ ГЕОМЕТРІЙ ПРИСТРОЇВ, бо решта набору знає одну.**
  Усі інші тести ганяються на проєкті `iphone-se` (375×667), і це виглядало
  безпечно («найвужчий поширений iOS»), але хибне з обох боків: **вужче за 375
  буває** (Galaxy S8/S10e і вся бюджетна Android-родина — 360 CSS-пікселів), і
  **ширше теж ламає** (планшет розтягує мобільний лейаут удвічі). Обхід — усі
  25 кроків через `helpers/screens.ts` × 360×740 / 390×844 / 412×915 / 430×932 /
  744×1133; 375 свідомо ВІДСУТНІЙ, його вже проходить решта набору.
  **Три інваріанти, і кожен міряє те, чого не бачать інші два:** (1)
  горизонтальне переповнення — по `scrollWidth` КОНТЕЙНЕРІВ, а не елементів:
  чіп, що виїхав за край свого `overflow-x:auto` скролера, — це «ще не
  доскролено», а не дефект, і скролер клiпає вміст, тож на `scrollWidth` предка
  він не впливає — перевірка предків сама відкидає легальні випадки; (2) підпис
  CTA не вилазить за кнопку — через `Range.getBoundingClientRect()`, бо
  `scrollWidth` тут БРЕХЛИВИЙ: у `.mbtn`/`.fbtn` немає ellipsis, текст не
  клiпається, а просто лізе за край (той самий прийом, що в `modal-sweep`);
  (3) зона дотику 44px — через СПІЛЬНИЙ `TAP_DEBT`, який заради цього переїхав
  із `contrast.spec.ts` у `helpers/contrast.ts`: власна копія списку розійшлась
  би за два раунди, і «нових порушень немає» перестало б щось означати.
  **Знайдений дефект — третій інстанс уже описаного класу.** Сканер QR
  переповнював екран на 3px: рядок «інпут + Додати» — флекс, а флекс-елемент за
  замовчуванням має `min-width:auto`, тобто відмовляється стискатись нижче
  intrinsic-розміру, який в інпута рахується від атрибута `size` (~20 символів),
  а не від плейсхолдера. Пор. `.row-t` у розділі про нерозривний рядок —
  лікується так само, `minWidth: 0`. Переповнення було й на 375, просто його
  ніхто не міряв.
  **Четвертий інваріант — ПОЛЕ ВВОДУ** (`fieldFit`, 12/2026): реалістичне довге
  значення свого типу (`decimal` «9999.99», `numeric` «1250000») мусить влазити,
  плейсхолдер — теж, шрифт ≥16. Переповнення ПОЛЯ клiпає саме поле, тож
  перевірка контейнерів його не бачить: у рядках масового створення площа була
  62px, і «1250.75» показувалось як «50.75» — обрізане ЗЛІВА (поле праворуч).
  **Пастка заміру:** `clientWidth` інпута в Chromium — уже БЕЗ падінгів; зонд,
  що віднімав їх удруге, «знайшов» обрізаний плейсхолдер QR, якого немає.
  Ширину вмісту — з `offsetWidth`. Інструмент `_field-fit.spec.ts` (у прогін не
  входить) робить те саме плюс довгий текст у кожному полі, обрізані підписи й
  стани форми, яких обхід не відкриває; `ONLY_EXTRA=1` — лише ці стани.
  **П'ятий інваріант — КОЖЕН КОНТРОЛ вміщається** (`helpers/controlFit.ts`): кнопка,
  поле, сегмент, перемикач — цілком на екрані, не обрізаний предком з
  `overflow:hidden`, без обрізаного тексту. Перевірка контейнерів цього НЕ бачить:
  картка сама клiпає те, що з неї вилазить. Так перемикач «Показувати телефон на
  публічних сторінках» у Профілі лежав за краєм (380–426px на БУДЬ-ЯКІЙ ширині) —
  знайшов власник, а не гард. Обхід тут — `ALL_GROUPS` + `EXTRA_GROUPS`
  (`helpers/extraStates.ts`: профілі ріелтора й гостя, профіль із гостьовим
  доступом, режими форми, паркінг): стани поза обходом — та сама сліпа зона.
  Інструмент `_fit-all.spec.ts` — те саме на 360/375/390 укр. і 360/375 англ.
  (`ONLY_STEPS=…` для фальсифікації на старому коді).
  **Спростована гіпотеза, щоб її не «знаходили» знову:** на кадрі 360px рядок
  дій картки («Редагувати / Дублювати / Платежі / Файли») читається як злиплий.
  Замір НЕ підтвердив — 27–109, 115–195, 201–268, 274–333, тобто зазор 6px і все
  в межах екрана. Тісно, але не перекриття.
  **Пастка заміру, вже наступана:** `window.innerHeight`, прочитаний в
  `addInitScript`, віддає вікно браузера ДО застосування емуляції (2015 замість
  740). Перша версія гарда через це підміняла телеграмну висоту на 0.85×2015,
  `--tg-vh` ставав 1713px, оболонка виростала вдвічі, а FAB і таббар їхали за
  нижній край — гард репортував би дефект, якого в застосунку немає. Підміна
  взагалі не потрібна: оболонка стоїть на `max(var(--tg-vh), 100svh)`, тож
  висота і так виходить із вікна на будь-якому пристрої.
  **Межа, яку не можна замовчувати:** це емуляція ГЕОМЕТРІЇ і тачу в Chromium,
  не рушій. `backdrop-filter`, каретка під склом і поведінка клавіатури в WebKit
  лишаються поза досяжністю — у пісочниці `playwright install` заборонений, тож
  WebKit узяти нізвідки. Доводиться рівно одне: верстка тримається на цих
  ширинах.
- **`icon-render.spec.ts` — іконки по рендеру.** Джерельний `icon-system.test.ts`
  тримає дисципліну імпорту, але не бачить, чи іконка малюється: непорожня
  геометрія, `viewBox="0 0 24 24"`, квадратність по АТРИБУТАХ (бокс під час
  анімації `.fab` дає 23–25px при `size={20}` — це рух), `stroke-width` рівно
  `strokeFor(size)`, і `getBBox()` у межах viewBox. Останнє знайшло `IconBellRing`:
  дуга `M21 8A9 9 0 0 0 3 8` мала вершину на y=-1 і зрізалась плоско.
- **`screenshots-states.spec.ts` — бейслайн СТАНІВ.** Ті 27 кадрів вище — це 27
  ЩАСЛИВИХ, заповнених екранів; скелетон, порожній стан, `RetryState` (живе на
  ВОСЬМИ екранах і не був знятий жодного разу), тост, фолбек `ConfirmHost`,
  `CoachMark`, гостьовий превʼю і легальні сторінки не бачив жоден кадр.
  `loading-states` перевіряє їхню ГЕОМЕТРІЮ на двох екранах — не те, як вони
  ВИГЛЯДАЮТЬ: у стані помилки може поїхати верстка чи злитись кнопка з фоном, і
  жоден із 280 тестів цього не побачить. Власник бейслайна той самий — ТІЛЬКИ
  раннер; `update-snapshots.yml` комітить обидві теки (прогін `test screenshots`
  підхоплює обидві спеки за підрядком). На відміну від `snap()`, тут НЕ можна
  чекати зникнення `.skel` — половина кадрів саме про скелетон.
- **`contrast.spec.ts` — читабельність і досяжність як ГАРД** (замірний принтер
  лишився в `_contrast.spec.ts`, спільний код — `helpers/contrast.ts`). База
  ЗАМОРОЖЕНА: `CONTRAST_DEBT` перелічує класи з причиною, `FROZEN` — кількість на
  екран, тож борг не росте і всередині дозволеного класу. Тап-таргети — на
  ФАКТИЧНІЙ зоні дотику.
  **Ходить усіма 25 кроками (`helpers/screens.ts`), і це знайшло борг на 13
  нових.** Він ЗАМОРОЖЕНИЙ, а не виправлений: мета — зробити його видимим і
  незростаючим (політика власника «правити ДАНІ, підписи лишити» діє далі).
  **Два класи в `CONTRAST_DEBT` — НЕ підписи, і чекають на дизайн-рішення:**
  (1) `.mbtn` — ПЕРВИННА кнопка застосунку — нижче AA на пʼятьох екранах,
  найгірше **2.35:1** на «Завантажити PDF». Причина системна: біле по
  напівпрозорій скляній пігулці, а градієнт СВІТЛІШАЄ донизу — саме туди, де
  кнопка й стоїть; лікується щільнішою заливкою, тобто зміною вигляду ВСІХ
  первинних кнопок і всіх бейслайнів разом. (2) `.obj-t`/`.obj-s`/`.obj-mt>span`
  — назва обʼєкта і метадані в списку РІЄЛТОРА (4:1 і нижче), хоч ті самі класи
  в базі власника поріг проходять: екран коротший, картки лягають нижче в
  градієнті — той самий механізм, що вже описаний для `.obj-tot-sub`.
  **Дві сліпі зони самого зонда, виправлені разом із розширенням** (обидві
  давали фальшиву «висоту 1px», тобто гард репортував неіснуючі дефекти):
  неактивний контрол має `pointer-events:none` за задумом, тож
  `elementFromPoint` віддає елемент ПІД ним; і чіп, частково виїхавший за край
  свого h-скролера, лишається в DOM із повним боксом, хоч видно лише край —
  його центр фізично належить сусідньому контролу. Перевірка проти
  `window.innerWidth` цього не бачила: клiпає не вікно, а контейнер.
- **`inputs.spec.ts`** — окрім ≥16px на трьох ширинах: жодного `type="number"`,
  числове поле має `inputMode`, каретковому полю потрібен свій шар. Обхід свідомо
  перемикає статус на «Продаж» — стан-залежні поля інакше не в DOM, і зламане там
  правило не валило гард.
- **Мок-відповідь RPC мусить мати форму СПРАВЖНЬОЇ функції** —
  `rpc-contract.test.ts` звіряє кожен ключ фікстур e2e із `RETURNS TABLE`/
  `jsonb_build_object` останньої міграції. Плоский мок вкладеної відповіді
  рендерив екран запрошення порожнім, а тести, що питали лише заголовок, були
  зелені — фікстура, написана під клієнт, не перевіряє нічого.
- **`schema-contract.test.ts` — клієнт ↔ схема** (unit, без Postgres): усі `select`, фільтри, тіла запису й RPC проти `supabase/schema-snapshot.json`; докладно — «Клієнт ↔ схема» в Architecture. Спершу фальсифікується на підкинутих дефектах, потім ганяється по справжньому коду; пороги антивакууму (≥100 ланцюгів, ≥600 колонок, ≥20 rpc) падають, якщо перевіряльник осліп.
- **Ключові спеки**: `deeplinks.spec.ts` (вхідні флоу ролей: guest_/db_/prop_/col_; team_ у `team.spec.ts`), `deep-lifecycle.spec.ts` (платіжний цикл цілком, RLS 403, офлайн, фото наскрізно зі строгим лічильником storage-POST-ів — ловить регресію дабл-аплоуду), `share-flow.spec.ts` (manage_share рейки + revoked-стан), `native-confirm.spec.ts` (нативний попап + свайп-відмова + фолбек-модалка + видалення в хедері як єдиний шлях), `keyboard-ios`/`keyboard-devices`/`keyboard-fields` (клавіатура за записаними стрічками подій — див. Form & input rules).
- **Флейки, які вже ловили** (перевір перед «лагодженням» коду):
  - клік у ЦЕНТР короткої `.obj-card` влучає в рядок дій — клікай `.locator('.obj-t')`;
  - заголовок календаря залежить від точки входу («Платежі — <назва>» vs «Календар платежів») — матч regex-ом;
  - миттєва мок-відповідь закриває вікно optimistic-стану до першого assert — додай `setTimeout` ~400мс у route перед відповіддю;
  - `getByText` без `{ exact: true }` ловить і хедер, і hint-текст із тим самим фрагментом (strict mode violation) — особливо після додавання підказок;
  - на екрані два `input[type="file"]` (фото + документи) — селект по `accept`;
  - геометрія, знята одразу після відкриття шита або входу на екран, читається
    ПОСЕРЕД анімації — чекай стабільної рамки, а не `toBeVisible`;
  - `.modal` останній перерішується, поки старий шит ще виходить (див. modal-sweep).

---

## Performance — заміряні цифри й межа

Замірні спеки живуть у `tests/e2e/_perf.spec.ts` і **не входять** у звичайний
прогін (`testIgnore: '**/_*.spec.ts'`). Запуск: `PERF=1 npx playwright test _perf
--workers=1`. Кожен мок-запит там штучно затримується на 120 мс — це LTE.

**Теплий старт** (кешований профіль, щоденний сценарій): FCP ~205 мс, екран
«Мої бази» ~250 мс, перша картка ~440 мс, 3 паралельні запити.

**Холодний старт** (перше встановлення, кешу немає): ~1150 мс — там неминучий
ланцюг `telegram-auth` → `auth/v1/user` → дані. Прогрів Edge-функції в
`SplashScreen` існує саме тому, що її холодний старт (10-30 с) — найбільша
затримка всього флоу.

**Що НЕ на критичному шляху** (і не має туди повертатись):
- `xlsx` (136 кБ gz) і `jsPDF` (102 кБ gz) — `await import()` у момент
  натискання «Завантажити», не при відкритті екрана експорту;
- `polyfills` (38 кБ gz) — Next віддає його з `noModule`, тож у webview Telegram
  він не вантажиться взагалі;
- **префетч екранів у сплеші**: одразу тягнеться ЛИШЕ екран, куди приведе цей
  старт (роль читається синхронно з `PROFILE_KEY`), решта — на
  `requestIdleCallback`. Раніше тягнулись усі сім, включно з екранами ролей, якими
  користувач ніколи не буде;
- **лічильник непрочитаних** — теж на idle. Він вилітав одразу на встановлення
  `user`, тобто РАНІШЕ за запит даних екрана, і конкурував з ним за зʼєднання,
  малюючи при цьому лише бейдж.
- `zod` (14 кБ gz) — `await import()` усередині `deleteAccount`, єдиного місця
  хука `useAuth`, де він потрібен. Статичний імпорт тягнув його в ПОЧАТКОВИЙ
  бандл кожного старту, бо сам хук на критичному шляху. Імпорт стоїть ДО
  виклику RPC: збій чанка мусить зупинити видалення, а не лишити видалений
  акаунт із тостом про помилку.

Гард — `critical-path.spec.ts`: читає ТІЛА скриптів, реально завантажених за
весь старт (включно з idle-префетчем), і шукає маркери бібліотек (`ZodError`,
`addFileToVFS`, `SheetJS`). Джерельно цього не перевірити: статичний імпорт
глибоко в графі модулів видно лише в зібраному бандлі.

Разом ці два перенесення дали теплому старту ~160 мс (428 → 250 мс до екрана,
625 → 440 мс до першої картки), вхід у базу — 1197 → 873 мс.

### Підписка на стор і дублі запитів (жовтень 2026)

Інструмент — `PERF=1 npx playwright test _optimize --workers=1`: список
запитів теплого старту, входу в базу й картки (з позначкою `×N` на дублях) і
вартість ЗМІНИ СТОРУ, що екрана не стосується (30 циклів offline/online на
списку з 200 обʼєктів).

| | до | після |
|---|---|---|
| скрипт на 30 циклів offline/online | 154.9 мс | **34.0 мс** |
| запитів теплого старту | 11 (4 двічі) | **7**, без дублів |
| початковий JS, gz, без polyfills | 208.9 кБ | **196.0 кБ** |

**Два правила, обидва під гардом `store-subscriptions.test.ts`:**
1. `useAppStore()` БЕЗ селектора підписує на ВЕСЬ стор — тост чи `isOnline`
   перемальовували екран, що цих полів не читає. Так було в 43 місцях.
   Правильно — `useAppSlice('a', 'b')` (поверхнева рівність) або селектор на
   одне поле.
2. Ефект на ОБʼЄКТІ `user` перезапускається, коли теплий старт кладе в стор
   кешований профіль, а за мить свіжий. Залежність — `user?.id`. Виняток лише з
   маркером `user-dep-ok:` і причиною (нині один — `useDeepLink`, повтор гасить
   `handled`).

**Мемоізація екрана в `page.tsx` САМА ПО СОБІ не дала нічого** (155 → 161 мс,
шум): поки екрани й хуки підписані на весь стор, вони перемальовуються
незалежно від кореня. Ефект дало лише звуження підписок; мемо лишено, бо після
нього корінь справді перестає тягнути за собою дерево.

**Секція, що МОНТУЄТЬСЯ за `!loading`, — друге джерело дублів.**
`useDatabases` стартує з `loading:false`, тож `OtherAccess` вантажилась на
першому кадрі, розмонтовувалась і вантажилась удруге. Тепер вона ховається
пропом `hidden`, а не перемонтовується — і заодно вантажиться ПАРАЛЕЛЬНО зі
списком хоста, а не після нього. Гард — `request-dedup.spec.ts` (унікальність
запитів, а не їх кількість: число законно зміниться з новою фічею, дубль — ні).

### Плавність анімацій — заміряно, і головний висновок НЕ у цифрах кадрів

Інструменти (обидва `_`-префіксні, у прогін не входять):
`PERF=1 npx playwright test _anim-smoothness` друкує розподіл кадрів по кожній
анімації, `_blur-cost` — ізольований мікробенчмарк вартості скла.

**Найнадійніший сигнал — це ЯКІ властивості анімуються, а не цифри кадрів у
headless.** 42 з 48 `@keyframes` рухають лише `transform`/`opacity`. Двоє
рухали лейаут, обидва виправлені:
- `scanLine` — рухав `top` **2s infinite**, поки відкритий сканер, тобто
  перераховував лейаут кожен кадр без кінця. Тепер `translateY`; `translateY(%)`
  тут НЕ годиться (відсоток брався б від власних 2px смужки), тому хід іде від
  висоти рамки через `--scan-h`, яку виставляє екран. Замір після: 0 кадрів > 32мс.
- `progressFill` — рухав `width` .6s. Тепер `scaleX` + `transform-origin:left`
  (смуга однотонна, тож масштаб її не спотворює). Замір після: 0 кадрів > 32мс.

Лейаутні `transition` лишились лише клавіатурні (`.body`/`.modal-overlay`
padding-bottom, `.modal` max-height, `.mbtn` bottom) — вони СВІДОМІ, на
`max-height` навіть є тест «шит не СНЕПАЄ між висотами». Не «оптимізувати».
Третій свідомий лейаутний рух — `height` акордеона папок (`Collapsible`,
Web Animations API): розкрити список, не рухаючи висоту, неможливо в принципі.

**Але `opacity` разом із висотою — це вже НЕ ціна акордеона, а зайва робота.**
Обгортка фейдилась одночасно з рухом, тобто щокадру все піддерево папки (до 24
карток) складалось в офскрін-буфер і композитувалось з альфою — заради
переходу, який і так схований `overflow:hidden`. Тепер рухається лише висота, а
нуль для згорнутої секції виставляє хвіст `anim.finished`, тобто у спокої.
Гард: `folder-animation.spec.ts` («обгортка не фейдить під час руху»).

**`will-change` на НЕкомпозитній властивості — завжди мертва вага.**
`.fold-wrap` мала `will-change:height`: `height` не композитна, тож підказка не
пришвидшує нічого, зате тримається ПОСТІЙНО на кожній обгортці папки. Те саме
правило, через яке її немає на `.nav-wrap` і `.modal`, — просто там воно
формулювалось через backdrop root, а тут через безкорисність.

**Блюр під анімацією НЕ коштує нічого В CHROMIUM — і саме тому цей замір НЕ
можна поширювати на прод.** Ізольований бенчмарк (той самий елемент, різниця
лише в `backdrop-filter: blur(48px)`, 3 прогони поперемінно): p50 **16.7мс в
обох** випадках, 0 janky-кадрів З блюром проти 1 БЕЗ (шум). Chromium композитить
скло на GPU і не переблюрює регіон щокадру.

**А на iOS коштує, і тепер це ЗАМІРЯНО, а не припущено.** Тут довго стояло, що
поведінка WebKit — «єдине про плавність, що вимагає живого пристрою». Запис
екрана з iPhone (серпень 2026, 43.6 к/с) цю прогалину закрив. Профіль відкриття
шита меню, покадрова різниця:

```
f078  1 994 102 px   ← 67% ЕКРАНА за ОДИН кадр
f079    963 593
f080    409 594
f081     61 594      ← провал: кадр майже без руху
f082    191 857      ← рух відновився
```

Тобто перші ~60% шляху шит долав одним стрибком, а далі був загублений кадр —
класичний ривок. Причина: відкриття створює ДВА нові backdrop-шари (`.modal`
blur 48px + `.modal-overlay` blur 4px) поверх екрана, де вже 24+ карток
`.glass-s` зі своїм blur(28px). Тому блюр тепер **знімається на час руху шита**
(клас `moving` у `Modal.tsx` → `.modal.moving,.modal-overlay.moving`) — рівно
той прийом, що вже роками працює в акордеоні папок (`.fold-anim`), де в
`Collapsible.tsx` прямо написано, що переблюрювання щокадру «is what made it
stutter». Стара примітка «спроба глушити блюр була відкочена, виграшу немає»
стосувалась ВИКЛЮЧНО Chromium і більше не діє як аргумент.

**Інструмент `_anim-replay.spec.ts`** (`CI=1 PERF=1 npx playwright test _anim-replay --workers=1`):
мережа затримана на 600 мс, щоб кеш і свіжі дані приходили окремо; друкує кожен старт анімації по
вузлу (повтор тієї самої вхідної анімації = «блимання» на заміні кешу), перемонтування і
layout-shift із джерелом (`sources`: який вузол і на скільки). Замір 12/2026: повторів немає; усі 52
`@keyframes` рухають лише `transform`/`opacity`; db-objects на вході запускає ~120 анімацій
(сегменти шкали оренди) — дешеві, але це найважчий вхід у застосунку.

**Інструмент: `scripts/analyze-recording.py`.** Приймає запис екрана, друкує
покадрову різницю і сам позначає провали (кадр рухався втричі менше за сусідів)
та стрибки (>40% екрана за кадр). Це єдиний спосіб перевірити плавність на iOS —
локальний прогін не побачить ані дефекту, ані фікса. Верифікація будь-якої
зміни плавності = новий запис того самого жесту + порівняння профілю.

**Пастка замірів, вже наступана:** цифри свайпу в `_anim-smoothness` (p50 36–53мс,
майже всі кадри поза бюджетом) — це ЗАБРУДНЕНИЙ замір: синтетичні `touchmove`
відправляються з rAF-колбека, тож у «час кадру» входить робота самого тесту. На
такому не можна нічого доводити — саме тому знадобився ізольований `_blur-cost`.
Друга пастка, теж наступана: `reuseExistingServer` локально true, тож пробіг міг
підхопити ЧУЖИЙ `serve out` з попереднього прогону — і впасти на
«Missing environment variable: NEXT_PUBLIC_SUPABASE_URL», бо голий `npm run build`
(без `webServer.env`) пече бандл без змінних. Запускати інструменти під `CI=1`.

**Список має ВІКНО РЕНДЕРА, і головне тут — чесний підсумок заміру.**
Рендериться перша порція (40), решта приїжджає на `IntersectionObserver`
(`rootMargin: 400px`). Заміряно на 200 обʼєктах, до → після:

| | до | після |
|---|---|---|
| вузлів DOM | 8 200 | **3 398** |
| шарів `backdrop-filter` | 200 | **80** |
| до першої картки | 1 766 мс | 1 728 мс |

**Тобто час НЕ покращився — і це треба читати як є.** 2% — це шум; час до
першої картки тут визначає мережевий ланцюг, а не рендер. Виграш реальний, але
він у ДРУГОМУ рядку таблиці: 200 шарів скла → 80. У Chromium блюр майже
безкоштовний (кадри лишились по 17 мс), а на iOS кожен коштує — той самий
бюджет, через який `.fold-anim` глушить блюр на час анімації. Підтвердити це
може лише запис екрана з пристрою (`scripts/analyze-recording.py`), не
локальний прогін.

Попередній запис цього розділу стверджував, що вузьке місце — «React створює
всі 200 компонентів». Замір це **не підтвердив**: створення обмежили втричі, а
час лишився. `content-visibility:auto` пробувався раніше й теж виграшу не дав.

**Три інваріанти вікна, кожен під гардом** (`list-window.spec.ts`), і кожен —
про те, що ліміт стосується ЛИШЕ рендера: «Вибрати все» бере ВЕСЬ `filtered`
(вибір 40 із 60 — не оптимізація, а мовчазна брехня про зроблене); лічильник
папки показує ПОВНУ кількість, а не відрендерену; режим «Змінити порядок»
вимикає вікно цілком, бо стрілки переставляють сусіда по глобальному
`sort_order`, і сусід поза DOM дав би перестановку наосліп.

---

## Читабельність — заміряно, не на око

`tests/e2e/contrast.spec.ts` — ГАРД у прогоні; `_contrast.spec.ts` лишився
принтером найгірших місць (`PERF=1 npx playwright test _contrast`), замірний код
спільний у `helpers/contrast.ts`. Контраст рахується по РЕАЛЬНОМУ рендеру: знімок робиться двічі —
звичайний і з прозорим текстом, другий дає чистий фон, у ньому усереднюються
пікселі під кожним текстовим блоком. Аналітично тут не порахувати: текст — біле
з альфою, під ним шари скла над градієнтом, який СВІТЛІШАЄ донизу (низ
`.bg-blue` — це #5480dc, той самий колір, що йде в `barColor`).

**Чому це важливо саме тут:** дим-текст на світлішому низу градієнта — не
косметика. Замір показав поверх «10» і площу «175.8» на 2.45:1, тобто самі ДАНІ
були нижче порогу, а не підписи.

Шкала тексту — ЧОТИРИ токени: `--t1` #fff, `--t2` .84, `--t3` .74, `--t4` .64
(альфи підняті з .72/.55/.46 після заміру). **Колір тексту беруть лише з них** —
guard `design-tokens.test.ts` («шкала кольору тексту») падає на новому
захардкодженому `rgba(255,255,255,…)`. Попередній guard цього не ловив, бо
порівнював лише з наявними значеннями токенів: плитки дашборда мали `.48`, воно
не збігалось із `.46` — і лишались нижче AA, поки їх не перевели на токен.

**`FROZEN` — це число З CI, а не з локального прогону.** Контраст рахується по
РЕАЛЬНОМУ рендеру (знімок + семпл пікселів під текстом), тож він має ту саму
залежність від збірки Chromium, що й візуальні бейслайни: пісочниця (141) і
раннер (148) растеризують текст по-різному, і блок, що стоїть на волосині від
4.5, перевертається. Заміряно: `db-objects` — 2 блоки локально проти 3 на
раннері, причому третій належить уже прийнятому класу (перевірка «НОВИЙ текст»
на CI проходить, падає лише лічильник). Тому зелений локальний прогін готовності
НЕ доводить — рівно як не доводить її локальне перезняття кадрів.

**Залишковий борг — ЗАМОРОЖЕНИЙ числом, не «прибрати колись».** `CONTRAST_DEBT`
у `contrast.spec.ts` перелічує класи з причиною, `FROZEN` — скільки блоків нижче
AA дозволено на екран (db-list 0, db-objects 6, property-detail 0, profile 6), тож
борг не росте і ВСЕРЕДИНІ дозволеного класу. Рішення власника: правити ДАНІ,
підписи лишити — усе, що лишилось, це підписи й капшени:
- `.dash-l` / `.dash-sub` — підпис і капшен плитки дашборда над **світлим
  тонованим** блоком: лікується темнішим фоном, брайтити біле нікуди;
- `.bdg-busy` / `.bdg-info` — тонований бейдж, foreground на тлі своєї ж заливки;
- `.over > span` — оверлайн секції Профілю, 11px/600 uppercase;
- 13 правил із власним білим-з-альфою лишаються в allowlist джерельного гарда —
  тост, галерея, сплеш, hero, превʼю експорту, неактивна іконка таббару.

**Що ВИЙШЛО з боргу:** `.obj-tot-l` / `.obj-tot-v` / `.obj-tot-sub` — смузі
підсумку картки дали темніший ґрунт (`background: var(--glass-card)`), і всі три
піднялись над AA. Це і є той «темніший блок», який борг вимагав; лікувати альфою
тексту було нічим. Урок ширший: **градієнт екрана світлішає донизу, тож будь-яке
зміщення контенту вниз ЗНИЖУЄ контраст** — після підняття висоти сегментів на
10px `.obj-tot-sub` сам собою впав з 4.5 до 4.38.

**Тап-таргети — 44px по ФАКТИЧНІЙ зоні, і гард саме на ній.** `ui-audit` міряє
бокс і лишається на 32px (він ловить справді крихітні контроли); Apple HIG 44
перевіряють через `elementFromPoint`, бо `::after` розширює зону дотику НЕ
змінюючи геометрію — для боксового заміру він невидимий: `contrast.spec.ts` —
те, що видно одразу, `devices.spec.ts` — ВСЮ прокрутку екрана (`smallTargetsWhole`).
Доти нижче згину не міряв ніхто: чипи послуг мали 36px, «Видалити акаунт» — 40,
посилання на документи — 19. Заморожений
борг — `TAP_DEBT` у `helpers/contrast.ts`.

**ПАСТКА, через яку «виправлене» роками не працювало.** `::after` обрізається
будь-яким предком **або самим собою** (pseudo-елемент належить власному box'у) із
`overflow ≠ visible`, і тоді зона дотику лишається розміром бокса, хоч у CSS
виглядає розширеною. Так роками було з усіма перемикачами: «мали» 44px, а фактично 34, 38 і 36 — `overflow:hidden`
стояв заради трикрапки. Лікує `overflow-x:clip`: обрізає підпис по ширині й не чіпає псевдоелемента по висоті
(`overflow-x:auto/hidden` за спекою робить не-visible і другу вісь, `clip` — ні).

Це не побачив і сам зонд: у ньому влучанням вважалось `h.contains(e)`, тобто тап
в ОБГОРОДКУ (`.seg`, рядок картки) зараховувався кнопці. Після виправлення на
`h === e || e.contains(h)` розрив і проявився. Мораль для будь-якого майбутнього
зонда: «влучив у предка» ≠ «влучив у контрол».

Виміряний зонд бере ФАКТИЧНУ зону дотику через `elementFromPoint`, а не бокс
елемента — інакше `::after` виглядав би невидимим для гарда. Дві пастки зонда
під час розробки: (1) міряти від `window.innerHeight` замість верху таббару —
оболонка (`--tg-vh`) нижча за вікно, тож усе після 512px просто нижче фолду, не
«вкрадено»; (2) не фільтрувати по `window.innerWidth` — таб у горизонтально
прокрутному контейнері може фізично лежати за краєм екрана
(ще не проскролений), і `elementFromPoint` там завжди `null`.

---

## Form & input rules (вистраждано на iOS)

- **«Назад» посеред форми питає, якщо є зміни — `useLeaveGuard(values, enabled)`** (`lib/leaveGuard.ts`).
  `useClosingConfirmation` тримає лише закриття Mini App, а шапка й нативна BackButton знімали форму мовчки разом
  із введеним. Обидві йдуть через `guardedLeave`; програмний `back()` після збереження — повз (інакше збережена
  форма питала б). «Змінено» = відмінність від значень на момент ПЕРШОЇ дії людини: префіл з кешу і свіжий рядок —
  не зміни. Створення обʼєкта гарду не має — там чернетка. Нова форма = рядок `useLeaveGuard` + кейс у
  `leave-guard.spec.ts`. **Гардів на екрані буває КІЛЬКА** (форма редагування + вкладений `FilesList` зі своїм
  `useLeaveConfirm`) — тому вони в НАБОРІ: поки гард був один «активний», той, що реєструвався останнім, мовчки
  вимикав гард форми (регресія, спіймана CI). Змінив спільний механізм — ганяй УСІ його спеки, не лише новий.
- **Чернетка форми — `useFormDraft({ id, values, apply, ready, base })`** (`lib/formDraft.ts`): редагування
  обʼєкта, оренда, відгук. ОС вивантажує фоновий вебвʼю без питання — правки зникали. Відновлення лише на ТІЙ
  САМІЙ версії рядка (`base` = `updated_at`), інакше стара чернетка затерла б новіші дані з іншого пристрою.
  Вихідні значення — до ПЕРШОЇ дії людини, не в момент `ready`: форма відкривається з кешу, свіжий рядок
  доїжджає пізніше, а людина вже друкує. Пишеться з дебаунсом і НЕГАЙНО на згортанні; успіх — `clear()`,
  «Вийти»/«Скасувати зміни» — `discard()`. Гард — `form-drafts.spec.ts`.
- **Багаторядкове поле — `AutoTextarea`, не голий `<textarea>`.** Фіксовані 4 рядки на сторінці,
  що сама прокручується, давали вкладений скрол (довгий опис гортали в коробці 96px), а `maxLength`
  обрізав вставлений текст МОВЧКИ. Поле росте з текстом до стелі `.auto-ta` (40vh — далі
  гортається саме поле, щоб каретка не пішла під клавіатуру) і показує лічильник від 80% межі.
  Висота — з `scrollHeight` у `useLayoutEffect`: WebKit не знає `field-sizing: content`.
  Показ такого тексту — з `white-space: pre-wrap` і `overflow-wrap: anywhere` (`.descr-t`):
  без першого абзаци опису зливались в один на екрані обʼєкта, без другого посилання лізло за край.
- **Тап по полю НЕ міняє вигляд — ні поля, ні рядка, ні картки, ні підпису.** Тон `:focus-within`
  на `.fr`/`.fg`/`.fld`, пошуку й описі власник бачив як «ставлю курсор — змінюється фон, поле
  підсвічується» (12/2026, «багато де»). На тачі каретка й клавіатура вже кажуть, куди вводиш, тож
  ці правила — під `@media (hover:hover) and (pointer:fine)`, як і кільце фокуса. Гард —
  `inputs.spec.ts` («тап по полю НЕ міняє фон»).
- **Фон екрана не перемальовується під клавіатуру.** Градієнти `.bg-*` — у відсотках від висоти екрана;
  клавіатура, що СТИСКАЄ webview, масштабувала весь фон (пляма стрибала вгору). Екран під клавіатуру
  висоти не змінює, тож окремого механізму для фону більше немає. З тієї ж причини розміри на екранах із
  полями — від `--tg-vh`, а не `vh`: той міняється разом із вебвʼю. Гард — `bg-keyboard.spec.ts`.
- **Анімований елемент не центрують `transform`-ом**, якщо анімація теж рухає `transform`: `spin`
  переписував `translate(-50%,-50%)`, і спінер кнопки «плив» на 8px щообороту. Центр —
  `inset:0;margin:auto`. Гард — `spinner-center.spec.ts`.
- **Рядок із перемикачем — `fr-l grow`.** `.fr-l` має `flex:0 0 auto`, тобто ширину
  свого тексту: довгий підпис виштовхував `Toggle` за край картки, а короткий лишав
  його посеред рядка. `grow` дає підпису залишок і перенос, перемикач стає біля
  правого краю. Три й більше варіантів сегмента поруч із підписом не влазять на
  360 — `fr fr-stack` (підпис над сегментом), як у «Статус», «Рахувати від», «Тип».
- **КЛАВІАТУРА — три файли, і більше про неї не знає ніхто** (12/2026, після трьох хибних фіксів поспіль —
  `docs/history/keyboard-2026-12.md`): `lib/viewportModel.ts` — чиста модель (сигнали → скільки екрана видно);
  `lib/viewport.ts` — DOM (змінні, показ поля, колір під клавіатурою); `lib/keyboardAssist.ts` — закрити тапом
  повз поле чи «Готово», рядок `.fr` як зона дотику. Екран із полями для клавіатури НЕ робить нічого: ні
  `scrollIntoView`, ні обробника фокуса, ні власного відступу. Правила, кожне — колишній дефект:
  1. **Екран під клавіатуру висоти не змінює**, хоч клієнт і стискає вебвʼю; змінюється лише `--keyboard-h` —
     відступ під вмістом. Поки оболонка стискалась разом із вікном, на закритті вебвʼю виростало швидше, ніж WebKit
     домальовував екран, і знизу світилось чорне. **На закритті не перерозкладати щокадру**: у цю мить рушій домальовує
     екран з-під клавіатури, а плавний відступ коштував 26 перерозкладок замість 3 (~200 мс роботи проти 75) — тож
     `.kb-glide` ставиться лише тоді, коли сторінка прокручена в сам відступ. Прискорити домальовування оболонкою з
     `transform`, високим документом чи «утримувальною» анімацією пробували — шкодить або не дає нічого (історія).
  2. **Головний сигнал — звіт Telegram** (`viewportChanged`): приходить першим і в обидва боки. Різниця
     `innerHeight − visualViewport.height` НЕ є висотою клавіатури: на КОЖНОМУ закритті WebKit ще ~0.5 с показує в
     ній клавіатуру, якої вже немає, — звідси чорна плита 308–335px. Немає поля у фокусі — немає клавіатури.
     Стиснутому вікну після закриття теж не вірити: календар на місці клавіатури спиняє головний потік iOS, вікно
     запізнюється на секунди, і екран стискався до половини.
  3. **Фокус — лише `focusQuietly()`** (тап — `onPress` у `viewport.ts`, замість `autoFocus` — `ref={focusOnMount}`):
     `preventScroll`, бо інакше WebKit сам центрує поле у ВСЬОМУ вебвʼю на кожній зміні літерної клавіатури на
     цифрову — екран із шапкою зʼїжджає на 26px, на iOS 27 так і лишається, а каретка висить між рядками. Підпис
     клавіші («Готово») він ставить ДО фокуса: у `focusin` WebKit iOS 18–26 його вже не читає. У Telegram Web
     (iframe) прокрутку лишає браузеру — про клавіатуру там не скаже ніхто. Сама клавіша: Enter з `isComposing` на iOS —
     вибір варіанта в японській клавіатурі, а на Android — «✓» на недописаному слові, і вона мусить закрити клавіатуру.
  4. **Поле показуємо самі, одразу зі звітом, за 240 мс, а до 300 — навіть якщо рушій не дав жодного кадру** (таймер
     `REVEAL_BY_MS`: телефон зайнятий саме тоді, коли виїжджає клавіатура). Через 400 мс Telegram перевіряє поле своєю
     міркою (від його верху до клавіатури ≥44px) і інакше прокручує весь вебвʼю нативно, ривком. Міряємо від ОБОЛОНКИ,
     а не від вебвʼю: посеред тієї прокрутки все «вище», показ зупинявся зарано, і поле лишалось під клавіатурою 3–6 с.
     Новий показ спиняє попередній — інакше той доїжджав до поля, в якому людини вже немає.
  5. **Запас під вмістом екран задає змінною `--body-pb`**, не власним `padding-bottom`: екрани з «створити»
     губили в ньому клавіатуру, і пошук на малому екрані лишався під нею.
  6. **Колір під клавіатурою — `--bg-kb`**: колір екрана на її лінії (фон Telegram видно під заокругленими
     кутами й крізь саму клавіатуру). Чорний власник забракував як плиту, `--bg-end` — як світлі кути. Стоїть від
     ФОКУСА поля, а не від звіту: Android стискає вебвʼю раніше, ніж приїде клавіатура, і мить видно голий фон.
     Новий `.bg-*` = новий `--bg-kb`; гард звіряє його з намальованим.
  7. **SDK Telegram — через `onTelegram()`**, ніколи `window.Telegram` в ефекті з `[]`: скрипт із telegram.org
     буває пізнішим за застосунок, і весь сеанс лишався без висоти, клавіатури й «Назад».
  8. **Теги <head> — лише `metadata`/`viewport` серверного `app/layout.tsx`** (усе живе — в `AppFrame`), не
     розміткою: та двоїлась із тегами, які Next дописує сам, діяв другий viewport, і щипок двома пальцями збільшував
     застосунок. На iPhone під масштабом меншають і `innerWidth`/`innerHeight`: посеред набору губилась повна висота.
     Масштаб лишено на `/v` і правових сторінках (`lib/publicViewport.ts`): їх відкривають у браузері. `interactive-widget`
     заборонений — iOS 27 його вже читає й відняв би клавіатуру вдруге. Гард — `head-tags.spec.ts`.
  9. Поле, що міряє власну висоту (`AutoTextarea`), повертає `scrollTop` сторінки: внизу форми екран стрибав на
     120px від кожної літери.

  **Як це перевіряти — три рівні, і жоден не заміняє іншого.** Модель: `viewport-model.test.ts` програє стрічки
  подій. Застосунок: `keyboard-ios`, `keyboard-devices`, `keyboard-fields` (КОЖНЕ поле кожного екрана) — Chromium із
  тією самою стрічкою (`helpers/keyboardSim.ts`). Рушій: `tests/ios` — справжній WebKit у симуляторах iPhone (iOS 18 /
  26 / 27, `ios-keyboard.yml`), `tests/android` — справжній WebView в емуляторі (`android-keyboard.yml`); журнал і відео
  — з логу завдання (`tests/keyboard/fetch.py` → `analyze.py`). Нативного зсуву вебвʼю, каретки UIKit і того, ЩО
  рушій встиг намалювати, у Chromium НЕМАЄ — «зелені e2e» про них не кажуть нічого; зміна `viewport*.ts` запускає
  обидві установки сама, і їхній розбір читається до мержу — цифри РАЗОМ із кадрами: «зсув» за моделлю прокрутки
  двічі брехав. На швидкому раннері дефектів зайнятого телефона не видно, для них режим `testEdit:busy` (сторінка
  завмирає на 0.7 с одразу після звіту). Те, що трапляється ПОСЕРЕД набору, — окремі сценарії: `testPinch` (щипок),
  `testDates` (календар), `testAway` (вийшов із Telegram і повернувся), `testSubmit` (дія без сховання клавіатури),
  `testRotate`; на Android — `aside`. Як мінялась висота — `analyze.py --heights`. **Стан, якого на пристрої не буває (вікно й
  `visualViewport` міняються разом; клавіатура без поля у фокусі), у тесті заборонений** — саме такі тести були зелені
  на чорній плиті. **Тестова пастка:** Chromium знімає фокус на mousedown сам — «тап повз поле» бити голим
  `dispatchEvent('click')`.
  **Клієнт — з офіційного коду** (Telegram-iOS `WebAppController.swift`/`WebAppWebView.swift`; `core.telegram.org` з
  пісочниці закритий): звіт про висоту йде одразу й зі `stable = true`, вебвʼю стискається через 0.4 с (на закритті й
  зміні клавіатури — одразу); панелі «Готово» немає за задумом; `hideKeyboard()` (Bot API 9.1) = нативне
  `endEditing`. Android: вебвʼю стискається одразу, звіт — слідом; «Назад» ховає клавіатуру, фокус лишається.
- **НІКОЛИ `type="number"`.** Контрольований number-інпут повертає `''` на проміжному стані (друга крапка/кома) — «введене зникає»; скрол міняє значення. Правильно: `type="text"` + `inputMode="decimal|numeric"` + `sanitizeDecimal`/`sanitizeInt` з utils в onChange. Санітайзер розпізнає вставлені розрядні роздільники («1,200,000» → 1200000, НЕ 1.2).
- **`:hover` тільки під `@media (hover: hover)`** — інакше на iOS перший тап «залипає» (FAB лишається збільшеним, рядки підсвіченими). `:active` — поза media, це тач-фідбек.
- **Каретка під backdrop-filter** малюється зі зміщенням (WebKit-баг) — глобальне правило дає текстовим інпутам `translateZ(0)` (окремий шар). НЕ поширювати на date/select: у них немає каретки, а стекінг-контекст може клiпати нативні поповери.
> ### ⚠️ `Modal.tsx` ВИДАЛЕНИЙ — його клавіатурна евристика ІСТОРІЯ, а не інструкція
>
> **`src/components/ui/Modal.tsx` ВИДАЛЕНИЙ** (фаза 5 переробки модалок,
> серпень 2026). Усі 13 його сайтів переїхали: без полів — на `ActionSheet`,
> з полями — на повноекранні маршрути, де клавіатуру тримає ОДНА глобальна
> `--keyboard-h` (`lib/viewport.ts`).
>
> Тому все, що стосувалось `kbFallback`, `KB_PROBE_MS`/`KB_CONFIRM_MS`,
> `layoutCompressed()`, ПОДВІЙНОГО ЛІФТА і клавіатурної корекції
> `.modal-actions`, — **опис того, як це було, і чому переробка знадобилась**.
> Ці інваріанти не можуть настати: коду, що їх породжував, більше немає, а
> шість гардів на них видалені разом із ним (розгорнутий запис — у шапці
> `modals.spec.ts`). **Повний текст тих правил винесено в
> `docs/history/modal-era-keyboard.md`** — тут його немає навмисно: правило про
> видалений код, прочитане як інструкція, веде в оману.
>
> **Що з цього лишається чинним і для `ActionSheet`:** гард «не закривай, поки
> летить дія» в `requestClose` за `busyRef`; фокус-пастка Tab/Shift+Tab і
> повернення фокуса на опенер; свайп із підлогою швидкості; `sheetStack` для
> Escape; правило «клікабельний елемент шита — `<button>`, не `<div>`»;
> «неактивність показує КОЛІР, а не `opacity`».
>
> **І одне правило, яке коштувало трьох входжень:** ефект, що чекає на DOM,
> мусить залежати від УСЬОГО стану, який цей DOM створює. У `Modal.tsx` це був
> `mounted` (портал), у фазі 1 — втрачений `moving` на повторному відкритті, у
> фазі 5 — `rendered` у фокус-ефекті `ActionSheet` (фокус не заходив у ЖОДЕН
> шит від фази 1, бо вузол зʼявляється наступним рендером після `open`).

- **Кільце фокуса на ПОЛІ живе під `@media (pointer: fine)`, і це не смак.**
  `:focus-visible` НЕ означає «лише з клавіатури»: за специфікацією елемент, що
  очікує введення тексту, матчить його ЗАВЖДИ, хоч би як його сфокусували, і
  WebKit це реалізує. Тобто кожен тап по полю в Telegram малював синю рамку —
  скріншот власника (серпень 2026). Коментар у CSS при цьому стверджував
  протилежне («тач кільця не отримує»), тож помилка була не в правилі, а в
  ПЕРЕКОНАННІ, на якому воно стояло. Для КНОПОК і рядків шитів твердження
  правдиве, тому їхні правила лишаються безумовними — і саме їх міряє
  `modal-a11y` («фокус із клавіатури ВИДНО»). Ціна, названа свідомо: на
  планшеті з апаратною клавіатурою (`pointer: coarse`) кільця на полі не буде.
  Гард: `inputs.spec.ts` → «тап по полю НЕ малює кільце фокуса».
- **У шитах НЕМА `autoFocus` — узагалі, і тап-ініційований теж.** Рішення
  власника («не фокусувати автоматично взагалі»), і причина не в стилі, а в
  тому, ЩО САМЕ робить тап по «+ Нова папка» / «Перейменувати»: він МОНТУЄ
  поле, тобто міняє висоту шита — а фокус у той самий кадр додає пробу
  `kbFallback` (350+200мс), `padding-bottom .25s` оверлея і `max-height .25s`
  шита, усе поверх 48px-блюру. Саме це власник описав як «відразу клавіатура
  перекриває або піджимає». Клавіатуру підіймає ТАП КОРИСТУВАЧА по полю, ціною
  одного зайвого дотику. Перший підхід лишив тап-ініційовані фокуси як «пряму
  відповідь на дію» — і саме через це дефект прожив ще раунд. Екранні
  `ref={focusOnMount}` (`CreateDatabaseScreen`, `PropertyFormScreen`) — інший випадок і
  НЕ чіпаються: там немає ні слайд-анімації шита, ні клавіатурної корекції
  оверлея. Гард: `design-tokens.test.ts` → «клавіатура в модалках».
- **Плаваюча кнопка НАД формою завжди воює з полями.** `.mbtn` без `mbtn-flow`
  накривала поля на 7–27px, і жоден зазор цього не лікує остаточно. Тому
  первинна дія форм (створення бази, форма обʼєкта) свідомо IN-FLOW —
  `mbtn-flow` існує саме для цього. `field-obstruction.spec.ts` — гард; якщо він
  почав падати після дизайн-зміни, це не «прикрутити допуск», а сигнал, що
  кнопка знову накриває введення.
- **Гард «не закривай, поки летить запит» живе В `Modal.tsx`, і НІКОЛИ у
  викликача.** Три екрани робили `onClose={() => !creating && setShow(false)}` —
  і це було ГІРШЕ за відсутність гарда. Закриття двофазне: `requestClose` вішає
  клас `closing` (шит зʼїжджає за екран, оверлей стає `pointer-events:none`), і
  лише ПОТІМ `finishClose` виставляє `firedRef=true` і кличе `onClose`. Якщо той
  відмовляється закривати, шит лишається змонтованим, але невидимим і мертвим, а
  `firedRef` назавжди блокує будь-яке наступне закриття — модалку неможливо ні
  закрити, ні відкрити знову до перемонтування екрана. Досягалось звичайним
  тапом по бекдропу, поки на LTE летів запит. Гард тепер один, у `requestClose`,
  за `busyRef`. Гард на це — `modal-a11y.spec.ts` («тап по бекдропу під час
  запиту…»), і він свідомо ганяє запит, що ПАДАЄ: при успіху шит розмонтує
  `setState` викликача, тобто застрягання не проявиться.
- **`busy` у `Modal.tsx` мусить мати дзеркало в ref.** Ефект Escape має
  `[]`-залежності, тож захоплює `requestClose` із ПЕРШОГО рендера, де `busy` ще
  `false` — Escape обходив би гард закриття. Той самий ref робить re-entry гард
  синхронним (стан оновлюється асинхронно, тож два швидкі тапи проскакували
  обидва). Правило ширше: будь-який гард, який читають ефекти з `[]`, живе в ref.
- **Ефект, що чекає на DOM, не може мати `[]`-залежності — потрібен `mounted`.**
  Портал існує лише в браузері (статичний експорт пререндерить на Node), тож при
  `[]` ефект біжить на першому коміті, коли компонент повернув `null` і
  `modalRef` порожній, і більше не повторюється. Так фокус НЕ переходив у діалог
  НІКОЛИ: він лишався на кнопці-опенері, і читалка озвучувала екран ПІД шитом.
  Жоден із 202 тестів цього не бачив, бо Tab ніхто не натискав.
- **Клікабельний елемент шита — `<button>`, не `<div>`.** Фокус-пастка
  (`Modal.tsx`) шукає саме фокусовані вузли, тож із `<div>` Tab у меню бази
  циклився між «Скасувати» і нічим, а рядки меню були недосяжні і з клавіатури, і
  для читалки. Виправлено класом: `.sheet-row` (меню бази, пікери, керування
  шарингом), усі перемикачі, `.logout`, `.del-acc` — усі
  зі скиданням UA-стилів кнопки в CSS. Друга хвиля (12/2026): тип і колір у формі бази
  (`.type-card`, `.color-c` — `role="radio"` у `radiogroup`; без них базу з компʼютера без миші
  не створити, бо «Створити» чекає на тип), фільтр статусу `.seg-b` на екранах бази власника й
  ріелтора, картка підбірки (`role="button"` + клавіші — усередині вже є кнопка «Поділитись»). Гард: `modal-a11y.spec.ts` («рядки шита
  досяжні з клавіатури»).
- **Клікабельний НЕ-`<button>` — `role` + `tabIndex={0}` + `onActivateKey()` (`lib/pressable.ts`), і
  «рука»/натиск лише на тому, що справді дія.** Третя хвиля (12/2026): рядок бази, картка обʼєкта,
  картки ролі на ПЕРШОМУ екрані, формати експорту, вкладки й рядки сповіщень були `<div onClick>` —
  з компʼютера без миші не вибиралась роль і не відкривалась база. Водночас статичні `.row`/`.obj-card`
  (превʼю підбірки, бази) мали «руку» й анімацію натиску від класу. CSS тепер дає їх лише
  `:is(button,a,[role])`. Гард — `keyboard-reach.spec.ts` (обхід усіх кроків, ознака — `cursor:pointer`
  у рендері); фальсифіковано на старому коді.
- **«У процесі» — це `disabled`, а не зняття обробника.**
  `onClick={busy ? undefined : …}` лишає `cursor:pointer` і `:active`: рядок
  підсвічується під пальцем і не робить НІЧОГО. Неактивність показує КОЛІР
  (`--t4`), не `opacity` — над темним шитом прозорість зʼїдає елемент.
- **«Скасувати» — через `actions`, а не власна кнопка в тілі шита.** З `actions`
  приходить sticky-позиція, safe-area (інакше кнопка лягає під home-індикатор) і,
  головне, клавіатурна корекція: `clearStickyActions` виходить ОДРАЗУ, якщо
  `.modal-actions` у шиті немає взагалі — тобто саме input-модалки без `actions`
  (пікери, «Папки») не отримували її зовсім. Заливку первинної кнопки дає
  `btn-glass`, який додає лише шлях `actions`; кнопці, що свідомо лишається в
  потоці, клас треба брати з `modalBtnClass()`, а не переписувати руками.
- **Свайп закриття має міряти ШВИДКІСТЬ, і замір потребує підлоги по часу.**
  Поріг лише по відстані (96px) на короткому шиті — це майже вся його висота, тож
  рішучий флік читався як «жест не працює». Але ділити на `dt=1мс` не можна: один
  кадр, що прийшов упритул до попереднього, дає 25px/1мс і закриває ПОВІЛЬНИЙ
  жест. Звідси `V_MIN_DT_MS = 8` (кадр швидше за 8мс — це вже понад 120Гц, тобто
  шум). **Тестова пастка тієї ж природи:** синтетичні `touchmove` без затримок між
  ними описують не «повільний рух», а миттєвий стрибок — хелпер `drag()` у
  `modal-a11y` тому РОЗНОСИТЬ кадри в часі (`stepMs`), а флік — це той самий
  хелпер із 16мс. Наступали: гард «повільний рух не закриває» падав саме через це.
- **Інлайновий `transition`, виставлений на час snap-back, треба знімати
  БЕЗУМОВНО, а не лише на `transitionend`.** У найчастішому випадку — тап по
  хедеру без руху — transform не змінюється, тож `transitionend` не приходить
  НІКОЛИ, і мертвий `transition: transform .24s` лишається на шиті назавжди,
  перебиваючи анімацію закриття. Заміряно зондом: `+500ms` без таймера прибирання
  все ще `"transform .24s var(--ease-out)"`. **Гард на це легко зробити хибно
  проходячим:** `drag(…, 0)` НЕ відтворює тап — у ньому є move-події і шлях інший,
  зі зламаним фіксом такий гард лишався зеленим. Тап — це touchstart + touchend
  БЕЗ touchmove.
- **`.modal` не має постійного `will-change`** — шит уже сам собі backdrop root
  через `backdrop-filter`, тож шар нічого не пришвидшує, зате тримається назавжди
  (два вкладені шити — два шари з блюром 48px). Та сама причина, що для
  `.nav-wrap`.
- **Вкладений оверлей не затемнює вдруге, і це вирішено СЕЛЕКТОРОМ, не станом.**
  Два оверлеї по `rgba(0,0,0,.6)`+`blur(4px)` давали ≈0.84 і подвійний блюр,
  розмиваючи й сам шит під підтвердженням. Обидва — портали в `<body>`, тобто
  сусіди, тож `.modal-overlay ~ .modal-overlay` матчить лише той, під яким уже є
  інший, і сам себе скасовує, коли нижній зникає. Реактивного стану для цього не
  треба (і `modalStack` для нього не годиться — це не стан React).
- **Локальний Escape у полі всередині шита потребує `stopPropagation()`.** Modal
  слухає Escape на window; без цього Escape, яким скасовують правку назви, зносив
  УСЮ модалку. **Гард на це легко зробити вакуумним:** шит живе в DOM ще ~320мс
  із класом `closing`, тож `toHaveCount(1)` збігається на першому полінгу ПОСЕРЕД
  виходу і проходить навіть зі зламаним фіксом. Треба пауза > 320мс, потім
  перевірка `.modal.closing → 0`. Наступали — гард спершу «пройшов» обидва боки.
- **PropertyFormScreen — три режими**: create / edit (`propertyId`) / duplicate (`duplicateId` — префіл усього крім орендаря/дат/фото, ім'я через `nextCopyName`). Create-режим: чернетка автозберігається в localStorage (600мс debounce, ключ per user+db), відновлюється з тостом «Очистити»; bulk-режим (`count` > 1) — редаговані рядки (ім'я + площі, фолбек на спільні поля), збереження ОДНИМ insert-ом з послідовним `sort_order`, `bulkCreateNames` пропускає зайняті імена (для цього create-режим ТЕЖ вантажить список).
- **Валюта — ВЛАСНИКА БАЗИ, не глядача**: `useOwnerCurrency(dbId, ownerId)` (або `OwnerMoney` у
  списках різних власників) → `currencySymbol(cur)` / `formatPrice(x, cur)`; ніколи literal `$`.
  `user.currency` глядача давав хибні гроші: рієлтор бачив «₴2 160» замість «$2 160», а редактор
  команди ВВОДИВ ставку під своїм символом у базу, що рахує в іншій валюті. Валюту чужої бази дає
  сервер (080, `get_db_currency`); гард `owner-currency.test.ts` перелічує, де валюта глядача законна.

---

## Двомовність (uk / en)

**КЛЮЧЕМ СЛОВНИКА Є САМ УКРАЇНСЬКИЙ РЯДОК**, і це рішення, а не спрощення.
`tr('Мої бази')` у режимі `uk` повертає ключ БЕЗ жодної обробки — тобто
український рендер незмінний ЗА ПОБУДОВОЮ. Саме це робить наявні 748 тестів
(393 e2e + 355 unit, які асертять український текст) гардом УСІЄЇ міграції:
якщо кодмод десь помилився, рендер зсунеться і вони впадуть. Із семантичними
ключами (`profile.language`) така помилка була б невидима.

Ціна названа чесно: ключі довгі, а зміна українського тексту вимагає правки
І виклику, І словника. Осиротілий ключ означає рівно те, що правку зробили в
одному місці з двох — це й ловить `tests/unit/i18n.test.ts`.

| що | де |
|---|---|
| рушій (`tr`, `plural`, `locale`, `loadLang`) | `src/lib/i18n.ts` |
| переклад речення З РОЗМІТКОЮ всередині | `src/lib/tx.tsx` |
| словник (ГЕНЕРОВАНИЙ, руками не правити) | `src/lib/dict-en.ts` |
| екстрактор + генератор (одноразові кодмоди міграції прибрано) | `scripts/i18n/` |

**Словник вантажиться ДИНАМІЧНО** і лише для англійської — те саме правило,
за яким `xlsx` і `jsPDF` не лежать на критичному шляху. Мова стає активною
ЛИШЕ після того, як словник приїхав: інакше перший кадр малює українською, а
другий англійською, і блимання гірше за паузу в кілька мілісекунд.

**Функція зветься `tr`, а не `t`** — у коді вже є ДВАДЦЯТЬ локальних `t`
(ручки `setTimeout`, параметри колбеків). Половину такого затінення ловить
компілятор, половину — ні: параметр колбека може виявитись функцією від
рядка, і виклик тихо піде не туди.

### Що перекладати НЕ МОЖНА (це дані, а не інтерфейс)

Правило в екстракторі загальне, а не поіменне: **рядок, який ПОРІВНЮЮТЬ, —
це дані**. `.includes()`, `===`, `case`, індексація мапи рядком. Уже закрило
два реальні місця:
- `parseRentType` розбирає комірку ЧУЖОГО CSV — переклад означав би, що
  застосунок перестає розуміти власний експорт;
- `GuestDatabaseScreen` класифікував помилку за ПІДРЯДКОМ власного
  повідомлення, яке саме йшло через `tr()` — тож англійською мертвий лінк
  показував «перевірте підключення» з повтором, що не вдасться ніколи (знайдено
  ревʼю грудня 2026; цей рядок довго стверджував, що місце вже закрите). Тепер
  у стані лежить ВИД помилки (`'link' | 'load'`), а текст — лише для показу.
  Правило: гілку вибирають за кодом/видом, ніколи за перекладеним текстом.

Плюс `STATUS_ALIAS`/`aliases` в імпорті та CSS усередині `<style>`.

### Мова СТАРТУ: пристрій, потім профіль — і на ВХОДІ вирішує профіль

`storedLang()` читає лише `ps_lang`, тобто вибір на ЦЬОМУ пристрої. Цього не
досить, і причина в тому, що edge-функція пише
`language_code: tgUser.language_code ?? 'uk'` — англомовний користувач має
`'en'` у базі З ПЕРШОГО ВХОДУ, ще нічого не перемикавши. Доти це поле не читав
НІХТО, тож новий пристрій, почищений вебвʼю або перший запуск давали
УКРАЇНСЬКИЙ інтерфейс людині, чий профіль каже англійську.

**Гірша половина — перемикач цього не лікував.** `handleLangChange` виходив
одразу на `(user?.language_code ?? 'uk') === lang`: профіль каже `'en'`,
сегмент «Eng» уже підсвічений, тап не робить НІЧОГО. Вийти з пастки можна було
лише перекликом на українську й назад. Тому умова тепер звіряється і з
ДІЙСНОЮ мовою екрана (`getLang()`) — контрол, що лікує стан, не сміє
відмовляти саме в тому стані, заради якого існує.

| джерело | коли |
|---|---|
| `ps_lang` | явний вибір на цьому пристрої — головний |
| `users.language_code` з кешу профілю | коли `ps_lang` немає (`startupLang()` у сплеші) |
| відповідь логіну | на ВХОДІ перемагає завжди |

**«На вході вирішує профіль АКАУНТА» — це рішення, а не наслідок.** Вхід під
іншим акаунтом інакше лишав би мову попереднього користувача. Наявний код це
вже припускав: відкат у `handleLangChange` синхронізує пристрій і сервер саме
тому, що «наступний вхід сам собою поверне мову назад» — доти припущення було
хибним, бо за сервером не йшов ніхто. Гард: `language.spec.ts` → «на ВХОДІ
вирішує профіль акаунта».

**Читається СИНХРОННО і ДО першого кадру**, тим самим шляхом, яким сплеш уже
читає роль. Інакше перший кадр український, другий англійський — блимання
гірше за паузу в кілька мілісекунд.

**Пастка фікстур, яка ховала це роками:** харнес віддає користувача і як
ВІДПОВІДЬ ЛОГІНУ, і як рядок таблиці `users`. Поки за `language_code` не йшов
ніхто, розбіжність між цими двома джерелами була невидима — і `language.spec`
тихо тримав `'uk'` у логіні при `'en'` у таблиці. Фікстура мусить бути
узгоджена, інакше тест перевіряє стан, якого не буває.

### Воркфлоу англійською перевіряється ФУНКЦІОНАЛЬНО, а не оглядом

`english-workflow.spec.ts` — 10 кроків від входу до видалення акаунта. Питання
не «як виглядає», а «чи ПРАЦЮЄ»: клас дефектів, який видно лише так — рядок,
що бере участь у ПОРІВНЯННІ, перекладений, гілка мовчки йде не туди, а екран
виглядає бездоганно. Тому кроки перевіряють, що службові значення НЕ
перекладаються (`type: 'business_center'`, `status: 'occupied'`), і що слово
підтвердження видалення акаунта збігається з тим, що перевіряє код: показане
`DELETE` вмикає кнопку, українське `ВИДАЛИТИ` — ні.

**Дві пастки цього спека, обидві наступані:**
1. Крок платежів проходив на ПОРОЖНЬОМУ екрані — без розкладу
   (`rent_payments`) календар порожній за побудовою, а сирої ставки там немає,
   тож перевірка «немає $18» збігалась ні на чому. Ловить антивакуум «місячна
   сума на екрані Є».
2. Той самий крок був НЕСТАБІЛЬНИЙ (2 проходи з 5), доки не заморозили час —
   хук бере день місяця з розкладу, тож дата прогону вирішує, в яку секцію
   впаде платіж. Це правило вже записане вище для `useUpcomingPayments`;
   воно стосується КОЖНОГО платіжного гарда.

### Мова визначає не лише СЛОВА, а й ПРАВИЛА

Три місця, де словника принципово не досить, і кожне — знайдений дефект:

1. **Плюрали.** Українська для 21 бере форму ОДНИНИ, тож переклад тієї форми
   дав би «21 unit». `pluralUk` має окрему англійську гілку.
2. **Локаль дат і чисел.** Захардкоджена `'uk-UA'` у шести файлах лишала б
   англомовному користувачу українські назви місяців і нерозривний пробіл у
   тисячах — мова перемкнулась би наполовину.
3. **Формат дати в експорті.** Англійська `en-US` дає `mm/dd/yyyy`, а
   `parseDate` знає лише `dd.mm.yyyy` та ISO — обидва рядки договору при
   зворотному імпорті стали б `null`. Слеш-формат додавати НЕ можна:
   `03/04/2026` неможливо розрізнити за самим рядком. Англійська гілка
   `formatLeaseDate` віддає ISO.

### Круговий рейс експорт→імпорт мусить працювати В ОБОХ мовах

**Гард — `tests/unit/import-roundtrip.test.ts`:** заголовки, які пише `tableColumns`
обома мовами, мусять зіставлятись `autoMap` кожен зі своїм полем (обчислені — ні з
чим), а статуси, база розрахунку й послуги — читатись назад. Перед ним контракт
тримав лише СПИСОК заголовків, і ніхто не помітив, що словник перейшов з
«billable» на «rentable», а аліаси лишились старі: розрахункова площа з англійського
файлу пропадала. Колонку послуг імпорт ігнорував зовсім (`utilities: null`). Змінив
заголовок чи підпис значення — тест скаже, який аліас додати.

Заміряно на коді: у en-режимі експорт пише «For sale» і «usable», а імпорт
знав лише українські форми плюс службові значення (`'for_sale'`, `'total'`),
яких у файлі не буває — там ПІДПИСИ. Наслідок був би тихий і грошовий:
`?? 'free'` перетворював би кожен обʼєкт на продаж у вільний, а `?? 'total'`
змушував ставку $/м² множитись на розрахункову площу (та сама помилка, що вже
коштувала $2 160 замість $1 800). Тому `STATUS_ALIAS`, `BASIS_ALIAS`,
`parseRentType` і `FIELDS[].aliases` несуть англійські підписи теж.

### Розірване речення — ОДИН ключ, а не кілька

React ріже текст із розміткою всередині на кілька вузлів, і наївний переклад
узяв би кожен уламок окремо: «Ми», «не», «продаємо ваші дані…». Українською
порядок слів це переживає, англійською — ні. Ключем мусить бути ЦІЛЕ речення,
а місця розмітки — дірками `{0}`, які вплітає `tx()`. Таких місць було
одинадцять; гард на дірки — в `i18n.test.ts`.

## Utils quick reference (src/lib/)

| Хелпер | Правило використання |
|---|---|
| `rentUnitLabel(type)` | суфікс для СИРОЇ ставки (`/м²`, `/добу`, `/міс`) — тільки поряд із rent_rate |
| `computedRentUnit(type)` | суфікс для ПОРАХОВАНОЇ суми — `/добу` лише per_day, інакше `/міс`. Плутанина з попереднім давала «$1 800/м²» на місячному тоталі |
| `pluralUk(n, one, few, many)` / `objectsWord(n)` | українські плюрали (11–14 → many); ніяких інлайн-тернарів |
| `sanitizeDecimal` / `sanitizeInt` | єдиний шлях для числових інпутів (див. Form rules) |
| `currencySymbol(cur)` | ₴/€/$ для лейблів; `formatPrice` делегує сюди |
| `nextCopyName` / `bulkCreateNames` | інкремент хвостового числа зі збереженням нулів, пропуск зайнятих |
| `snapshot.ts` (`readSnapshot`/`writeSnapshot`) | SWR-кеш списків: малюємо з localStorage миттєво, оновлюємо тихо; ключі per-user, TTL 24h. Скелетон — лише коли реально нічого малювати |
| `image.ts` (`compressImage`) | стиснення фото до ≤1920px JPEG перед аплоудом; **fail-open** — будь-який збій повертає оригінал |
| `updateProperty(id, payload, { optimistic, silent })` | optimistic-мутації з відкатом; патерн undo-тоста: `showToast({ actionLabel: 'Скасувати', onAction })` |
| `useOwnerCurrency(dbId, ownerId, known?)` / `OwnerMoney` | валюта ВЛАСНИКА бази для будь-якої суми цієї бази. Своя база — без запиту; чужа — `get_db_currency` (080) з кешем і спільним запитом у польоті; без 080 — валюта глядача, як до фікса |
| `formatPrice(amount, cur)` | ЄДИНИЙ грошовий форматер, тож він невибухаючий: нескінченне/NaN → «—». `undefined.toLocaleString` кидав і забирав екран у ErrorBoundary, NaN друкував «$NaN» просто в картку. Гарди на місцях виклику лишаються — це остання сітка, не дозвіл передавати сюди що завгодно |
| `calcRent` / `monthlyRent` | невідома ставка = НУЛЬ, не NaN. Сирий NaN їхав у компаратор сортування «за орендою» (будь-яке порівняння з NaN дає false → довільний порядок) і в агрегати: один паркінг без добової ставки робив NaN **увесь** дохід дашборда. У `monthlyRent` гілка `per_day` не йде через `calcRent`, тож гард потрібен в обох |
| `matchesQuery(q, ...fields)` | ЄДИНИЙ шлях для пошуку в списках. Токени по пробілах, кожен мусить зустрітись у будь-якому полі — тож «офіс мале» знаходить «Офіс 10 поверху ( мале крило )», де точного підрядка немає. Порожній запит пропускає все. НЕ писати `name.toLowerCase().includes(q)`: одне поле + точний підрядок і був баг «пошук не підтягує нічого» |
| `searchPattern(q)` | найдовший токен для серверного `ilike` (звужує вибірку), повний збіг доганяє `matchesQuery` на клієнті. Вирізає `,()*` — інакше назва з дужками ламає синтаксис `or=(...)` PostgREST |

---

## Native Telegram chrome

- Хедер/фон/нижній бар — ЗАВЖДИ `#06050e` (верх усіх `.bg-*` градієнтів), незалежно від теми Telegram (застосунок темний; світла тема давала білі смуги). Ставиться в `components/AppFrame.tsx`.
- **Нижньої смуги Telegram (`MainButton`/`SecondaryButton`) в застосунку НЕМА —
  прибрана за рішенням власника (нижній тулбар не подобався), `useMainButton`
  видалений. Не повертай її «бо так у гайдлайнах»: первинна дія — наша пігулка
  `.mbtn`. `native-client-sweep`/`native-confirm` тримають це інваріантом —
  смуга мусить лишатись невидимою НАВІТЬ коли клієнт її пропонує.**
- Всі виклики нових API Telegram (`setBottomBarColor`, `setParams`) — через `?.`
  (старі клієнти і тест-стаби).
- **Завантаження файлу — лише `downloadViaTelegram()` (`lib/telegram.ts`).** Галерея вмикала `downloadFile` з
  7.10, а метод є лише з Bot API 8.0 — на 7.10–7.x кнопка мовчала. Вирішує НАЯВНІСТЬ методу і версія 8.0;
  відмову доганяє `openLink`. Гард — `download-telegram.test.ts`.
- **Портал поверх екрана бере врізи з `--safe-*`, не з `env()`** — `FilePreviewModal` стояв на голому `env()`, і
  в Telegram iOS «Закрити» лягало під його контроли.
- **Незворотні дії підтверджує `confirmAction()` з `lib/confirm.ts`, а не власна модалка.** Нативний `showPopup` несе авторитет платформи (видно, що питає Telegram, а не скрипт у webview); фолбек — `ConfirmHost` в `AppFrame.tsx` з ТИМ САМИМ текстом, тож формулювання не розходяться між платформами. Повертає `Promise<boolean>`; патерн виклику — `const ok = await confirmAction({...}); if (!ok || offlineGuard()) return`. **Порядок важливий:** гард офлайну ПІСЛЯ підтвердження, інакше користувач бачить тост про офлайн, ще нічого не підтвердивши. Свайп-закриття попапа віддає `null` → трактується як відмова. НЕ для підтверджень із введенням: нативний попап має лише кнопки, тож видалення акаунта (набір слова «ВИДАЛИТИ») свідомо лишається на власній модалці.
- **Тема: застосунок ТЕМНИЙ, і це рішення, а не недогляд.** `themeParams` свідомо
  не застосовуються (світла тема давала білі смуги під нативним хромом, а вся
  мова інтерфейсу — темне скло). `data-tg-theme` на `<html>` ставиться лише як
  діагностичний слід «яку тему повідомив клієнт»; **жоден CSS його не читає і не
  має читати** — скоупнутий світлий блок уже колись перефарбовував текст у чорний
  (див. Audit playbook §2).
- **`color-scheme: dark` у `:root` — те, ЧИМ ми про це кажемо ПЛАТФОРМІ.**
  Рішення «застосунок темний» жило лише в наших кольорах, а системі ми його не
  повідомляли — і вона малювала **світлу клавіатуру** поверх темного скла:
  яскрава плита з різким швом по краю замість напівпрозорого шару, крізь який
  видно фон. Скріншот власника (серпень 2026) — саме про це. Заодно темними
  стають нативні поповери (`date`, `select`), які інакше білі.
  **Чого це НЕ дає:** прозорості «як у App Store». Там контент лежить ПІД
  клавіатурою і просвічує крізь неї; у нас Telegram стискає webview, тож під
  клавіатурою нашого контенту фізично немає — блюриться те, що малює сам
  Telegram. `color-scheme` прибирає світло-темний шов, а не цю різницю.
  Гард: `inputs.spec.ts` → «тап по полю НЕ малює кільце…» (перевіряє і схему).
- **Safe area: `max(env(), --tg-safe-*)`, ніколи тільки `env()`.** У webview
  Telegram на iOS `env(safe-area-inset-*)` наповнюється лише з чинним
  `viewport-fit=cover` (доти наш тег не діяв, і тут стояло «не наповнюється
  зовсім»), а власних контролів Telegram не враховує взагалі. Тому беремо і
  `safeAreaInset` (виріз пристрою), і `contentSafeAreaInset` (Bot API 8.0).
  `telegramSafeArea()` у `lib/telegram.ts` **складає обидва** — вони про різне, і
  обійти треба кожен; `page.tsx` пише результат у `--tg-safe-top/bottom` і
  перечитує на `safeAreaChanged` / `contentSafeAreaChanged` / `fullscreenChanged`
  / `viewportChanged`. Будь-який новий елемент хрому позиціонується від
  `var(--safe-bottom)`/`var(--safe-top)`, а не від нуля: на них уже висять таббар,
  `.fbtn`, `.batchbar`, тост, кнопки шита. Фолбек саме `0px`, не `0` — у `calc()`
  до довжини не можна додати безрозмірний нуль, декларація стала б невалідною.
  Тести: `safe-area.spec.ts` (Chromium дає env(), тож телеграмний шлях
  перевіряється лише через стаб `__tgSafeArea`).
  **Бокові `--safe-left/right` — для АЛЬБОМУ** (виріз камери збоку). Їх беруть
  лише елементи, що туляться до краю: кругла «створити» з підказкою, тост,
  таббар, шапка; вміст від 680px і так у центрованій колонці.
  **Поворот: ширина вікна — ознака, що звіт Telegram протух.** Клієнт не
  зобовʼязаний слати `viewportChanged` на поворот, і `viewportStableHeight`
  лишався портретним (оболонка 844 у вікні 390). `applyViewportHeight` бере
  висоту з вікна, поки ширина відрізняється від тієї, що була на останньому
  звіті; клавіатура ширини не міняє, тож пастку з урізаним `innerHeight` це не
  повертає. НЕ лікувати `min(--tg-vh, 100dvh)`: viewport-одиниці у вебвʼю
  Telegram на iOS протухають. З тієї ж причини в альбомі мобільна оболонка
  стоїть на САМОМУ `--tg-vh`, без портретного `max(…, 100svh)`: інакше протухлий
  svh лишає її портретною, і фікс у page.tsx не доходить до екрана. Chromium
  svh перераховує, тож перевіряти треба механізм (`--tg-vh` 300 → оболонка 300),
  а не «хром у вікні». Гард: `orientation.spec.ts`.
  **Галерея — `PhotoGalleryScreen` з інлайновими стилями.** Класи `.gallery-*`
  були мертві й видалені з globals.css (12/2026): перша правка врізів лягла
  саме на них і нічого не змінила.
- **Кожне поле вводу має `aria-label`.** Підпис у сусідньому `.fr-l`/`.fld-l`
  програмно НЕ звʼязаний, тож без aria-label читалка озвучувала поле
  плейсхолдером — ставка оренди читалась як «18», площа як «47». Плейсхолдер
  іменем не вважається. Guard: `a11y-labels.spec.ts` обходить екрани й модалки і
  падає на будь-якому полі, кнопці-іконці чи `<img>` без доступної назви.

---

### Персонаж «немає фото» — скляна сфера з LED-екраном (`SpaceOrb`)

`src/components/ui/SpaceOrb.tsx` замінив ізометричний будинок (`Building3D`
видалений). Референс власника — GIF: темна скляна сфера, всередині світиться
LED-екран, на ньому очі, що змінюють вираз, згори злітають дрібні частинки.

**Головне спостереження з покадрового розбору референсу, від якого залежить уся
реалізація: сітка «пікселів» СТОЇТЬ, а перелив кольору йде ПІД нею.** Тому
кольорові плями — окремі шари з `translate3d`, а сітка — статичний
`background-image` поверх них. Анімувати сам градієнт (`background-position`)
означало б перемальовувати екран щокадру; `translate3d` композитор робить
безкоштовно, а візуально це той самий ефект.

**Шари по глибині** (перспектива на СЦЕНІ, нахил на внутрішній обгортці —
якщо крутити той самий елемент, що несе перспективу, точка сходу їде з ним і
обʼєм зникає): ореол −60, тіло 0, екран +10, очі +14, пил +40.

**Тіло — БУЛЬБАШКА, а не темна куля** (пряма вимога власника). Три накладені
`radial-gradient`: відблиск згори-зліва, відбите холодне світло знизу і саме
тіло, чия непрозорість іде `.30 → .44 → .58` від центру до краю. Тобто
щільність РАДІАЛЬНА — той самий прийом, що й у первинної кнопки: у центрі
достатньо ґрунту, щоб екран читався, до країв видно фон. `backdrop-filter`
немає ніде: блюр на поверхні, що рухається щокадру, — рівно та патологія
WebKit, через яку його вимикають у шитах і акордеоні.

**Екран має радіальну маску** (`-webkit-mask-image`, суцільний до 52% і
прозорий до краю) — інакше прямокутник LED-панелі різав силует сфери видимим
кантом. Той самий урок, що з полиском на будинку: окремий прямокутник поверх
сцени вилазить за силует ЗА ПОБУДОВОЮ, і лікується це не розміром, а
обмеженням форми.

**Очі — три стани:** спокій (дві вертикальні смужки), блимання за ВИПАДКОВИМ
інтервалом 2.6–6.2 с (рівний ритм читається як індикатор, а не як живі очі) і
примружування на тап разом зі спалахом пилу. Погляд ведеться за пальцем через
ті самі `--nx`/`--ny`.

**Палітра за статусом — це РІЗНІ персонажі, а не перефарбована копія**
(`PALETTE` у компоненті): вільно — бірюза→фіолет із зеленим ореолом, зайнято —
бурштин→рожевий, продаж — синь→фіолет. Тон ореолу узгоджений з бейджем
`STATUS_COLORS` над самою ілюстрацією.

**Порожній герой НЕ має скриму.** `.obj-hero::after` (`transparent →
rgba(0,0,0,.55)`) існує рівно для того, щоб бейдж і назва читались ПОВЕРХ
ФОТО; без фото він лишав темну смугу внизу і рвав перехід у контент — саме це
власник побачив на пристрої. `.obj-hero.empty` знімає і скрим, і власний фон
із блюром, тож градієнт екрана йде крізь героя суцільно.

`will-change` вмикається лише поки палець на сцені (клас `orb-live`), а
`prefers-reduced-motion` читається В JS: CSS-блок не спиняє ні rAF, ні
інлайновий transform — та сама пастка, що вже описана в `Collapsible`.
`transition` на нахилі стоїть тільки для ПОВЕРНЕННЯ: поки палець веде, він
знімається, інакше сцена тягнеться із запізненням і жест читається як
«залипає».

**Гарди — `orb.spec.ts`** (усі falsification-проведені): сцена реально бачить
рух пальця (`--nx`/`--ny` міняються, очі зміщуються), тап дає спалах пилу і
два примружені ока, палітра `free` ≠ `occupied`, порожній герой без скриму й
без власного фону. **Пастка, вже наступана:** гард палітри спершу відкривав
два статуси на ОДНІЙ сторінці — `page.route` реєструється на сторінку, і
повторний `setupApp` мовчки лишає перші фікстури, тож другий статус не доїжджав
до екрана. Кожен статус тепер у власному контексті.

## Navigation patterns (appStore.ts)

| Action | Use case |
|---|---|
| `navigate(screen, params)` | Звичайний перехід вперед, додає поточний екран до history |
| `back()` | Повернутись назад; фільтрує `AUTH_SCREENS` з history |
| `navigateRoot(screen, params)` | Після deep link або auth — очищує весь стек history |
| `backThenReplace(screen, params)` | Після збереження форми — pop + set нового екрану в один крок, щоб уникнути дублювання у history |

`AUTH_SCREENS = ['splash', 'welcome', 'role-select', 'profile-setup']` — ніколи не повертатись на них через Back.

---

## Design system quick reference

> ### ЄДНІСТЬ СИСТЕМИ — ВИМОГА ВЛАСНИКА (12/2026), перевіряти на КОЖНІЙ зміні вигляду
>
> **Однакова РОЛЬ елемента = однаковий вигляд на ВСІХ екранах і в усіх станах.**
> Первинна дія, картка, рядок, чип, мітка, статус, шапка, іконка бази — скрізь
> одні й ті самі класи/компоненти (`.mbtn`, `.obj-card`+`ObjCardBody`,
> `StatusBadge`, `.bdg`, `.hdr-pill`, `GlassDbIcon`…). Змінив вигляд ролі в одному
> місці — змінюєш у ВСІХ місцях тим самим дифом (грепом по класу/компоненту),
> разом із перезйомкою бейслайнів. Своя розмітка «трохи інакше» для однієї ролі
> на одному екрані — дефект, навіть якщо сама по собі гарна.
>
> **Єдність — за роллю, а НЕ «все однакове».** Різні ролі мають різні числа
> свідомо: контрол — пігулка, поверхня — `--r-lg`, вкладений елемент —
> концентричний (`--rc-in`); статусні кольори несуть зміст. Один радіус чи один
> колір на все зробив би систему гіршою. Від екрана до екрана ролі не стрибають.
>
> **Варіант ролі — лише з ПРИЧИНОЮ, і причина сама стає правилом.** Приклад:
> дія-згода зелена (`mbtn success`), але на фіолетовому/рожевому фоні зелене скло
> оливкове — тож там синя, НА БУДЬ-ЯКОМУ такому екрані. Причину пиши тут.
>
> **Єдність тримає гард, а не памʼять.** Два порушення (синя CTA серед зелених,
> гострі кути серед круглих) знайшов власник очима, бо обхід не заходив у ці
> стани. Нове правило вигляду = перевірка в `design-system-runtime` по ВСІХ
> кроках `helpers/screens.ts` (уже є: один рецепт скла, шкала радіусів і шрифтів,
> один розмір первинної дії, заокруглені кути скла) + огляд кадрів
> `_state-audit` очима. Новий екран/режим/шит — спершу кроком в обхід.

**ДОВІДНИК РОЛЕЙ — `docs/design-system.md`:** фон кожного екрана, скло, радіуси,
картки, кнопки й тони, статуси, текст, сітка, відомі розбіжності. Перевірка
екрана = звірка з ним; змінив вигляд ролі — онови довідник тим самим дифом.

**Фон екрану:** `.bg-purple` (Мої бази, онбординг), `.bg-blue` (обʼєкти, екран і форма обʼєкта), `.bg-teal` (сповіщення, платежі, гість), `.bg-violet` (профіль, підбірки), `.bg-cyan` (рієлтор), `.bg-pink` (аналітика) — повна карта в довіднику

**Скло:** `.glass-s` (картки списків), `.glass` (модальне, акцентні блоки), `.glass-d` (FAB, важливі кнопки)
— `.glass` РАДІУСА НЕ МАЄ, його дає носій (поверхня — `--r-lg`); голий клас дав
гострі кути на екрані запрошення. Гард — `design-system-runtime` («заокруглені кути»).
**Тон первинної кнопки — дія-згода (створити, зберегти, прийняти) `mbtn success`;
але не на фіолетовому/рожевому екрані — там зелене скло стає оливковим, лишай синю.

**Типографіка:** `--fs-sub` (15px) — основний текст рядків; `--fs-cap1` (12px) — підписи; `--fs-cap2` (11px) — мітки uppercase; `--fs-foot` (13px) — допоміжний текст

**Відступи — шкала, а не числа:** `--g1` 4 · `--g1-5` 6 · `--g2` 8 · `--g2-5` 10 ·
`--g3` 12 · `--g4` 16 · `--g5` 20 · `--g6` 24 · `--g8` 32, плюс `--pad-card` 14
(внутрішнє поле БУДЬ-ЯКОЇ картки). Зовнішнє поле екрана — `--g3`; між секціями —
`--g4`. Значення, яке є у шкалі, пишеться ЛИШЕ токеном (гард `design-tokens.test.ts`
→ «сітка відступів»; інлайнових чисел зі шкали заморожено 12, і лише вниз).
Причина не естетична: поки «12» жило числом у сотнях місць, його правили поодинці,
і картки розповзлись на сім полів (8, 11, 12, 13, 14, 16, 20) — текст на одному
екрані стояв на 8–10 різних вертикальних лініях.

**Три лінії, на яких стоїть вміст екрана** (заміряно `_layout-audit`):
край екрана `--g3` (12) · лінія вмісту картки `--line-in` (12 + рамка .5 + 14 =
26.5) — на ній іконки рядків, а НАД ними іконка назви секції `.over` · лінія
підписів рядків (~46.5). Назва секції колись стояла на 12, тобто не на жодній з
ліній вмісту. Новий блок, що сидить у картці, бере `--pad-card`, а не своє число.

**Поле екрана 12px — і для блоків, народжених у шитах.** `.fld-row`, `.sheet-group`, `.fold-mng` жили в
модалках, де поле давав шит; на повноекранних маршрутах вони лягли в `.body` впритул до країв («майже виходять за
екран» — знімок власника). Тепер `.body > :is(.fld-row,.fold-mng,.sheet-group)` має `margin-inline:var(--g3)`.
Новий блок прямо в `.body` бере поле сам. Гард — `screen-gutter.spec.ts` (усі кроки обходу; скролери-чипи законно
виходять за край і відкидаються).

**Шапка — ОДНА висота на всіх екранах:** `--hdr-h` 52 + `--safe-top` (вміст 44 —
навігаційна смуга iOS, по 4 зверху й знизу). Було чотири (44 / 53 / 54 / 62):
`min-height:44px` включав падінги, тож висоту диктував ВМІСТ — заголовок,
«Назад», аватар чи кнопка дії 44×44, — і заголовок із початком вмісту
стрибали на 9–18px при кожному переході. Не повертати висоту «від вмісту».

**Іконки — одна бібліотека, одна база, одна шкала** (`src/components/Icons.tsx`,
guard: `tests/unit/icon-system.test.ts`):

- Кожна іконка — `<Icon>…</Icon>` (обведення, лінійні закінчення, viewBox 24 —
  звідти). Власний `<svg>` дозволений лише ілюстраціям, графікам та індикаторам
  прогресу; для іконки це завжди помилка. Раніше так розповзлись чотири іконки
  з іншою геометрією, окремий набір на дашборді і рукописні галочки на екранах.
- Товщина обведення НЕ пишеться руками: `strokeFor(size)` дає 2px до 24px і
  1.7px від 24px (оптична вага). Виняток — `strokeWidth="0"` на залитих гліфах.
- Розміри лише парні, зі шкали **12 / 14 / 16 / 18 / 20 / 24 / 26**
  (+32/34/40 для `Glass*`-гліфів): 2px обведення на непарному боксі дає
  півпіксельні краї. Метадані рядка — `size={14}`, іконка рядка форми/списку —
  `16`, дія в хедері — `20`, таббар — `26`.
- Кольорова плитка під іконкою (дашборд) бере іконку з бібліотеки, а не малює
  свій шлях.

Колір іконок у метаданих (`.obj-mt`): `var(--t3)` для неактивних, `var(--t2)`
для активних.

**Плаваюча дія екрана обʼєкта — ЛИШЕ КОНТУР** (`.fbtn.fb-line`, рішення власника 12/2026). Ні заливки, ні
затемненого backdrop: другий на пристрої теж читався як «заливка», і власник його забракував — тож
`backdrop-filter:none`, а лінза (`liquidLens.ts`) такі кнопки обходить. Колір дії — рамка й іконка; підпис білий
із мʼякою темною тінню (тонований підпис на найсвітлішому низу градієнта дає 2–3:1). Відблиск оббігає контур з
паузою (`fbOrbit`, лише `transform/opacity` дитини під маскою кільця — кут градієнта через `@property`
перемальовував би кнопку щокадру). Кільце — `position:absolute` усередині кнопки, тому гарди підпису (Range)
міряють лише вміст у ПОТОЦІ (`flowWidth`), інакше бачили б вилазіння на 51px, якого немає.
**Шапка й нижня дія — ЛИШЕ кнопки, вміст прокручується ПІД ними** (рішення власника 12/2026: «прибери фон за
ними»). Окремого фону не було — фоном читалась смуга градієнта там, де вміст обрізався: по лінії під шапкою і над
кнопкою (спроба `.body.fb-dock` «прокрутка закінчується над кнопкою» саме таку смугу й дала — забракована). Тому:
угорі сторінки в `.hdr` немає ні затемнення, ні лінії відблиску; `.hdr + .body` заходить під шапку з відступом зверху (старт
вмісту не сховано) і `scroll-padding-top`; у кінці прокрутки останній блок стоїть над кнопкою (запас `.body`).
Ціна, прийнята свідомо: посеред прокрутки підпис кнопки йде поверх вмісту. Маска-затухання на `.body` не
годиться — вона робить його коренем backdrop, і скло карток перестає бачити фон. Гард — `floating-chrome.spec.ts`.
**Шапка ховається на гортанні вниз і повертається, щойно потягнув угору** (рішення власника 12/2026) — на всіх
екранах сама: `lib/scrollHide.ts`, одні пороги з круглою «створити», стан — атрибут `data-off`. Екрани нічого для
цього не роблять. **Затемнення за нею — лише над прокрученим вмістом** (`data-under`, рішення власника): угорі
сторінки самі кнопки, край розчиняється без лінії. Не ховається в режимах вибору й порядку (`.hdr-pill` — єдиний вихід) і під клавіатурою. Кнопка
шапки після прокрутки вниз у тесті недосяжна — спершу прокрути вгору, як людина. Гард — `header-autohide.spec.ts`.
**Кнопки:** `.btn-glass` + тон `ok|err|info` — дії застосунку (первинна і небезпечна в модалках; плаваюча
`.fbtn` екрана обʼєкта бере той самий клас, але з `fb-line` — див. вище):
напівпрозорий тонований шар, блюр, верхній відблиск, кольорове світіння.
Неактивна — нейтральне скло, НЕ `opacity:.45` (над темним шитом кнопка зникала).
Правило порядку в CSS: блок `.btn-glass` мусить іти ПІСЛЯ `.modal-btn`, інакше
`.modal-btn:disabled` перебиває його за однакової специфічності.
`.mbtn` — первинна дія екрана: та сама скляна пігулка (46px, `--r-pill`), що й
`.fbtn`. Суцільною смугою вона була, поки лишалась DOM-двійником непрозорої
нативної MainButton; та кнопка прибрана, тож причина зникла разом із нею.
Поки людина друкує, плаваючої кнопки немає взагалі (`html.kb-open`), як і таббара
з «створити». `mbtn-flow` — той самий вигляд, але в потоці (форми; див. Form &
input rules про війну плаваючої кнопки з полями).
`.obj-act-btn` — дії всередині картки; `.hdr-a` — дія в хедері (44×44)

**Кнопка «створити» — НЕ пігулка, а кругле скло з плюсом** (`FloatingButton`
`variant="create"` → `CreateFab`, клас `.fbtn.fplus`, рішення власника 12/2026).
Тон — колір ЕКРАНА (`tone`: blue/purple/violet), а не рожевий: пігулка читалась
наліпкою поверх скла. Підпис живе в `aria-label` (тести й читалка) і спливає
підказкою `.fplus-tip` на 2 с при першому відкритті екрана за сесію та на довгий
натиск; **довгий натиск дії НЕ виконує** (інакше той, хто хотів прочитати підпис,
опинявся на формі). Кільце світла біжить по обідку лише до першого натиску
(`ps_fab_used`), далі — статичне світіння. Порожній список кнопку ховає, як і
раніше: там своя CTA в потоці. Підказка — сусід кнопки з `pointer-events:none`,
бо невидима зона ліворуч від кнопки інакше крала б тапи в картки.

**Картка обʼєкта — два блоки, і кожна цифра там один раз.** Угорі ЩО і СКІЛЬКИ
(крапка статусу, назва, сума, поверх і площа), нижче ХТО і ДО КОЛИ (орендар,
місяць кінця договору, залишок, шкала). Дата початку, експлуатаційні окремо й
повні дати — на екрані обʼєкта: на картці вони робили 5–6 щільних рядків, і
власник забракував «важко зчитувати». Сума з експлуатаційними відрізняється
КОЛЬОРОМ (`--cyan-fg`) і розкладається тапом — підпис під сумою займав рядок.
Статус оплати на картці — свідомо ні (рішення власника).
**Картка обʼєкта — ОДИН компонент на всі ролі** (`ObjCardBody`): власник,
рієлтор, гостьове запрошення, превʼю бази. Доти було чотири розмітки, і в
рієлтора й гостя лишалась стара (бейдж праворуч, «НА МІСЯЦЬ» знизу). Ролі
відрізняються лише тим, що передано (`price`, `more`, `split`, `children`).
**Статус у рядку — крапка + слово** (`StatusBadge` → `.st-tag`); пігулка
`.bdg` — лише для МІТОК (роль, «Команда», «Чернетка», «Скоро»). **Текстова дія
в шапці — `.hdr-pill`**, не `.hdr-a` з інлайновою заливкою: у `.hdr-a` немає
радіуса, тож виходив квадрат. **Залишок договору й рівень терміновості —
`leaseRemaining`/`leaseLevel`** з `LeaseTrack`, і на картці, і на екрані
обʼєкта (було «ще 27 міс.» проти «ще 820 дн.», червоне проти помаранчевого).
**Картка власника — скло, а не плита** (`.obj-card.obj-own`, варіант C 12/2026):
заливка .12 + відблиск по верхньому краю. Блюр — спільний рецепт `.glass-s`
(гард «один рецепт на родину» в `design-system-runtime`), тож легкість
набирається ЗАЛИВКОЮ, а не власним backdrop. Рієлтор і гість лишились на
.52: їхні `.obj-t/.obj-s` уже в замороженому борзі контрасту.

**Плитки статистики — шкала замість іконки.** Кожна плитка має сегментну шкалу
свого тону (`.dash-card.t-*`, пара `--a`→`--z`); відсоток праворуч МУСИТЬ мати
пояснення в підписі («від доходу», «з 3 560 м²») — голе «84%» поруч із
«1 обʼєкт» читалось як частка обʼєктів. Хвиля світла по шкалі — лише `opacity`
псевдоелемента. **Фон** — свій градієнт кожного `.bg-*` + плями з тієї ж палітри
+ сіре статичне зерно `--grain` (альфа 11%, плями ×2.2 — ледь помітна перша версія на пристрої не читалась); «чистий» меш замість градієнта гасив
малиновий і рожевий у бруд.

**Родина первинних дій має ОДИН розмір і ОДИН натиск — це рішення власника,
а не наслідок.** Було два габарити: 52px/`min-width:200` у плаваючої дії екрана
деталі («Звільнити обʼєкт») проти 46px у решти. Кожен мав пояснення («там
кнопка і є головна дія»), але на сусідніх екранах різниця читалась як
недбалість. Тепер уся родина — 46px / `padding:0 24px` / `--fs-foot` /
`--r-pill`; `.fbtn.compact` лишився РОЗМІТКОВИМ маркером і геометрії не міняє.
Гард — `design-system-runtime.spec.ts` («первинна дія — ОДИН розмір»), і він
міряє РЕНДЕР, а не CSS: екрани вже ламали геометрію інлайновим стилем.

Натиск теж один на всю родину (`scale(.96)`), із **асиметричними
тривалостями**: втискається за `--dur-xs`, відпускається за `--dur-sm` — рівні
.12s з обох боків читались як клац. **`filter:brightness(1.1)` на натиску
прибрано СВІДОМО:** фільтр діє й на результат `backdrop-filter`, тобто освітлює
ґрунт під білим підписом — той самий важіль, який заради читабельності крутять
у зворотний бік (див. нижче).

**Заливка первинної кнопки — це КОНТРАСТНЕ обмеження, не смак.** Білий підпис
вимагає ґрунту з `L ≤ 0.183` (звідти 4.5:1). Фірмова синя цього не дає НІКОЛИ:
`#2AABEE` має `L=0.357`, тобто **3.02:1 навіть суцільна, без прозорості** —
підняттям альфи задача не розвʼязується в принципі, кнопка лише перестала б бути
склом. Тому заливка бере `--blue-deep` (#16719E, `L=0.145` → 5.4:1), рівно як
`--pink-deep` колись завели для «Створити базу». Три речі, які тут працюють
разом, і жодну не можна прибрати поодинці:
1. **`backdrop-filter: brightness(.6)`** — головний важіль, і раніше він стояв
   ПРОТИ мети (`1.06` освітлював ґрунт під кнопкою). Затемнювати треба backdrop,
   а не піднімати альфу: щоб узяти поріг альфою, знадобилось би ~0.9.
2. **Градієнт щільніший ДОНИЗУ** (`.74 → .79`, а не навпаки): градієнт екрана
   світлішає донизу, тож саме нижній край пігулки лежить на найсвітлішому.
   Попередній рецепт мав слабший стоп саме там, де найважче. **Стеля жорстка:
   обидва стопи мусять лишатись НИЖЧЕ 0.8** — це інваріант `modals.spec.ts`
   («жоден стоп не суцільний»), і він законний: застосунок збудований на склі.
   Спроба взяти поріг альфою .92 на нього й напоролась.
3. **Неактивна бере `--glass-off`** (темний `rgba(6,5,14,.62)`), а не
   `--glass-2`: та біла плівка ОСВІТЛЮВАЛА і давала 2.77:1. Правило «неактивність
   показує колір, а не `opacity`» лишається — просто колір темніший.
Зелений `.success` і рожевий `.pink` поріг проходять і НЕ чіпались, але запас у
зеленого нульовий: `#34C759` — це 2.22:1 при повній заливці, тобто він тримається
виключно тим, що стоїть вище в градієнті. Пересунете зелену CTA нижче — впаде.

**Скло проти заливки: щільність РАДІАЛЬНА, і це не косметика.** Власник
сказав, що кнопка «просто закрашена кольором» і прозорості не видно — і мав
рацію, хоч альфа справді була знижена. Винен був не тон, а
`backdrop-filter: brightness(.42)`: він рівномірно гасив УСЕ за кнопкою, тож
дивитись крізь скло не було на що, і лінзування при прокрутці не читалось.
Тепер щільність залежить від місця: `.74` у центрі, де лежить білий підпис (і
де зонд міряє контраст), `.16` до країв, де око читає скло. Край став утричі
прозорішим за попередній рівномірний `.47`.
**Заміряна драбина на найгіршому місці («Завантажити PDF»), 4 ітерації:**

| рецепт | контраст |
|---|---|
| рівномірна `.44/.47` + backdrop `.42` | 4.79 |
| радіальна `.60→.16` + backdrop `.62` | **4.21** |
| радіальна `.74→.16` + backdrop `.62` | **4.32** |
| радіальна `.74→.16` + backdrop `.52` | ✓ поріг узято |

Головний висновок числами: ущільнення заливки дало **0.11**, а backdrop —
**0.4**. Тобто скільки скла можна показати, визначає саме backdrop, і межа
знизу фізична: білий підпис мусить читатись на найсвітлішому екрані.
Не «оптимізуйте» це назад у рівномірний градієнт — виграшу в контрасті він не
дає, а скло вбиває.

**Прозорість підняли на 40% (рішення власника, серпень 2026) — і саме тому
важіль brightness виявився не «одним із трьох», а НЕСУЧИМ.** Альфи всіх тонів
×0.6: синій `.74/.79 → .44/.47`, зелений і червоний `.52/.34 → .31/.20`,
рожевий `.58/.38 → .35/.23`. Замір показав, що ціна рівно **0.39 контрасту**:
«Завантажити PDF» пішов 4.79 → **4.40** при порозі 4.5, тобто розійшлось на
0.1, а не принципово. Різницю добрано затемненням `brightness .5 → .42` —
прозорість лишилась тією, яку просили. Урок той самий, лише з іншого боку:
**прозорість і контраст тут керуються РІЗНИМИ ручками**, тож «стало прозоріше»
не мусить означати «стало гірше видно» — доки є запас у backdrop. Запас цей не
безкінечний: далі скло почне читатись як темна плашка.

**Радіуси — ПРАВИЛО, а не набір чисел.** Шкала контейнерів: 8 / 12 / 16 / 20 /
24 / пігулка. Проміжних значень у ній свідомо немає, бо вкладений елемент не
обирає собі число, а ВИВОДИТЬ його: `--rc-in` = `--rc-out` − `--rc-pad`, тобто
радіус батька мінус відступ між ними. Це принцип концентричності, який Apple у
iOS 26 винесла в окрему фігуру `ConcentricRectangle`: дуги батька й дитини
мусять мати спільний центр, інакше кути читаються як дві різні системи.

```css
батько { --rc-out:var(--r-sm); border-radius:var(--rc-out); padding:var(--rc-pad) }
дитина { border-radius:var(--rc-in) }   /* 12 − 2 = 10, тримається саме */
```

Префікс `rc-`, а не `r-`, навмисно: гард шкали парсить `--r-*` і брав би
службовий відступ за легальний радіус контейнера. Модалка має іменований
`--r-sheet` (=`--r-xl`, 24px — аркуші iOS 26 помітно круглі).

**Гард перевіряє РІВНЯННЯ, а не список винятків** (`design-system-runtime`):
читає радіус і падінг БАТЬКА і дозволяє дитині рівно `батько − падінг`, за
умови що батьківський радіус сам зі шкали. Доти там жив перелік винятків, і саме він ховав дрейф: МАЙЖЕ
концентрику з розходженням 1px.

**Перемикач — ОДИН компонент, `Segmented.tsx`** (фільтри, вкладки, статус, база розрахунку, мова, валюта, вигляд
списку, період календаря), рішення власника 12/2026: «занадто високі і широкі… мінімалістичні гарні перемикачі».
Низька пігулка (32px): **сам у рядку — на всю ширину** (краями з картками; коротшу власник забракував — «не по ширині
екрану»), поруч із підписом чи кнопкою — за підписами; підсвітка — шар із `clip-path`, що переїжджає. Власна розмітка перемикача
на екрані — дефект: їх було чотири, 38/44/48px на всю ширину. Зона дотику 44 — `::after`, і вона жива лише тому, що
підпис обрізає `overflow-x:clip`, а не `hidden`. Лічильник — проп `count`, без дужок («Вільно 104»): з дужками чотири
фільтри великої бази не вміщались на 360. Окремий рядок екрана — проп `bar`. Гард — `segmented.spec.ts`.

**Форми:** `.fg` (контейнер секції), `.fr` (рядок 48px з border-bottom), `.fr-l` (лейбл), `.fr-i` (input 16px щоб iOS не зумив)

**Правило:** не використовувати `rgba(...)` inline — брати токен (`var(--glass-2)`, `var(--t3)` тощо). Інлайн `style={{}}` тільки для динамічних значень (розраховані ширини, умовні трансформи).

**Гард із хибним спрацюванням — теж дефект, і лікується він у гарді.**
`currency-literals` вирізає regex-літерали, щоб «$» у якорі кінця рядка не
рахувався валютою. Але старт regex шукався по будь-якій косій рисці, тож
риска ВСЕРЕДИНІ РЯДКА (`'image/'`) відкривала фальшивий regex, той зʼїдав
шматок до наступної риски, і справжній лишався надкушеним — з «$» назовні.
Додано лукбіхайнд «риску не веде ідентифікатор, дужка чи лапка». Рядки при
цьому НЕ вирізаються: «$» усередині них і є те, що гард ловить —
фальсифіковано підкинутим літералом.

**Десктоп: КОЛОНКА ЧИТАННЯ за замовчуванням, колекція — явний опт-аут.**
Telegram Desktop і Telegram Web показують Mini App у широкому вебвʼю, тож
рамка (`--frame-w`) росте до 1100px. Але ширина НЕ роздається всім: `.body` на
`min-width:680px` стає флекс-колонкою, і кожна його пряма дитина отримує
`width: min(var(--measure), 100% - 2*var(--g3))` — 620px.

**Ширшим стає те, що просить про це ЯВНО — опт-ин, а не опт-аут.** Спершу було
навпаки («`.list` бере всю рамку»), і це виявилось хибним: більшість
верхньорівневих списків застосунку — РЯДКИ (`.row`), а не картки (бази,
підбірки, дашборд рієлтора), і рядок на 1076px читається як таблиця, якою він
не є. Опт-ин має рівно три носії:

| клас | що робить |
|---|---|
| `.list.cards` | грид `repeat(auto-fit, 340px)` + `justify-content:center`. 340 — та сама ширина, під яку картку малювали на телефоні (375 − 2×12), тож її внутрішня верстка лишається рідною; `auto-fit` згортає порожні треки, тож ряд із двох карток стоїть ПО ЦЕНТРУ, а не тулиться ліворуч |
| `.list.fold-list` | секції папок стосом; картки в них гридяться лише разом із `cards` (інакше компактні РЯДКИ всередині папки ставали в три колонки — знайдено на кадрі) |
| `.dash-panel` | смуга метрик: на 1100 всі шість плиток влазять без прокрутки. `justify-content: safe center` — центрує, поки влазить, і сам вимикається, коли ні; невідомий браузеру `safe` відкидає декларацію ЦІЛКОМ, тобто деградує в ліве вирівнювання, а не в недосяжні перші плитки |

**Екрани без `.body` мають `.col-read`.** `RoleSelectScreen` і
`QRScannerScreen` будують лейаут просто в `.scr`, тож флекс-правило їх не
бачить — картки «Власник/Ріелтор», ПЕРШИЙ екран нового користувача,
розтягувались на всю рамку з текстом при лівому краю. Гард спершу такі екрани
МОВЧКИ ПРОПУСКАВ (немає `.body` → `continue`), тому тепер він їх перелічує і
падає на будь-якому, кого немає в списку свідомо повноекранних (сплеш,
галерея).

**Три уроки цього блока, кожен заміряний, і кожен коштував би раунду:**
1. **Інлайновий статичний `margin` бʼє будь-яку специфічність.** `.fg` брав
   `max-width:620` і лишався притиснутим до лівого краю (182px замість 410 на
   1440), бо в 19 місцях стоїть `style={{ margin: '0 12px 16px' }}`. Тобто
   правило в CSS БУЛО, застосовувалось, і не діяло. Тому механізм тримається на
   `width`, а не на `max-width`+`margin:auto` — ширина від маргінів не
   залежить узагалі.
2. **Горизонтальний скролер як GRID-ITEM стискається по вертикалі.** Перша
   редакція робила `.body` гридом із іменованими треками; `.tmpl-row` (вибір
   стилю PDF, `overflow-x:auto`) дав 102px замість 155 — підписи шаблонів
   зникли під обрізанням. `min-height:max-content` НЕ лікує: для скрол-
   контейнера max-content не враховує вміст, що прокручується. У флекс-колонці
   знімається одним `flex-shrink:0`. Той самий клас чекав на `.chips`. Грид давав ще й РВАНИЙ край: `.fg` виходив 596px проти 620 у
   сусідів, бо його інлайновий маргін віднімався всередині треку.
4. **Правило лейауту, що має ту саму специфічність, що й носій, програє
   ПОРЯДКУ В ФАЙЛІ.** `.body > *` — це (0,1,0), рівно як `.del-acc`, і той
   оголошений на 200 рядків нижче: кнопка видалення акаунта розтягувалась на
   всю рамку (1076 замість 620), хоч правило колонки «застосовувалось».
   Лікується не перестановкою (у файлі вже є «мусить іти останнім» для
   `:focus-visible`), а префіксом `#app-root` — оболонка І Є десктопною
   рамкою, тож прив'язка семантично правильна, а (1,1,0) робить правило
   незалежним від того, що допишуть нижче. Портали (`.modal`) свідомо БЕЗ
   префікса: вони живуть у `<body>`, поза `#app-root`.

3. **`auto-fit` не згортає треки, коли є дитина на всю ширину.** Плитка доходу
   в `db-list` має `gridColumn:'1/-1'`, тобто займає ВСІ треки — згортати
   порожні нема чого (заміряно: шість треків по 172.66px, три плитки на ліву
   половину рамки). Тому `.stat-g` лишається в колонці читання, а не «росте
   кількістю».

**Публічна `/v` лишається ТЕЛЕФОННОЮ рамкою** (`#app-root{--frame-w:430px}`
інлайновим `<style>` у `src/app/v/page.tsx`): це не Mini App, а оголошення,
яке сторонній відкриває у звичайному браузері. Інлайн, а не клас через ефект —
щоб не було кадру з широкою рамкою до гідратації.

Гард — `desktop-layout.spec.ts`: ходить УСІМА екранами (`helpers/screens.ts`,
4 ролі) на 1280 і 1920 і вимагає, щоб кожна пряма дитина `.body`, крім
колекцій, стояла на колонці ОБОМА краями. Саме обома: блок міг мати межу
ширини й лишатись притиснутим до лівого краю — рівно так дефект і виглядав.

**Додавання файлів і фото з компʼютера — `desktop-upload.spec.ts`.** На
телефоні аплоуд покритий (`deep-lifecycle`), але рівно на 375 і рівно для
ФОТО. Дві прогалини закриті:
- **документи не мали ЖОДНОГО e2e**: ланцюг `validate-upload` → підписаний
  PUT → `property_files` перевірявся лише читанням коду (греп по `tests/`
  давав самий джерельний `edge-invariants`);
- **мультивибір** — з компʼютера беруть кілька файлів одразу, а `multiple` на
  інпуті без гарда зникає при першому рефакторингу.

Гард спершу МІРЯЄ афорданс (видимий, у межах рамки, ≥44px) і лише потім жене
файли: «аплоуд працює» на рівні API нічого не варте, якщо кнопку сховала або
обрізала колонка. Ним же знайдено, що плитка «+» для фото була клікабельним
`<div>` — на компʼютері недосяжна з клавіатури й безіменна для читалки;
переведена на `<button aria-label>` зі скиданням UA-стилів.

Обмеження, назване чесно: `capture` немає на жодному інпуті, тож десктоп
відкриває звичайний файловий діалог — це перевірено грепом, а не припущено.
Drag-and-drop немає взагалі; на компʼютері його очікують, але це окрема робота.

**Клас на інлайновому стилі РОБИТЬ борг видимим — і це не привід його
ховати.** «Пропустити →» в онбордингу було інлайновою кнопкою; коли стилі
переїхали в `.skip-btn` (щоб десктопна колонка могла її стиснути), зонд
контрасту вперше її ПОБАЧИВ — 3.49:1 при порозі 4.5. Тобто борг існував
завжди, просто безіменний елемент у звіт не потрапляв. Піднято до `--t2`
(`--t3` дав 4.11 — заміряно, не вгадано): це ДІЮЧА кнопка, а не капшен, тож
політика «правити дані, підписи лишити» на неї не поширюється.

**Перезняття бейслайнів після цього раунду — 9 кадрів, переглянуті очима.**
Три зміни СПРАВЖНІ й пояснені: доданий рядок про перетягування в імпорті
(`import-objects`, +1.8 КБ — єдина помітна різниця), світліше «Пропустити →»
(`profile-setup`), радіус смуги фото (`property-detail`, `guest-property`).
Решта пʼять (`db-list` і три його стани, `coachmark-first-run`) — дельта
±30 байт на 150 КБ, тобто ПЕРЕКОДУВАННЯ PNG, а не зміна картинки: воркфлоу
знімає `=all`, тож кадри переписуються навіть там, де нічого не змінилось.
Той самий клас уже описаний вище; звіряти очима все одно обовʼязково —
відрізнити шум перекодування від тихої регресії можна ЛИШЕ поглядом.

**ПЕРЕТЯГУВАННЯ ФАЙЛІВ — `hooks/useFileDrop.ts`, і глушник промахів там
обовʼязковий сам по собі.** Без нього браузер за замовчуванням ВІДКРИВАЄ
кинутий повз зону файл — тобто застосунок зникає разом із незбереженим станом.
Тому хук має дві частини: `useFileDrop` (зона прийому) і `useGlobalDropGuard`
(гасить дроп на вікні), і друга потрібна навіть там, де зон немає.

Три зони, усі через ТОЙ САМИЙ конвеєр, що й `<input type=file>` (дві копії
розійшлись би — урок дубльованого аплоуду `PhotoUploadScreen` vs
`useProperties`): смуга фото, секція файлів, вибір CSV в імпорті.

**Чотири речі, кожна з причиною:**
1. **Лічильник глибини** (`depth`) — `dragenter`/`dragleave` спрацьовують і на
   ДІТЯХ зони, тож без нього підсвітка блимає на кожному вкладеному елементі.
2. **Фільтр приймає `File`, а не розширення рядком** — Windows віддає порожній
   MIME для `.docx`, тобто перевірка тільки `type` відкидала б саме той
   формат, заради якого зону й роблять. Тому і тип, і розширення.
3. **Відмова ГОВОРИТЬ** (`onRejected` → тост). Мовчазно проковтнутий дроп
   користувач читає як зламане перетягування, а не як «формат не той».
4. **Підсвітка міняє лише колір і `outline`, не геометрію** — зона, що
   стрибає під курсором, змушує промахнутися. `outline`, а не `border`: у
   носіїв з інлайновим бордером зміна товщини зсунула б вміст на 1px.

**Пастка, вже наступана: хук мусить стояти ДО ранніх `return`.**
`PropertyDetailScreen` виходить раніше на `!property || loading`, і хук під
цим виходом ламає порядок хуків між рендерами (`rules-of-hooks` спіймав на
збірці). Значення `property` при цьому читається в колбеку, тобто на момент
дропу воно вже є.

Гарди — `desktop-upload.spec.ts`: дроп симулюється справжнім `DragEvent` з
`DataTransfer` і `bubbles: true` (React слухає на корені, не на елементі).
Окремий тест на промах перевіряє саме `defaultPrevented` — це і є та
властивість, яка скасовує навігацію.

**Шари — шкала `--z-*`, сирий `z-index` заборонений** (гард
`design-tokens.test.ts`, рантайм — `layering.spec.ts`). Було 19 різних сирих
чисел у CSS + 7 інлайном; прочитати їх було неможливо навіть уважно, бо число
осмислене лише ВІДНОСНО інших. Шкала має **два яруси, і порівнювати числа МІЖ
ними безглуздо**: до `--z-overlay` — усе, що живе всередині `#app-root`; від
нього — портали в `<body>`. Причина: `#app-root` має `position:fixed`, а
фіксований елемент у Chromium створює контекст накладання (див.
`layering.spec.ts` про спростовану гіпотезу з `.batchbar`). Зростання шкали
збережене просто щоб файл читався чесно.

**Тінь: рецепт, написаний УТРЕТЄ, — це токен** (`--shadow-glass-btn`,
`--shadow-glass-btn-danger`, `--shadow-glass-off`). НЕ «кожна
`box-shadow` має бути токеном»: із 46 літералів більшість — власна графіка
правила (фокус-кільце, світіння, inset-смуга сповіщення), і токенізувати їх
означало б вигадати систему там, де її нема. Родина починається з третього
входження — і саме там дрейф невидимий.

**Клавіатурний фокус: блок `:focus-visible` мусить іти ОСТАННІМ у globals.css.**
Порядок не стилістичний, а єдине, що робить правила живими. `input:focus-visible`
існував і виглядав як робоче кільце — але кожне СПРАВЖНЄ поле стилізоване класом
(`.fr-i`, `.fld input`, `.search-inline input`, `.fold-mng-input`,
`.fr-textarea`), а клас перебиває селектор за типом, тобто `outline:none` із них
гасив кільце всюди, де воно мало значення. Не-поля (кнопки, `.sheet-row`,
сегменти, таббар) кільця не мали взагалі — тобто фікс `modal-a11y` («Tab доходить
до рядків шита») працював усліпу. Контролам, що клiпають себе самі
(`overflow:hidden` під ellipsis), потрібен `outline-offset:-2px` — зовнішнє
кільце там обрізалось би, як колись `::after`. Гард — `modal-a11y.spec.ts`, і він
вимагає **≥2px**: без нашого правила Chromium малює власну волосинку
`outline:auto 1px`, на якій поріг «>0» проходив би вакуумно.

**Нерозривний рядок: носії імен мають `overflow-wrap:anywhere`**
(`.row-s,.row-t,.obj-t,.obj-mt,.fr-l,.notif-t,.notif-s,.dash-l`). Захист був
рівно один — `.link-mono` — тобто назва бази, обʼєкта, орендаря й папки не мали
жодного, а користувач вставляє з буфера саме таке: посилання, e-mail,
кадастровий номер. Саме `anywhere`, а не `break-word`: лише він зменшує
min-content розмір, тож діє і на флекс-елемент. **Супутня пастка, знайдена тією
ж фікстурою:** `.row-t` перевизначено інлайновим `display:flex`, що вимикає
успадкований `text-overflow`, а флекс-елемент за замовчуванням має
`min-width:auto` — тобто відмовляється стискатись нижче max-content. Назва без
пробілів через це вилазила за екран на **37px**, і ellipsis у компактному рядку
не спрацьовував НІКОЛИ. Лікується `minWidth: 0` на носії тексту. Гард —
фікстура `UNBREAKABLE` в `ui-audit.spec.ts`.

---

## Audit playbook

This repo gets audited in four recurring flavors. Each has its own checklist and gotchas learned the hard way across past sessions — check these before assuming a finding is new.

### 1. DevSecOps / security audit

Run every Edge Function and RLS policy touched through the OWASP Top-10 checklist and Security rules above. Recurring findings to check for specifically:
- Rate limiter fails open instead of closed (must reject on lookup failure, not allow through)
- `tg_id` passed as a string to a BIGINT column (must `parseInt(tgUser.id, 10)`)
- Edge Function error responses leaking stack traces or `detail` fields to the client
- Storage paths containing user-controlled segments instead of `{propertyId}/{timestamp}_{rand}.{ext}`
- New tables missing `ALTER TABLE … ENABLE ROW LEVEL SECURITY`

### 2. UI/UX & design-system audit

Triggered by reports like "text/buttons are black", "gradient disappeared", "icon should be a different color". Walk every screen in `src/screens/` against the Design system quick reference above. Known root causes from past audits — rule these out before touching new code:

- **Duplicate CSS variable definitions.** `--t1`/`--t2`/`--t3`/`--t4` (and other design tokens) must be defined exactly once, in `:root` in `globals.css`. A scoped block like `[data-tg-theme="light"] #app-root{--t1:#1a1a1a;...}` or a stray `.light-page{...}` class silently overrides text color to dark even when no component renders that class. Sanity check: `grep "  --t1:" src/app/globals.css` must return exactly one line. This exact bug recurred across a revert + a PR merge — re-check after any merge into the design CSS.
- **Pseudo-element overlays carry gradients/shadows, not the base class.** `.hdr`, `.tabbar`, etc. have no background of their own by design (bare-icon aesthetic) — and since 12/2026 the `.hdr` has no scrim or hairline at the top of the page ON PURPOSE (owner: "just the buttons"); the only scrim is `.hdr[data-under]::before`, over scrolled content. Elsewhere gradient scrims and specular highlights live in `::before`/`::after`. When a "gradient disappeared" or "shadow behind icons" report comes in, grep for `::before`/`::after` on that selector before editing the base rule, and check `git log -S".selector::before"` to see if it was stripped in an earlier redesign.
- **Screen backgrounds must use a `.bg-*` gradient class** (`.bg-purple`, `.bg-welcome`, `.bg-teal`, etc.), never an inline flat color or a `var(--tg-theme-*-bg-color, #hex)` fallback. The Telegram theme var is a single flat color and reads as "gradient missing" the moment Telegram doesn't inject it (outside Telegram, or before the SDK finishes loading on a cold start) — this is exactly what happened to `SplashScreen`.
- **Money/currency figures and the dollar icon are green** (`var(--ok)` / `var(--ok-fg)` / `var(--ok-bg)` / `var(--ok-bd)`), not amber. Standardized across `DatabaseListScreen`, `DatabaseObjectsScreen`, `PropertyDetailScreen`, `PropertyFormScreen`, `PaymentCalendarScreen` — don't reintroduce `#c2820a` or `#fbbf24` for currency display (those amber tones stay reserved for non-money things like electricity/bolt icons and pending-status badges).
- **No inline `rgba(...)`.** If a color repeats with no existing token, that's a signal a new semantic token belongs in `:root`, not another inline literal.

### 3. Full-workflow verification (auth → CRUD → upload → UI)

This sandboxed environment has **no outbound network** to Vercel/Supabase preview URLs (403 host-not-in-allowlist), але Playwright Chromium ПРАЦЮЄ (`/opt/pw-browsers`) — 57+ e2e ганяються локально проти статичної збірки з герметичним мок-бекендом (`tests/e2e/helpers/harness.ts`). Verify changes by:
1. `npm run type-check && npm run lint && npm run test && npm run build && npx playwright test` — все має бути зелене.
2. Inspect the compiled output directly: `grep` the generated `out/_next/static/css/*.css` and `out/_next/static/chunks/**/*.js` for the literal class names/color values you changed. CSS gets minified and `::before`/`::after` rules get merged onto shared selectors — search for the property value (e.g. a hex color or class name string), not the exact original selector text.
3. State explicitly to the user that this substitutes for live browser/Vercel verification, since neither is reachable from this environment.
4. **Прод перевіряється через API** (мережа до GitHub/Vercel MCP є, до самих хостів — ні): статус workflow-ранів на merge-коміті (`deploy-edge-function.yml` — success?) і Vercel-деплой merge-коміту (`target: production`, `state: READY`). Порівняй sha деплою з `origin/main`.

### 5. IDOR-АУДИТ — ОБОВʼЯЗКОВИЙ, НА КОЖНОМУ ДОТИКУ ДО RPC, EDGE-ФУНКЦІЙ ЧИ RLS

> **ЦЕ НЕ «ЗА ПОТРЕБИ».** Перед завершенням будь-якої задачі, що додає або
> змінює RPC, `GRANT`, політику RLS, edge-функцію або `select()` на таблицю з
> `share_token`, пройди чекліст нижче ПОВНІСТЮ і напиши в звіті, що саме
> перевірено. Гарди: `tests/unit/idor.test.ts` (anon-функція не приймає UUID як
> ключ) і `tests/unit/select-columns.test.ts` (жоден `select('*')` не читає
> таблицю з `share_token`).
>
> **Два класи, які тут уже ловили і які повертаються:**
> 1. **Перевірка стоїть в ІНШІЙ функції** — `lookup_*` звіряє токен, а
>    `get_*(uuid)` віддає вміст без звірки. Розрив тривіальний: клич другу.
> 2. **`select('*')` роздає `share_token`** — публічний /v-лінк, який переживає
>    відписку рієлтора й відкликання гостя (ротації ніхто не робить). Найгірші
>    знайдені випадки: ГІСТЬ отримував токен бази власника, РЕДАКТОР — теж.


**Це обовʼязковий пункт, а не «за потреби».** Перевіряти щоразу, коли зʼявляється
нова функція, новий параметр, новий GRANT або нова політика.

**Головне питання одне: ЧИМ авторизується виклик — тим, що знає викликач, чи
тим, ким він є?** IDOR тут виглядає не як відсутність перевірки, а як перевірка,
що стоїть НЕ ТАМ.

#### Правило, з якого все виводиться

| ключ доступу | що мусить бути |
|---|---|
| **share-токен (TEXT)** | нездогадний секрет — знання токена І Є авторизацією; обовʼязково перевіряти термін (`share_expires_at IS NULL OR > now()`) |
| **UUID обʼєкта** | UUID НЕ секрет: він осідає в історії, скріншотах, логах, `screenParams`. Функція мусить сама звірити `current_app_user_id()` з власником рядка — інакше це IDOR |

**`SECURITY DEFINER` обходить RLS.** Тобто кожна така функція — власний
периметр, і жодна політика її не підстрахує. `GRANT ... TO anon` робить її
доступною з публічним anon-ключем, який за задумом лежить у клієнтському
бандлі, тобто доступний будь-кому.

#### Клас, який тут уже ловили: перевірка в ІНШІЙ функції

`lookup_shared_collection(p_token)` перевіряла токен і віддавала `id`, а
`get_shared_collection(p_collection_id UUID)` — SECURITY DEFINER, виданий
`anon` — віддавала ВМІСТ, не перевіряючи токен узагалі. Ланцюг розривався
тривіально: викликаєш другу напряму й обминаєш першу.

**Найгірший наслідок був не витік, а ЗЛАМАНА ОБІЦЯНКА.** Ротація посилання
міняє лише `share_token` і не чіпає термін, а функція токен ігнорувала — тож
після «Оновити посилання» кожен зі старим UUID читав підбірку далі, хоч
підтвердження дослівно каже «Усі, з ким ви ділились, втратять доступ».
Прибрано міграцією 049; правильний токенний двійник
(`get_public_collection_preview`) уже існував.

**Мораль ширша:** якщо для однієї сутності є ДВА способи прочитати дані — по
токену й по id — другий майже напевно діра, навіть коли виглядає внутрішнім.

#### Чекліст обходу

1. `grep "GRANT EXECUTE ON FUNCTION"` — зібрати ВСІ клієнтські RPC. Це і є
   список ендпоінтів; таблиці захищає RLS, а функції — ні.
2. Для кожної з `anon`/`authenticated`: чи є в сигнатурі UUID? Якщо так —
   знайти в тілі звірку з `current_app_user_id()`. Немає — IDOR.
3. Для токенних — чи перевіряється ТЕРМІН на ВСІХ гілках (у
   `lookup_shared_property` це колись і полагодили окремо).
4. Мутації: чи стоїть перевірка власності ДО запису і чи є `FOR UPDATE`
   (`manage_share` — еталон: `owner_id`/`realtor_id` проти `current_app_user_id()`,
   `forbidden` до будь-якого UPDATE).
5. Edge-функції: кожен параметр, що вказує на чужий обʼєкт (`propertyId` у
   `validate-upload`), потребує явного `owner_id`-порівняння — RLS-видимості
   НЕ досить, бо функція ходить під service-role.
6. **Брати ОСТАННЄ визначення функції чи політики, а не перше.** Пізніша
   міграція мовчки перекриває ранішу: 038 так стерла фікс 031, а 014 навпаки
   прибрала небезпечну `db_share_lookup` з 009 — по 009 вона й досі виглядає
   дірою.
7. `USING (true)` — перевірити роль: для `service_role` це норма, для будь-кого
   іншого діра.
8. **Не вірити тексту `GRANT` — питати БД.** `GRANT ... TO service_role` не
   знімає дефолтного PUBLIC (правило 12 у Security rules), тож «службова»
   функція може бути відкрита anon, і в міграції це не видно. Єдина надійна
   перевірка — `has_function_privilege('anon', oid, 'EXECUTE')` на справжньому
   Postgres; вона вже стоїть у `scripts/verify-behaviour.sql` і біжить у CI
   (робота `migrations`).

Гард: `tests/unit/idor.test.ts` — джерельний (рантаймом не закрити: e2e ганяються
проти мок-бекенда, де ні GRANT, ні тіл функцій не існує). Тримає правило «anon-
функція не приймає UUID як ключ», прицільно стежить, щоб `get_shared_collection`
не перестворили, і що клієнт не ходить у прибраний RPC.

### 4. Глибокий bug-hunt (коли просять «перевір, щоб багів не було»)

Процес, який у липні 2026 знайшов 8 реальних багів за чотири раунди:

1. **Воркфлоу ролей наскрізно** — не окремі екрани, а вхідні ланцюги: deep link → клейм/підписка → лендинг → CRUD. Всі префікси (`guest_/db_/prop_/col_/team_/notif_`) мають e2e; новий вид лінка = новий тест У ТОЙ ЖЕ ПР.
2. **Довгі ланцюги, які поодинокі тести не проходять** — платіжний цикл цілком, аплоуд з підрахунком запитів, аварійні режими (403 від RLS, офлайн-гард, відновлення).
3. **Багатокутовий code-review дифу** — 8 паралельних finder-кутів (порядковий скан, видалена поведінка, крос-файловий трасер, reuse/спрощення/ефективність/altitude/конвенції) → дедуплікація → верифікація КОЖНОГО кандидата з цитатами коду (CONFIRMED/PLAUSIBLE/REFUTED). Найкращі знахідки дає скан незмінених рядків у зачеплених функціях.
4. **Пошук класу знайденого бага** — після кожного фікса грепни той самий патерн скрізь: один інстанс класу майже ніколи не єдиний.

**Класи багів, які тут уже ловили** (перевіряй нові входження):
- **Мутація з екземпляра хука, де немає списку, не оновлювала SWR-кеш.** Пікери (`folder-picker`, `db-picker`)
  переносили обʼєкти, а список, куди вони повертають, малював спершу кеш: тост «1 обʼєкт без папки» — і картка в
  старій папці, доки не доїде запит. Такі мутації правлять кеш самі (`patchListSnapshot` у `useProperties`).
  Гард — `folder-moves.spec.ts`.
- **Один прапорець `loading` на завантаження і запис.** Тихе оновлення списку, що доїхало посеред збереження,
  гасило спінер кнопки — другий тап слав другий insert. Запис має свій `saving`; назовні — `loading || saving`.
  Гард — `network-drop.spec.ts` («другого insert немає»).
- **Мутація в mount-ефекті без гарда** — StrictMode у dev проганяє ефекти двічі → дабл-INSERT/аплоуд. Гард: `startedRef` (ref переживає double-invoke). Легальні альтернативи: серверний дедуп (`record_public_view` 1/хв), виклик із event handler (не з ефекту).
- **Інлайн-копії спискових констант** — список deep-link-префіксів жив 4 копіями і розійшовся (team_ був пропущений скрізь). Єдине джерело: `isDeepLinkStartParam()` у `lib/telegram.ts`. Відомий залишок боргу: диспетчер `useDeepLink` і no-session гілка Splash (slice-офсети) досі тримають власні копії — кандидат на `parseStartParam()`.
- **Екран бере дані ТІЛЬКИ зі стору** — стор наповнює інший екран, тож прямий вхід (deep link) на холодному старті = вічний спінер. Self-contained правило: екран, що вміє бути точкою входу, довантажує свій рядок сам (одиночний select за id — RLS вирішує видимість для будь-якої ролі; `loadDatabases` фільтрує по owner+membership і чужі бази не поверне).
- **`?.` на Telegram API = мовчазний no-op поза Telegram** — кнопка виглядає живою і нічого не робить. Кожен такий виклик потребує фолбека (`openTelegramShare` → `window.open`) або DOM-фолбека (MainButton → `.mbtn`).
- **Дії, що скасовують ефект безпекової операції** — revoke ставить `share_expires_at=now()`, але токен ЛИШАЄТЬСЯ: будь-який `set_expiry`/`clear_expiry` оживляє відкликаний лінк для всіх, хто його зберіг. Реактивація мертвого лінка — тільки через явне підтвердження. Перевіряй цей патерн для нових «м'яких» відкликань.
- **`opts.silent` має глушити ВСІ тости шляху** — і офлайн-гард, і catch, не лише success (фонова операція не має лякати користувача, який нічого не робив). Другий інстанс (грудень 2026): `loadNotifications` з `page.tsx` (idle і повернення з фону) показував «Помилка» і затирав тост «Скасувати» сусідньої дії — тепер `{ silent: true }`.
- **`.in(колонка, ids)` з довільною кількістю id — ПАЧКАМИ** (`inChunks`/`IN_CHUNK` з `lib/dbWrite.ts`). PostgREST несе фільтр у рядку запиту навіть для UPDATE/DELETE, а шлюз ріже його ~8 КБ (~200 UUID): «Вибрати все» на 300 обʼєктах і видалення великої бази падали з 414 щоразу. Гард — `db-chunks.test.ts`. ЧИТАННЯ по обʼєктах власника (календар, «Найближчі платежі», архів оренди, аналітика) — `readInChunks` з `lib/fetchAll.ts`: пачки паралельно, і ОБОВʼЯЗКОВО з компаратором `byKeys`, бо серверний `order` діє лише всередині пачки. Джерельний гард там же: `.in('property_id', …)` дозволений лише з пачкою (`chunk`/`c`).
- **Відновлення сесії у фоні мусить мати вихід.** Fast Path 0 довіряє кешованому профілю одразу; якщо збережений refresh-токен сервер ВІДКИНУВ (CloudStorage спільна для пристроїв, повторне використання його відкликає), людина лишалась на «порожньому» застосунку з анонімними запитами. Тепер — Welcome (перелогін через initData); мережевий збій сюди не веде. Гарди — `useAuth.restore-session-{lost,offline}`.
- **Список форматів фото на клієнті = `allowed_mime_types` бакета.** GIF проходив усі перевірки клієнта і завжди падав на завантаженні. HEIC, який пристрій не перекодував (Chromium його не декодує), вантажився ОРИГІНАЛОМ із GPS у публічний бакет — тепер відхиляється з поясненням.
- **`sort_order`: обмін двох однакових значень — no-op.** Стрілки порядку перенумеровують список, якщо є дублікати (два редактори створюють від одного локального максимуму). Крок до максимуму ДОДАЄТЬСЯ (`base + (i+1)*100`), а не множить суму — імпорт так переповнював INT на 3–4-му разі.
- Відомий борг (задокументовано в PR #39, див. docs/changelog/2026-07.md → «Раунди перевірок»): дубльований конвеєр аплоуду `PhotoUploadScreen` vs `useProperties.uploadPhoto` (вже розійшлись: queueIdx у шляху, sort_order) — уніфікувати при наступному дотику.

---

## Міграції — поточний стан

> **Станом на 02.01.2027 застосовано все до 086 включно** (сповіщення: приховання, вимикач, перегляди — §0zq).
>
> 28.12.2026: застосовано все до 085 включно. 084 (`manage_share` бачить `extensions`) і 085 (роль перемикається назад) накочено 28.12 після сухого прогону — див. `docs/migrations-history.md` §0zo–§0zp.
>
> 27.12.2026: **застосовано все до 083 включно — ЗАМІРЯНО читанням проду.** Міграцій, що чекають на накат, немає. 079–083 накочено з дозволу власника: сухий прогін із гарантованим відкатом → накат через `execute_sql` → рядки 85–89 `verify_release.sql` ✅ + жива перевірка від імені справжніх користувачів (`get_db_currency`, `get_public_property_preview`, `log_app_event`, представлення рієлтора). Запис — `docs/migrations-history.md` §0zj–§0zn.
>
> Раніше: 17.12.2026 — усе до 078 включно, заміряно читанням проду (конектор Supabase). 078 накочено з дозволу власника: сухий прогін із `ROLLBACK` → накат файлу через `execute_sql` → рядки 80–84 `verify_release.sql` ✅ (запис — `docs/migrations-history.md` §0zi).

**Як накочувати.** Один файл — `supabase/RELEASE.sql` (048–086; ідемпотентний, атомарний; наприкінці сам показує таблицю `verify_release.sql` — усі пункти мусять бути ✅). Через конектор Supabase — `execute_sql` із вмістом файлу, **не** `apply_migration` (історія міграцій у проді порожня: запис однієї версії зламав би майбутній baseline у `migrate.yml`). Перед накатом — сухий прогін у транзакції з `ROLLBACK`; будь-яка зміна проду — лише з явного дозволу власника.

**Порядок деплою** конкретної міграції (чи можна фронт раніше) — у її записі: поки вона не накочена — тут, накочені — у `docs/migrations-history.md`. Клієнт толерує відсутність міграцій з опційними колонками (`OPTIONAL_COLUMNS`, ретраї на 42703/PGRST205), але не будь-якої.

**Історія кожної міграції** (що лікує, чому такий порядок, які були інциденти) — `docs/migrations-history.md`. Нова міграція ⇒ запис там; лише поки вона чекає на накат — ще й тут. Після міграції не забудь перезняти знімок схеми (див. «Клієнт ↔ схема»).
