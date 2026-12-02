import { defineConfig, devices, type ReporterDescription } from '@playwright/test'
import { IN_SANDBOX, SANDBOX_CHROMIUM } from './tests/e2e/helpers/env'

// Hermetic E2E: a dev server with dummy Supabase env (real network calls are
// intercepted per-test via page.route). No live Supabase/Telegram needed.

// Пісочниця Claude Code на вебі має предвстановлений Chromium поза стандартним
// кешем Playwright — там цей шлях існує і МУСИТЬ використовуватись (playwright
// install у пісочниці заборонений). На CI/локалі шляху немає — Playwright
// резолвить браузер зі свого кешу (npx playwright install --with-deps chromium).
// Наслідок цієї асиметрії для скріншотів — див. `IN_SANDBOX` у helpers/env.ts.
const launchOptions = IN_SANDBOX ? { executablePath: SANDBOX_CHROMIUM } : {}

// CI: шардований прогін (`PW_BLOB=1`, див. ci.yml) пише blob-звіт — окрема робота
// зливає blob-и чотирьох шардів в один HTML. Усі інші CI-прогони (зокрема
// update-snapshots.yml, якому потрібен `playwright-report/` із `-diff.png`)
// лишаються на HTML, як і були.
const ciReporter: ReporterDescription[] = process.env.PW_BLOB
  ? [['blob'], ['list']]
  : [['html', { open: 'never' }], ['list']]
export default defineConfig({
  testDir: './tests/e2e',
  // Замірні спеки (`_*.spec.ts`) не входять у звичайний прогін: вони не гарди, а
  // інструмент — друкують хвилю запитів і кадри, свідомо ганяються з
  // `--workers=1`, і в паралельному прогоні їхні цифри однаково безглузді.
  // Запуск: npx playwright test _perf --workers=1
  testIgnore: process.env.PERF ? [] : ['**/_*.spec.ts'],
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? ciReporter : 'list',
  expect: {
    toHaveScreenshot: {
      // 1% пікселів — запас на дрейф набору шрифтів, не на «майже схоже».
      // Зсув на 3px чи зниклий градієнт дають набагато більшу різницю.
      maxDiffPixelRatio: 0.01,
      // Playwright сам чекає, поки CSS-анімації добіжать, і глушить нескінченні.
      animations: 'disabled',
      caret: 'hide',
    },
  },
  use: {
    baseURL: 'http://localhost:3000',
    screenshot: 'only-on-failure',
    trace: 'on-first-retry',
  },
  projects: [
    {
      name: 'iphone-se',
      use: {
        browserName: 'chromium',
        viewport: { width: 375, height: 667 },
        deviceScaleFactor: 2,
        isMobile: true,
        hasTouch: true,
        userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 15_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.0 Mobile/15E148 Safari/604.1',
        launchOptions,
      },
    },
  ],
  webServer: {
    // CI ганяє тести проти ПРОДАКШН static export (як у Vercel): dev-сервер з
    // on-demand компіляцією на 2-ядерному раннері + паралельні Chromium давали
    // масові таймаути (62/74 падали, /v-статика проходила). Локально/пісочниця —
    // швидкий ітеративний dev.
    command: process.env.CI
      ? 'npm run build && npx serve@14 out -l 3000'
      : 'npm run dev',
    url: 'http://localhost:3000',
    reuseExistingServer: !process.env.CI,
    timeout: 300_000,
    env: {
      NEXT_PUBLIC_SUPABASE_URL: 'http://localhost:9999',
      NEXT_PUBLIC_SUPABASE_ANON_KEY: 'test-anon-key',
    },
  },
})
