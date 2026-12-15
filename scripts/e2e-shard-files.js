#!/usr/bin/env node
/**
 * Розподіл e2e-спеків по шардах CI ЗА ТРИВАЛІСТЮ, а не за кількістю тестів.
 *
 *   node scripts/e2e-shard-files.js <шард 1..N> <N>   → спеки цього шарда, по одному на рядок
 *   node scripts/e2e-shard-files.js --plan <N>        → увесь розподіл JSON-ом (для гарда й діагностики)
 *
 * ЧОМУ НЕ `playwright test --shard=N/M`. Він ділить за КІЛЬКІСТЮ тестів і суцільними
 * шматками алфавітного списку файлів, а тривалість тестів різниться в десятки разів:
 * важкі «обходи екранів» (devices, design-system-runtime, contrast, desktop-layout)
 * лежать поруч в алфавіті. Перший реальний прогін: шард 1 — 149 тестів і 2534 с, шарди
 * 2–4 — теж по 149, але 609/854/712 с. Wall time 22 хв 52 с проти 6,5–8,5 хв — тобто
 * три шарди простоювали, чекаючи на четвертий. У Playwright 1.60 режиму розподілу за
 * тривалістю немає.
 *
 * ЯК ПРАЦЮЄ. Жадібне пакування (LPT): файли за спаданням ваги, кожен — у найменш
 * завантажений шард. Вага — приблизна тривалість спека з `tests/e2e/shard-weights.json`;
 * для спека, якого там ще немає, береться медіана відомих. Усе детерміноване (рівні ваги
 * — за іменем, рівні навантаження — менший індекс), тож чотири завдання CI, кожне зі
 * своїм індексом, незалежно доходять до ОДНОГО розподілу.
 *
 * ІНВАРІАНТ, на якому все стоїть: кожен спек потрапляє рівно в один шард. Саме тому ваги
 * — це лише оцінка: застаріла вага псує баланс, але не покриття, і тому їх не треба
 * тримати «свіжими» під гардом. Покриття перевіряє `tests/unit/e2e-shards.test.ts`.
 *
 * ПОРОЖНІЙ ШАРД — ПОМИЛКА, а не «нічого не робити»: `playwright test` без аргументів
 * запускає ВСІ тести, тобто шард мовчки продублював би весь набір.
 */
'use strict'
const fs = require('node:fs')
const path = require('node:path')

const ROOT = path.resolve(__dirname, '..')
const E2E = path.join(ROOT, 'tests/e2e')
const WEIGHTS = path.join(E2E, 'shard-weights.json')

/**
 * Спеки, які Playwright справді запускає у звичайному прогоні: `*.spec|test.[cm][jt]s[x]`
 * у будь-якій підтеці `tests/e2e`, окрім `_*` — це інструменти замірів
 * (`testIgnore: '**\/_*.spec.ts'` у playwright.config.ts).
 */
function listSpecs(dir = E2E) {
  const out = []
  const walk = (d, rel) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const r = rel ? `${rel}/${e.name}` : e.name
      if (e.isDirectory()) walk(path.join(d, e.name), r)
      else if (/\.(spec|test)\.[cm]?[jt]sx?$/.test(e.name) && !e.name.startsWith('_')) out.push(r)
    }
  }
  walk(dir, '')
  return out.sort()
}

function loadWeights(file = WEIGHTS) {
  return JSON.parse(fs.readFileSync(file, 'utf8')).seconds ?? {}
}

const isWeight = (w) => typeof w === 'number' && Number.isFinite(w) && w > 0

function assignShards(specs, weights, count) {
  const known = specs.map((f) => weights[f]).filter(isWeight).sort((a, b) => a - b)
  const fallback = known.length ? known[Math.floor(known.length / 2)] : 1
  const items = specs
    .map((file) => ({ file, w: isWeight(weights[file]) ? weights[file] : fallback }))
    .sort((a, b) => b.w - a.w || (a.file < b.file ? -1 : a.file > b.file ? 1 : 0))
  const bins = Array.from({ length: count }, () => ({ load: 0, files: [] }))
  for (const it of items) {
    let best = bins[0]
    for (const b of bins) if (b.load < best.load) best = b
    best.files.push(it.file)
    best.load += it.w
  }
  return bins.map((b, i) => ({
    shard: i + 1,
    load: Math.round(b.load),
    files: b.files.sort().map((f) => `tests/e2e/${f}`),
  }))
}

function main(argv) {
  const [a, b] = argv
  if (a === '--plan') {
    const count = Number(b)
    if (!Number.isInteger(count) || count < 1) throw new Error('usage: e2e-shard-files.js --plan <count>')
    process.stdout.write(JSON.stringify(assignShards(listSpecs(), loadWeights(), count), null, 1) + '\n')
    return
  }
  const index = Number(a)
  const count = Number(b)
  if (!Number.isInteger(index) || !Number.isInteger(count) || index < 1 || index > count) {
    throw new Error('usage: e2e-shard-files.js <index 1..count> <count>')
  }
  const shard = assignShards(listSpecs(), loadWeights(), count)[index - 1]
  if (shard.files.length === 0) {
    throw new Error(`шард ${index}/${count} порожній: «playwright test» без аргументів запустив би ВСІ тести`)
  }
  process.stdout.write(shard.files.join('\n') + '\n')
}

if (require.main === module) {
  try { main(process.argv.slice(2)) } catch (e) { console.error(e.message); process.exit(1) }
}

module.exports = { listSpecs, assignShards }
