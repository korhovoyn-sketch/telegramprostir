#!/usr/bin/env node
/**
 * Ваги спеків для `e2e-shard-files.js`: реальні тривалості з логів CI.
 *
 *   gh api repos/<repo>/actions/jobs/<id>/logs > shard1.log   # по логу на шард
 *   node scripts/e2e-shard-weights.js [--out файл] [--source "підпис"] shard1.log shard2.log …
 *
 * Джерело — рядки `list`-репортера Playwright (він працює в CI поруч із blob-ом):
 *   ✓  14 [iphone-se] › tests/e2e/export-run.spec.ts:277:5 › назва тесту (4.9s)
 * Артефакти CI (blob-звіти) з пісочниці недоступні — хост сховища закритий проксі, —
 * а логи завершених завдань доступні, і тривалість у них та сама.
 *
 * Вага файлу = сума тривалостей усіх його тестів, ✓ і ✘ разом: повторна спроба теж
 * коштує часу раннера, тож нестабільний спек ВАЖЧИЙ, і це правильно для балансу.
 * Старі числа псують лише баланс, не покриття — оновлювати треба, коли шарди
 * помітно розійшлись у часі (побачити це можна у вкладці Actions), а не за графіком.
 */
'use strict'
const fs = require('node:fs')
const path = require('node:path')

const DEFAULT_OUT = path.resolve(__dirname, '../tests/e2e/shard-weights.json')

// Префікс (мітка часу GitHub) необовʼязковий — локальний лог його не має.
const LINE = /^\S*\s+[✓✘]\s+\d+\s+\[[^\]]+\]\s+›\s+(?:tests\/e2e\/)?([^:\s]+):\d+:\d+\s+›\s+.*\((\d+(?:\.\d+)?)(ms|s|m)\)(?:\s+\(retry #\d+\))?\s*$/

const toSeconds = (v, unit) => (unit === 'ms' ? v / 1000 : unit === 'm' ? v * 60 : v)

/** Текст логів → { файл: секунди } і кількість розпізнаних рядків-тестів. */
function parseDurations(text) {
  const seconds = {}
  let lines = 0
  for (const line of text.split('\n')) {
    const m = LINE.exec(line.replace(/\r$/, ''))
    if (!m) continue
    lines++
    seconds[m[1]] = (seconds[m[1]] ?? 0) + toSeconds(Number(m[2]), m[3])
  }
  return { seconds, lines }
}

function main(argv) {
  let out = DEFAULT_OUT
  let source = ''
  const logs = []
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--out') out = path.resolve(argv[++i])
    else if (argv[i] === '--source') source = argv[++i]
    else logs.push(argv[i])
  }
  if (logs.length === 0) throw new Error('usage: e2e-shard-weights.js [--out файл] [--source підпис] <лог>…')

  const total = {}
  let tests = 0
  for (const f of logs) {
    const { seconds, lines } = parseDurations(fs.readFileSync(f, 'utf8'))
    tests += lines
    for (const [file, s] of Object.entries(seconds)) total[file] = (total[file] ?? 0) + s
  }
  if (tests === 0) throw new Error('у логах не знайдено жодного рядка тесту — це точно логи `list`-репортера?')

  const sorted = Object.fromEntries(
    Object.entries(total).sort(([a], [b]) => (a < b ? -1 : 1)).map(([f, s]) => [f, Math.round(s * 10) / 10]),
  )
  const doc = {
    _about: 'Приблизна тривалість спеків (с) для балансування шардів CI — scripts/e2e-shard-files.js. ' +
      'Не гард: застарілі числа псують лише баланс, не покриття. Оновлення — scripts/e2e-shard-weights.js.',
    source: source || `логи: ${logs.map((l) => path.basename(l)).join(', ')}`,
    seconds: sorted,
  }
  fs.writeFileSync(out, JSON.stringify(doc, null, 1) + '\n')
  const sum = Object.values(sorted).reduce((a, b) => a + b, 0)
  console.log(`${Object.keys(sorted).length} спеків, ${tests} тестів, ${Math.round(sum)} с → ${out}`)
}

if (require.main === module) {
  try { main(process.argv.slice(2)) } catch (e) { console.error(e.message); process.exit(1) }
}

module.exports = { parseDurations }
