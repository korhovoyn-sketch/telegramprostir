import { describe, it, expect } from 'vitest'
import { execFileSync } from 'node:child_process'
import { createRequire } from 'node:module'
import { mkdtempSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'

/**
 * ШАРДИ e2e В CI — гарди розподілу.
 *
 * Playwright ділить за КІЛЬКІСТЮ тестів суцільними шматками алфавітного списку, а
 * важкі «обходи екранів» лежать поруч: перший реальний прогін дав шард 1 = 2534 с
 * проти 609/854/712 в інших (22 хв 52 с проти 6,5–8,5). Тому розподіл робить
 * `scripts/e2e-shard-files.js` за вагами (тривалістю), а тут перевіряється те, від
 * чого залежить усе решта: **кожен спек потрапляє рівно в один шард**. Пропущений
 * спек — це e2e, що мовчки перестав бігати, а дубль — зайві хвилини раннера.
 */

const ROOT = process.cwd()
const SHARDS_CLI = join(ROOT, 'scripts/e2e-shard-files.js')
const WEIGHTS_CLI = join(ROOT, 'scripts/e2e-shard-weights.js')

// CJS-скрипти без типів: `createRequire` дає `any` без декларацій і без `allowJs`.
const load = createRequire(import.meta.url)
const { assignShards } = load(SHARDS_CLI) as {
  assignShards: (specs: string[], weights: Record<string, number>, count: number) => Plan
}
const { parseDurations } = load(WEIGHTS_CLI) as {
  parseDurations: (text: string) => { seconds: Record<string, number>; lines: number }
}

type Plan = { shard: number; load: number; files: string[] }[]
const planOf = (n: number): Plan =>
  JSON.parse(execFileSync('node', [SHARDS_CLI, '--plan', String(n)], { encoding: 'utf8' })) as Plan

/**
 * Спеки на диску, знайдені НЕЗАЛЕЖНО від скрипта: ті самі правила, що в Playwright
 * (`*.spec|test.[cm][jt]s[x]`, без `_*` — інструментів замірів із `testIgnore`).
 */
function specsOnDisk(): string[] {
  const out: string[] = []
  const walk = (dir: string, rel: string) => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const r = rel ? `${rel}/${e.name}` : e.name
      if (e.isDirectory()) walk(join(dir, e.name), r)
      else if (/\.(spec|test)\.[cm]?[jt]sx?$/.test(e.name) && !e.name.startsWith('_')) out.push(r)
    }
  }
  walk(join(ROOT, 'tests/e2e'), '')
  return out.sort()
}

describe('розподіл спеків по шардах', () => {
  const disk = specsOnDisk().map((f) => `tests/e2e/${f}`)

  it('антивакуум: на диску справді сотня з гаком спеків, інструменти `_*` не рахуються', () => {
    expect(disk.length).toBeGreaterThanOrEqual(100)
    expect(disk.some((f) => f.split('/').pop()!.startsWith('_'))).toBe(false)
  })

  it.each([1, 2, 3, 4, 5, 8, 13])('кожен спек — рівно в одному шарді (шардів: %i)', (n) => {
    const all = planOf(n).flatMap((s) => s.files)
    // Порівняння МУЛЬТИМНОЖИН: ловить і пропущений спек, і дубль, і чужий файл.
    expect([...all].sort()).toEqual(disk)
  })

  it('при чотирьох шардах жоден не порожній і навантаження зведено до ідеалу', () => {
    const plan = planOf(4)
    expect(plan.map((s) => s.shard)).toEqual([1, 2, 3, 4])
    for (const s of plan) expect(s.files.length, `шард ${s.shard}`).toBeGreaterThanOrEqual(10)
    const total = plan.reduce((a, s) => a + s.load, 0)
    const worst = Math.max(...plan.map((s) => s.load))
    // Було 2534 з 4709 с, тобто 2.15× від ідеалу. Межа 1.15 лишає запас на дискретність
    // файлів, але не дозволяє повернутись до «все важке в першому шарді».
    expect(worst / (total / 4), `навантаження: ${plan.map((s) => s.load).join(', ')}`).toBeLessThan(1.15)
  })

  it('CLI віддає шарду саме його частину плану — так це бачить CI', () => {
    const plan = planOf(4)
    for (const s of plan) {
      const out = execFileSync('node', [SHARDS_CLI, String(s.shard), '4'], { encoding: 'utf8' })
      expect(out.trim().split('\n'), `шард ${s.shard}`).toEqual(s.files)
    }
  })

  it('порожній шард — помилка, а не мовчазний запуск усього набору', () => {
    // `playwright test` без аргументів біжить УСІ тести: порожній список файлів
    // продублював би весь набір у кожному порожньому шарді.
    let err: { status?: number; stderr?: Buffer } = {}
    try { execFileSync('node', [SHARDS_CLI, '200', '200'], { stdio: 'pipe' }) } catch (e) { err = e as typeof err }
    expect(err.status).toBe(1)
    expect(String(err.stderr)).toContain('порожній')
  })

  it('некоректні аргументи — власна помилка з підказкою, а не випадковий TypeError', () => {
    // Просте «кинуло» тут нічого не доводить: без перевірки діапазону індекс 0 чи 5
    // з 4 теж валить скрипт, але на `undefined.files` — випадково, і з незрозумілим
    // повідомленням у логу CI.
    for (const args of [[], ['0', '4'], ['5', '4'], ['x', '4'], ['1.5', '4']]) {
      let err: { status?: number; stderr?: Buffer } = {}
      try { execFileSync('node', [SHARDS_CLI, ...args], { stdio: 'pipe' }) } catch (e) { err = e as typeof err }
      expect(err.status, args.join(' ')).toBe(1)
      expect(String(err.stderr), args.join(' ')).toContain('usage:')
    }
  })
})

describe('assignShards: алгоритм', () => {
  const W = { 'a.spec.ts': 100, 'b.spec.ts': 60, 'c.spec.ts': 50, 'd.spec.ts': 40, 'e.spec.ts': 10 }
  const names = Object.keys(W)

  it('жадібне пакування: важкі файли розходяться, а не лягають в один шард', () => {
    const plan = assignShards(names, W, 2)
    // LPT: a→1, b→2, c→2 (60 < 100), d→1, e→2  ⇒  {a,d} = 140, {b,c,e} = 120.
    expect(plan.map((s) => s.load).sort((x, y) => x - y)).toEqual([120, 140])
  })

  it('детермінований: порядок на вході не міняє результату — і за РІВНИХ ваг теж', () => {
    // Чотири завдання CI рахують розподіл кожне САМЕ, без обміну даними. Якщо за
    // рівних ваг порядок залежить від порядку на вході, вони дійдуть різних
    // розподілів — і якийсь спек побіжить двічі, а якийсь жодного разу.
    const ties = { 'a.spec.ts': 50, 'b.spec.ts': 50, 'c.spec.ts': 50, 'd.spec.ts': 50, 'e.spec.ts': 10 }
    for (const w of [W, ties]) {
      const forward = assignShards(names, w, 3)
      expect(assignShards([...names].reverse(), w, 3)).toEqual(forward)
      expect(assignShards([...names].sort(() => 0.5 - Math.random()), w, 3)).toEqual(forward)
    }
  })

  it('спек без ваги не зникає й не вважається безкоштовним: бере медіану відомих', () => {
    const plan = assignShards([...names, 'new.spec.ts'], W, 2)
    const all = plan.flatMap((s) => s.files)
    expect(all).toContain('tests/e2e/new.spec.ts')
    // медіана {10,40,50,60,100} = 50; сумарне навантаження = 260 + 50
    expect(plan.reduce((a, s) => a + s.load, 0)).toBe(310)
  })

  it('зіпсовані ваги (NaN, мінус, нуль, рядок) не ламають розподіл: ці спеки теж отримують медіану', () => {
    const bad = { ...W, 'x.spec.ts': NaN, 'y.spec.ts': -5, 'z.spec.ts': 0 } as Record<string, number>
    const plan = assignShards([...names, 'x.spec.ts', 'y.spec.ts', 'z.spec.ts'], bad, 2)
    expect(plan.flatMap((s) => s.files).sort()).toEqual([...names, 'x.spec.ts', 'y.spec.ts', 'z.spec.ts'].sort().map((f) => `tests/e2e/${f}`))
    for (const s of plan) expect(Number.isFinite(s.load)).toBe(true)
  })

  it('шардів більше, ніж файлів, — зайві порожні (CLI на них падає, а не біжить)', () => {
    const plan = assignShards(['a.spec.ts'], { 'a.spec.ts': 5 }, 3)
    expect(plan.map((s) => s.files.length)).toEqual([1, 0, 0])
  })
})

describe('ваги спеків (tests/e2e/shard-weights.json)', () => {
  const doc = JSON.parse(readFileSync(join(ROOT, 'tests/e2e/shard-weights.json'), 'utf8')) as {
    seconds: Record<string, number>
  }

  it('ваги — додатні скінченні числа, і вони покривають майже всі спеки', () => {
    const disk = specsOnDisk()
    for (const [f, w] of Object.entries(doc.seconds)) {
      expect(Number.isFinite(w) && w > 0, f).toBe(true)
    }
    const covered = disk.filter((f) => f in doc.seconds).length
    // Нові спеки без ваги — не помилка (вони дістають медіану), але коли їх
    // накопичується більше десятої частини, баланс уже не відповідає дійсності.
    expect(covered / disk.length, 'оновіть ваги: node scripts/e2e-shard-weights.js <логи CI>').toBeGreaterThanOrEqual(0.9)
  })
})

describe('e2e-shard-weights: розбір логів CI', () => {
  const LOG = [
    '2026-12-02T10:15:58.2414235Z Running 4 tests using 2 workers',
    '2026-12-02T10:15:58.2414235Z   ✓  115 [iphone-se] › tests/e2e/public-viewer.spec.ts:201:5 › /v?db network failure shows a retryable error (1.1s)',
    '2026-12-02T10:15:59.0000000Z   ✘  116 [iphone-se] › tests/e2e/a.spec.ts:10:5 › падає (2.5s)',
    '2026-12-02T10:15:59.5000000Z   ✓  117 [iphone-se] › tests/e2e/a.spec.ts:10:5 › падає (retry #1) (900ms)',
    '2026-12-02T10:16:00.0000000Z   ✓  118 [iphone-se] › tests/e2e/b.spec.ts:7:3 › довгий обхід (2.0m)',
    '  ✓  119 [iphone-se] › tests/e2e/a.spec.ts:30:5 › лог без мітки часу (1.0s) (retry #1)',
    '2026-12-02T10:16:01.0000000Z   1 flaky',
    '2026-12-02T10:16:01.0000000Z   ##[group]Run something (3.0s)',
    '',
  ].join('\n')

  it('сумує тривалості по файлах: мс, секунди, хвилини, ✓ і ✘, з міткою часу і без', () => {
    const { seconds, lines } = parseDurations(LOG)
    expect(lines).toBe(5)
    expect(seconds['public-viewer.spec.ts']).toBeCloseTo(1.1)
    // 2.5 (спроба, що впала) + 0.9 + 1.0 — повторні спроби теж коштують часу раннера.
    expect(seconds['a.spec.ts']).toBeCloseTo(4.4)
    expect(seconds['b.spec.ts']).toBeCloseTo(120)
  })

  it('чужі рядки (підсумки, групи, порожні) ігноруються', () => {
    expect(parseDurations('Running 3 tests\n  3 passed (1.2m)\n##[group]x (1s)\n').lines).toBe(0)
  })

  it('CLI пише JSON, відсортований за іменем, а на логах без тестів падає', () => {
    const dir = mkdtempSync(join(tmpdir(), 'e2e-weights-'))
    const log = join(dir, 'shard.log')
    const out = join(dir, 'w.json')
    writeFileSync(log, LOG)
    execFileSync('node', [WEIGHTS_CLI, '--out', out, '--source', 'тест', log])
    const doc = JSON.parse(readFileSync(out, 'utf8')) as { source: string; seconds: Record<string, number> }
    expect(doc.source).toBe('тест')
    expect(Object.keys(doc.seconds)).toEqual(['a.spec.ts', 'b.spec.ts', 'public-viewer.spec.ts'])

    writeFileSync(log, 'порожній лог без жодного тесту\n')
    expect(() => execFileSync('node', [WEIGHTS_CLI, '--out', out, log], { stdio: 'pipe' })).toThrow()
  })
})

describe('CI користується цим розподілом', () => {
  const ci = readFileSync(join(ROOT, '.github/workflows/ci.yml'), 'utf8')

  it('шард біжить за списком файлів зі скрипта, а не за `--shard=N/M`', () => {
    // Повернення до `--shard` нічого не зламало б — просто мовчки повернуло б шард 1
    // у 22 хвилини. Тому це закріплено, а не «очевидне».
    expect(ci).toContain('scripts/e2e-shard-files.js ${{ matrix.shard }} ${{ strategy.job-total }}')
    expect(ci).not.toMatch(/playwright test[^\n]*--shard=/)
  })
})
