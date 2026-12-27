import { describe, it, expect } from 'vitest'
import { readFileSync, readdirSync } from 'node:fs'
import { resolve } from 'node:path'

/**
 * КОНТРАКТ RPC ↔ КЛІЄНТ.
 *
 * Три з пʼяти останніх раундів мали дефект саме цього класу, і нічого в репо
 * його не перевіряло: міграція міняє форму JSON, клієнт читає старі ключі,
 * TypeScript мовчить (це `JSONB` з БД, а не типізований рядок), тести мовчать
 * (мок віддає фікстуру, написану під клієнт). Екран просто рендериться
 * порожнім — без падіння, без ErrorBoundary, без жодного сигналу.
 *
 * Найгірший випадок був щойно: 050 перейменувала `type`→`kind`,
 * `database`→`db` і викинула `owner_first`/`status`. Гостьовий екран —
 * ПЕРШИЙ, який бачить запрошена людина — показав би сірий безіменний тайл і
 * обірване речення «…надає вам доступ до:».
 *
 * Гард джерельний за потребою: рантаймом його не закрити, бо e2e ганяються
 * проти мока, а мережі до Supabase з цього середовища немає.
 */

const MIG = resolve(process.cwd(), 'supabase/migrations')
const SRC = resolve(process.cwd(), 'src')

/** Остання (за номером) міграція, що визначає функцію — вона й діє в БД. */
function lastDefinitionOf(fn: string): string {
  const files = readdirSync(MIG).filter((f) => f.endsWith('.sql')).sort()
  let body = ''
  for (const f of files) {
    const src = readFileSync(resolve(MIG, f), 'utf8')
    const at = src.search(new RegExp(`CREATE (OR REPLACE )?FUNCTION ${fn}\\b`))
    if (at === -1) continue
    const end = src.indexOf('$$;', at)
    body = src.slice(at, end === -1 ? undefined : end)
  }
  return body
}

/**
 * Ключі верхнього рівня — ОКРЕМО ПО КОЖНІЙ ГІЛЦІ.
 *
 * Перша версія брала ОБʼЄДНАННЯ і через це була вакуумною: я перейменував
 * `type`→`kind` лише в db-гілці, а гард лишився зеленим, бо `type` далі
 * зустрічався в property-гілці. Але клієнт отримує РІВНО ОДНУ гілку — і
 * порожній екран дає саме та, у якій ключа бракує.
 */
function branchKeys(body: string): Record<string, string>[] {
  const branches: Record<string, string>[] = []
  for (const m of body.matchAll(/SELECT jsonb_build_object\(([\s\S]*?)INTO v_result/g)) {
    const keys: Record<string, string> = {}
    let depth = 0
    for (const line of m[1].split('\n')) {
      if (depth === 0) {
        const k = line.match(/^\s*'([a-z_]+)'\s*,\s*(.*)$/)
        if (k) keys[k[1]] = k[2].trim()
      }
      depth += (line.match(/\(/g) ?? []).length - (line.match(/\)/g) ?? []).length
      if (depth < 0) depth = 0
    }
    branches.push(keys)
  }
  return branches
}

describe('get_guest_property_preview: форма JSON збігається з тим, що читає екран', () => {
  const body = lastDefinitionOf('get_guest_property_preview')

  it('останнє визначення функції знайдено', () => {
    expect(body.length, 'функцію не знайдено — гард застарів').toBeGreaterThan(200)
  })

  const screen = readFileSync(resolve(SRC, 'screens/GuestDatabaseScreen.tsx'), 'utf8')
  // Що екран дістає з відповіді RPC.
  const read = new Set<string>()
  for (const m of screen.matchAll(/guestPreview[?.]*\.([a-z_]+)/g)) read.add(m[1])
  // Ці ключі належать ОДНІЙ гілці кожен — вимагати їх від обох було б
  // неправдою про контракт. Форма реальна така:
  //   лінк на обʼєкт → property
  //   лінк на базу   → database + properties
  const PER_BRANCH = ['property', 'properties', 'database']
  const ALWAYS = [...read].filter((k) => !PER_BRANCH.includes(k))

  it('КОЖНА гілка віддає ключі, які екран читає безумовно', () => {
    const branches = branchKeys(body)
    expect(branches.length, 'гілок не розібрано').toBeGreaterThan(1)
    branches.forEach((keys, i) => {
      const missing = ALWAYS.filter((k) => !(k in keys))
      expect(missing,
        `гілка ${i + 1} не віддає ${missing.join(',')} — екран рендериться порожнім. Є: ${Object.keys(keys).join(',')}`)
        .toEqual([])
    })
  })

  it('гілки віддають рівно ту форму, яку екран розбирає по `type`', () => {
    // `GuestDatabaseScreen` гілкується на `type === 'property'`, тож форма
    // мусить точно відповідати: інакше половина екрана мовчки порожня.
    const shapes = branchKeys(body).map((keys) => ({
      type: (keys.type ?? '').replace(/[',]/g, '').trim(),
      has: PER_BRANCH.filter((k) => k in keys).sort().join('+'),
    }))
    expect(shapes.find((x) => x.type === 'property')?.has,
      'гілка обʼєкта мусить нести саме `property`').toBe('property')
    expect(shapes.find((x) => x.type === 'database')?.has,
      'гілка бази мусить нести `database` і `properties`').toBe('database+properties')
  })

  it('ВКЛАДЕНІ ключі теж збігаються — екран читає саме їх', () => {
    // Верхній рівень — half of the contract. Екран дістає `p.db_color`,
    // `d.type` тощо ВСЕРЕДИНІ `property`/`database`; зникнення такого ключа
    // так само дає порожнє місце в UI без жодного сигналу, а гард на
    // верхньому рівні цього не бачить у принципі.
    const nested = new Set<string>()
    for (const m of screen.matchAll(/\b[pd]\??\.([a-z_]+)/g)) nested.add(m[1])
    // Поля з інших змінних того ж імені (публічне превʼю) сюди не належать.
    //
    // Обидві області ітеруються як `p`, тож текстово вони нерозрізненні —
    // фільтр іменний. `property_*` покриває більшість полів `PreviewRow`;
    // `owner_currency` — виняток, який НЕ має цього префікса, хоч належить
    // тій самій відповіді `get_public_db_preview` (додана міграцією 040).
    const OTHER_SCOPE = /^(property_|owner_currency$)/
    const want = [...nested].filter((k) => !OTHER_SCOPE.test(k))

    // Усі ключі, які функція кладе будь-де всередині вкладених обʼєктів.
    const have = new Set<string>()
    for (const m of body.matchAll(/'([a-z_]+)'\s*,\s*[a-z]\./g)) have.add(m[1])

    const missing = want.filter((k) => !have.has(k))
    expect(missing,
      `екран читає вкладені ключі, яких функція не віддає: ${[...have].join(',')}`)
      .toEqual([])
  })

  it('вибірка не порожня — інакше гард вакуумний', () => {
    expect(read.size, 'екран нічого не читає з guestPreview: регекс застарів').toBeGreaterThan(3)
    for (const keys of branchKeys(body)) {
      expect(Object.keys(keys).length, 'ключів у гілці не розібрано').toBeGreaterThan(2)
    }
  })
})

/**
 * ФІКСТУРИ e2e ↔ СПРАВЖНЯ ФУНКЦІЯ.
 *
 * Гарди вище звіряють міграцію з КЛІЄНТОМ. Цей — міграцію з МОКАМИ e2e, і
 * прогалина тут не теоретична: фікстура `get_guest_property_preview` у двох
 * спеках була ПЛОСКА (`property_name`, `owner_name`), а функція (050) віддає
 * вкладений `property`. Екран запрошення рендерився порожнім квадратом без
 * назви, а тести були зелені, бо питали лише заголовок «Запрошення» — тобто
 * перша точка контакту гостя не перевірялась НІКОЛИ (аудит станів, 12/2026).
 *
 * Правило: кожен snake_case-ключ у мок-відповіді RPC мусить існувати у
 * відповіді функції — у `RETURNS TABLE(...)` або в її `jsonb_build_object`.
 * Ключ, якого функція не віддає, — вигадка фікстури: клієнт, що читає його,
 * пройде тест і зламається в проді.
 */
describe('фікстури RPC у e2e мають форму справжньої функції', () => {
  const E2E = resolve(process.cwd(), 'tests/e2e')
  // Опції `route.fulfill` і тіло ПОМИЛКИ PostgREST (`code`/`message` при 4xx) —
  // не поля відповіді функції.
  const NOT_PAYLOAD = new Set(['status', 'body', 'headers', 'timeout', 'code', 'message', 'details', 'hint'])

  function returnedKeys(body: string): Set<string> | null {
    const table = body.match(/RETURNS TABLE\s*\(([\s\S]*?)\)\s*(LANGUAGE|AS|SECURITY|STABLE)/i)
    if (table) return new Set([...table[1].matchAll(/([a-z_][a-z0-9_]*)\s+[a-z]/gi)].map((m) => m[1].toLowerCase()))
    if (/RETURNS JSONB/i.test(body)) return new Set([...body.matchAll(/'([a-z_][a-z0-9_]*)'\s*,/g)].map((m) => m[1]))
    return null
  }

  function fixtures(): { file: string; fn: string; keys: string[] }[] {
    const out: { file: string; fn: string; keys: string[] }[] = []
    const walk = (dir: string) => {
      for (const e of readdirSync(dir, { withFileTypes: true })) {
        const p = resolve(dir, e.name)
        if (e.isDirectory()) { walk(p); continue }
        if (!e.name.endsWith('.ts')) continue
        const src = readFileSync(p, 'utf8')
        for (const m of src.matchAll(/rest\/v1\/rpc\/([a-z_]+)'/g)) {
          let depth = 1
          let i = (m.index ?? 0) + m[0].length
          for (; i < src.length && depth > 0; i++) {
            if (src[i] === '(') depth++
            else if (src[i] === ')') depth--
          }
          const block = src.slice((m.index ?? 0) + m[0].length, i)
          const keys = [...block.matchAll(/[{,]\s*([a-z][a-z0-9_]*)\s*:/g)].map((k) => k[1]).filter((k) => !NOT_PAYLOAD.has(k))
          out.push({ file: e.name, fn: m[1], keys })
        }
      }
    }
    walk(E2E)
    return out
  }

  it('кожен ключ мок-відповіді є у відповіді функції', () => {
    const bad: string[] = []
    for (const { file, fn, keys } of fixtures()) {
      const allowed = returnedKeys(lastDefinitionOf(fn))
      if (!allowed) continue
      for (const k of keys) if (!allowed.has(k)) bad.push(`${file}: ${fn} → ${k}`)
    }
    expect([...new Set(bad)]).toEqual([])
  })

  it('вибірка не порожня — інакше гард вакуумний', () => {
    const all = fixtures().filter(({ fn }) => returnedKeys(lastDefinitionOf(fn)))
    expect(all.length).toBeGreaterThanOrEqual(30)
    expect(all.reduce((n, f) => n + f.keys.length, 0)).toBeGreaterThanOrEqual(150)
  })
})
