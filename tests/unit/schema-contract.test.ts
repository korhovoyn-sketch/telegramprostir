import { describe, it, expect } from 'vitest'
import { readFileSync, readdirSync } from 'node:fs'
import { resolve, relative, sep } from 'node:path'
import { OPTIONAL_COLUMNS } from '@/lib/optionalColumns'
import {
  checkSchemaContract, evalConst, evalObjectEntries, parseSelect, splitTop, MIN_REASON,
  type Schema, type Src,
} from './helpers/schemaContract'

/**
 * КЛІЄНТ ↔ СХЕМА: усі `select`, фільтри, тіла запису й RPC проти знімка схеми.
 *
 * До цього гарда зі справжньою схемою звіряли три списки колонок із дванадцяти
 * (USER_COLUMNS, DB_COLUMNS, RENT_PAYMENT_COLUMNS — у scripts/verify-migrations.sh),
 * решта дев'ять констант і вісімдесят інлайнових `.select('…')` не перевірялись
 * ніким. А невідома колонка — це 400 на ВЕСЬ запит: так у проді «не зберігалось
 * нічого» до накату 064, і мок-харнес цього не бачив — він віддає фікстуру.
 *
 * Правда про схему — supabase/schema-snapshot.json. Стенд міграцій
 * (scripts/verify-migrations.sh) знімає її зі справжньої бази й вимагає
 * збігу БАЙТ У БАЙТ, тож вона не може протухнути: нова колонка без перезйомки
 * валить стенд, а перезйомка — це
 *
 *     UPDATE_SCHEMA_SNAPSHOT=1 bash scripts/verify-migrations.sh
 *
 * Сам перевіряльник — tests/unit/helpers/schemaContract.ts; нижче він
 * спершу ФАЛЬСИФІКУЄТЬСЯ на підкинутих дефектах (інакше зелене «знахідок немає»
 * не відрізнити від «перевіряльник нічого не бачить»), і лише потім ганяється
 * по справжньому коду.
 */

const ROOT = process.cwd()
const schema: Schema = JSON.parse(readFileSync(resolve(ROOT, 'supabase/schema-snapshot.json'), 'utf8'))

function walk(dir: string, acc: string[] = []): string[] {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = resolve(dir, e.name)
    if (e.isDirectory()) walk(p, acc)
    else if (/\.tsx?$/.test(e.name)) acc.push(p)
  }
  return acc
}

function realSources(): Src[] {
  const files = [...walk(resolve(ROOT, 'src')), ...walk(resolve(ROOT, 'supabase/functions'))]
  return files
    .map((f) => relative(ROOT, f).split(sep).join('/'))
    // Застарілий «автогенерований» файл типів: ніде не імпортується в src
    // (див. changelog), тож перевіряти нічого — там немає запитів.
    .filter((p) => p !== 'src/types/supabase.ts')
    .map((path) => ({ path, text: readFileSync(resolve(ROOT, path), 'utf8') }))
}

// ── Мініатюрна схема для фальсифікації перевіряльника ───────────────────────
const mini: Schema = {
  tables: {
    items: ['created_at', 'id', 'name', 'owner_id', 'status'],
    owners: ['id', 'name'],
    notes: ['id', 'item_id', 'owner_id', 'text'],
  },
  fks: [
    { table: 'items', columns: ['owner_id'], ref: 'owners' },
    { table: 'notes', columns: ['item_id'], ref: 'items' },
    { table: 'notes', columns: ['owner_id'], ref: 'owners' },
  ],
  functions: {
    do_it: [{ args: ['p_kind', 'p_token'], required: ['p_token'] }],
    ping: [{ args: [], required: [] }],
  },
}

const run = (files: Record<string, string>, s: Schema = mini) =>
  checkSchemaContract(Object.entries(files).map(([path, text]) => ({ path, text })), s)
const msgs = (files: Record<string, string>, s: Schema = mini) => run(files, s).findings.map((f) => f.message)

describe('перевіряльник: ловить підкинуті дефекти', () => {
  it('чиста вибірка з вкладеним вибором і фільтрами — без знахідок', () => {
    const { findings, stats } = run({
      'src/a.ts': `
        const q = await supabase.from('items')
          .select('id, name, owner:owners(id,name)')
          .eq('status', 'x').order('created_at').in('id', ids)`,
    })
    expect(findings).toEqual([])
    // антивакуум: перевіряльник справді дійшов до колонок
    expect(stats.chains).toBe(1)
    expect(stats.embeds).toBe(1)
    expect(stats.columns).toBeGreaterThanOrEqual(6)
  })

  it('невідома колонка в літералі select', () => {
    expect(msgs({ 'src/a.ts': `supabase.from('items').select('id,nope')` })).toEqual(['select: «items» не має колонки «nope»'])
  })

  it('колонка в КОНСТАНТІ з іншого файлу (імпорт через @/)', () => {
    const m = msgs({
      'src/lib/cols.ts': `export const COLS = 'id,name,landlord'`,
      'src/a.ts': `import { COLS } from '@/lib/cols'\nsupabase.from('items').select(COLS)`,
    })
    expect(m).toEqual(['select: «items» не має колонки «landlord»'])
  })

  it('обидві гілки умовного виразу `pre ? A : B`', () => {
    const m = msgs({
      'src/a.ts': `
        const GOOD = 'id,name'
        const BAD = 'id,ghost'
        function f(pre: boolean) { return supabase.from('items').select(pre ? GOOD : BAD) }`,
    })
    expect(m).toEqual(['select: «items» не має колонки «ghost»'])
  })

  it('шаблон `${A}, ${B}` і виклик stripOptionalSelect', () => {
    const m = msgs({
      'src/a.ts': `
        const A = 'id,name'
        const REL = 'owner:owners(id,missing)'
        supabase.from('items').select(\`\${A}, \${REL}\`)
        supabase.from('items').select(stripOptionalSelect(\`\${A}, \${REL}\`))`,
    })
    // два ОКРЕМІ оператори — дві знахідки (ключ дедупу містить рядок)
    expect(m).toEqual([
      'select: «owners» не має колонки «missing»',
      'select: «owners» не має колонки «missing»',
    ])
  })

  it('вкладений вибір: невідома таблиця, відсутній FK, двозначний FK', () => {
    expect(msgs({ 'src/a.ts': `supabase.from('items').select('id,x:ghosts(id)')` })[0]).toMatch(/ні таблиця, ні колонка-FK/)
    // lonely існує, але жодного FK з items немає — PostgREST не знайде звʼязку
    expect(msgs({ 'src/a.ts': `supabase.from('items').select('id,lonely(id)')` }, {
      ...mini,
      tables: { ...mini.tables, lonely: ['id'] },
    })[0]).toMatch(/немає звʼязку \(FK\) між «items» і «lonely»/)
    const amb = msgs({ 'src/a.ts': `supabase.from('notes').select('id,owners(id)')` }, {
      ...mini,
      fks: [...mini.fks, { table: 'notes', columns: ['text'], ref: 'owners' }],
    })
    expect(amb[0]).toMatch(/PGRST201/)
    // підказка `!колонка` знімає двозначність
    expect(msgs({ 'src/a.ts': `supabase.from('notes').select('id,owners!owner_id(id)')` }, {
      ...mini,
      fks: [...mini.fks, { table: 'notes', columns: ['text'], ref: 'owners' }],
    })).toEqual([])
  })

  it('вкладений вибір через колонку-FK: `owner:owner_id(...)`', () => {
    expect(msgs({ 'src/a.ts': `supabase.from('items').select('id,owner:owner_id(id,name)')` })).toEqual([])
    expect(msgs({ 'src/a.ts': `supabase.from('items').select('id,owner:owner_id(id,zzz)')` })).toEqual(['select: «owners» не має колонки «zzz»'])
  })

  it('фільтри: eq/in/order, `or(...)`, `match({...})`, шлях через вкладений вибір', () => {
    const m = msgs({
      'src/a.ts': `
        supabase.from('items').select('id').eq('badEq', 1)
        supabase.from('items').select('id').order('badOrder')
        supabase.from('items').select('id').or('status.eq.a,and(name.eq.b,badOr.eq.c)')
        supabase.from('items').select('id').match({ status: 'a', badMatch: 1 })
        supabase.from('items').select('id,owner:owners(id)').eq('owner.badNested', 1)
        supabase.from('items').select('id,owner:owners(id)').eq('owner.name', 'ok')`,
    })
    expect(m).toEqual([
      'фільтр: «items» не має колонки «badEq»',
      'фільтр: «items» не має колонки «badOrder»',
      'фільтр: «items» не має колонки «badOr»',
      'фільтр: «items» не має колонки «badMatch»',
      'фільтр: «owners» не має колонки «badNested»',
    ])
  })

  it('тіло запису: літерал, масив, shorthand, spread зі змінної, onConflict', () => {
    const m = msgs({
      'src/a.ts': `
        const base = { name: 'a', baseBad: 1 }
        supabase.from('items').insert({ name: 'a', badInsert: 1 })
        supabase.from('items').insert([{ name: 'a' }, { badArr: 1 }])
        const status = 's'
        supabase.from('items').update({ status, shortBad })
        supabase.from('items').update({ ...base })
        supabase.from('items').upsert({ id: 'x' }, { onConflict: 'id,badConflict' })`,
    })
    expect(m).toEqual([
      'insert: «items» не має колонки «badInsert»',
      'insert: «items» не має колонки «badArr»',
      'update: «items» не має колонки «shortBad»',
      'update: «items» не має колонки «baseBad»',
      'upsert onConflict: «items» не має колонки «badConflict»',
    ])
  })

  it('невідома таблиця; storage.from і Array.from — НЕ таблиці', () => {
    expect(msgs({ 'src/a.ts': `supabase.from('ghosts').select('id')` })).toEqual(['таблиці «ghosts» немає в схемі'])
    const ok = run({
      'src/a.ts': `
        supabase.storage.from('photos').upload('p', f)
        Array.from(xs).map((x) => x)
        Array.from({ length: 3 }, (_, i) => i)`,
    })
    expect(ok.findings).toEqual([])
    expect(ok.stats.chains).toBe(0)
  })

  it('RPC: невідома функція, невідомий аргумент, бракує обовʼязкового', () => {
    const m = msgs({
      'src/a.ts': `
        supabase.rpc('ghost', { p_token: 1 })
        supabase.rpc('do_it', { p_token: 1, p_bad: 2 })
        supabase.rpc('do_it', { p_kind: 'x' })
        supabase.rpc('do_it', { p_token: 1 })
        supabase.rpc('ping')`,
    })
    expect(m).toHaveLength(3)
    expect(m[0]).toBe('rpc: функції «ghost» немає в схемі')
    expect(m[1]).toMatch(/rpc «do_it»: аргументи \{p_token, p_bad\}/)
    expect(m[2]).toMatch(/rpc «do_it»: аргументи \{p_kind\}/)
  })

  it('нерозв\'язне — ЗНАХІДКА, а не мовчазний пропуск (параметр, невідомий виклик)', () => {
    const m = msgs({
      'src/a.ts': `
        function f(columns: string) { return supabase.from('items').select(columns) }
        function g(t: string) { return supabase.from(t).select('id') }
        function h(col: string) { return supabase.from('items').select('id').eq(col, 1) }
        supabase.from('items').select(someCall())`,
    })
    expect(m).toHaveLength(4)
    for (const x of m) expect(x).toMatch(/не розв'язується статично/)
  })

  it('маркер schema-ok: з причиною знімає знахідку; без причини — ні', () => {
    const reason = 'таблицю й колонки задає конфіг kind, пару звіряє окремий тест'
    expect(reason.length).toBeGreaterThanOrEqual(MIN_REASON)
    const ok = run({
      'src/a.ts': `
        function f(columns: string) {
          // schema-ok: ${reason}
          return supabase.from('items').select(columns)
        }`,
    })
    expect(ok.findings).toEqual([])
    expect(ok.stats.marked).toBe(1)
    const short = msgs({
      'src/a.ts': `
        function f(columns: string) {
          // schema-ok: ок
          return supabase.from('items').select(columns)
        }`,
    })
    expect(short).toHaveLength(1)
    expect(short[0]).toMatch(/маркер schema-ok: без причини/)
  })

  it('обʼєктні літерали: `KIND[kind]` і `COPY()[kind].table` розгортаються на всі ключі', () => {
    const code = (extra: string) => `
      const KIND_TABLE: Record<string, string> = { a: 'items', b: 'owners' }
      function f(kind: string) { return supabase.from(KIND_TABLE[kind]).select('${extra}') }`
    // колонка `name` є в обох таблицях → чисто; `status` лише в items → знахідка для owners
    expect(msgs({ 'src/a.ts': code('id,name') })).toEqual([])
    expect(msgs({ 'src/a.ts': code('id,status') })).toEqual(['select: «owners» не має колонки «status»'])
    const viaCall = msgs({
      'src/a.ts': `
        const COPY = () => ({ x: { table: 'items' }, y: { table: 'ghosts' } })
        function f(kind: 'x' | 'y') { const c = COPY()[kind]; return supabase.from(c.table).select('id') }`,
    })
    expect(viaCall).toEqual(['таблиці «ghosts» немає в схемі'])
  })

  it('`rel(count)` у вкладеному виборі — агрегат, а не колонка; верхній `count` — колонка', () => {
    expect(msgs({ 'src/a.ts': `supabase.from('owners').select('id,items(count)')` })).toEqual([])
    expect(msgs({ 'src/a.ts': `supabase.from('items').select('id,count')` })).toEqual(['select: «items» не має колонки «count»'])
  })

  it('`.or([...].join(","))` із введенням користувача: колонки читаються, значення — ні', () => {
    const m = msgs({
      'src/a.ts': `
        function f(pattern: string) {
          const like = \`%\${pattern}%\`
          return supabase.from('items').select('id')
            .or([\`name.ilike.\${like}\`, \`status.ilike.\${like}\`, \`ghost.ilike.\${like}\`].join(','))
        }`,
    })
    expect(m).toEqual(['фільтр: «items» не має колонки «ghost»'])
    // колонка, що сама залежить від рантайму, — знахідка, а не мовчазний пропуск
    const dyn = msgs({ 'src/a.ts': 'function f(c: string) { return supabase.from(\'items\').select(\'id\').or(`${c}.eq.1`) }' })
    expect(dyn).toHaveLength(1)
    expect(dyn[0]).toMatch(/колонка у виразі \.or\(\)/)
  })

  it('parseSelect/splitTop: аліаси, касти, JSON-стрілки, spread, підказки', () => {
    expect(splitTop('a,b(c,d),e')).toEqual(['a', 'b(c,d)', 'e'])
    expect(parseSelect('x:id, y::text, j->>k, *, ...rel(a), al:rel!inner(b), r!fk!inner(c)')).toEqual([
      { kind: 'col', name: 'id' },
      { kind: 'col', name: 'y' },
      { kind: 'col', name: 'j' },
      { kind: 'star' },
      { kind: 'embed', alias: null, rel: 'rel', hinted: false, inner: 'a' },
      { kind: 'embed', alias: 'al', rel: 'rel', hinted: false, inner: 'b' },
      { kind: 'embed', alias: null, rel: 'r', hinted: true, inner: 'c' },
    ])
  })

  it('evalConst: константа розгортається через шаблони, умови й імпорти', () => {
    const files: Src[] = [
      { path: 'src/lib/c.ts', text: `export const A = 'a,b'` },
      { path: 'src/x.ts', text: `import { A } from './lib/c'\nconst B = 'c'\nexport const X = \`\${A},\${B}\`` },
    ]
    expect(evalConst(files, mini, 'src/x.ts', 'X')).toEqual(['a,b,c'])
  })
})

describe('знімок схеми', () => {
  it('має всі таблиці й RPC, на які спирається клієнт (антивакуум знімка)', () => {
    for (const t of ['users', 'databases', 'properties', 'rent_payment_records', 'rent_payment_parts', 'tenancies', 'db_activity', 'db_members', 'guest_links', 'property_folders', 'property_photos', 'property_files']) {
      expect(Object.keys(schema.tables), t).toContain(t)
    }
    for (const f of ['record_rent_payment', 'manage_share', 'claim_guest_link', 'get_public_property_preview', 'rate_limit_hit']) {
      expect(Object.keys(schema.functions), f).toContain(f)
    }
    expect(schema.fks.length).toBeGreaterThan(20)
  })

  it('кожна ОПЦІЙНА колонка (OPTIONAL_COLUMNS) існує в повністю накоченій схемі', () => {
    // Ретрай без неї — для бекенду, де міграцію ще не накочено; але схема в
    // репозиторії мусить її мати, інакше «опційна» колонка — це просто помилка.
    const all = new Set(Object.values(schema.tables).flat())
    for (const c of OPTIONAL_COLUMNS) expect(all.has(c), c).toBe(true)
  })
})

describe('явні контракти там, де в коді стоїть `schema-ok:`', () => {
  // AST розв'язує кожен аргумент ПО ОКРЕМОМУ, а в AccessList таблиця, колонки й
  // фільтр залежать від `kind` ЯК ПАРА. Тож пару тримаємо тут: самі рядки беруться
  // З КОДУ (COPY), у тесті лишається лише те, яка колонка фільтрує який kind.
  it('AccessList: пари «таблиця ↔ колонки ↔ імʼя ↔ фільтр» існують у схемі', () => {
    const copy = evalObjectEntries(realSources(), schema, 'src/components/AccessList.tsx', 'COPY')
    expect(copy, 'COPY не розгорнувся — формат конфігу змінився, оновіть перевіряльник').not.toBeNull()
    expect(Object.keys(copy!).sort()).toEqual(['guest', 'team'])
    const filters: Record<string, string[]> = {
      guest: ['property_id', 'db_id', 'created_at'],
      team: ['db_id', 'created_at'],
    }
    for (const [kind, f] of Object.entries(copy!)) {
      const table = f.table?.[0]
      expect(table, `${kind}.table`).toBeTruthy()
      const have = schema.tables[table!]
      expect(have, `таблиця ${table}`).toBeTruthy()
      const wanted = [
        ...(f.columns?.[0] ?? '').split(',').map((c) => c.trim()),
        ...(f.nameCol ?? []),
        ...filters[kind],
        'id', 'status', // дії відкликання/видалення (.eq('id'), update({ status }))
      ]
      expect(wanted.length).toBeGreaterThan(8) // антивакуум: колонки справді розгорнулись
      for (const c of wanted) expect(have, `${kind}: ${table}.${c}`).toContain(c)
    }
  })

  it('useAuth.updateProfile: match.col ∈ {id, tg_id} — обидві є в users', () => {
    expect(schema.tables.users).toEqual(expect.arrayContaining(['id', 'tg_id']))
  })

  it('кожен `schema-ok:` у коді має ПРИЧИНУ і вказує, де ланцюг звіряється', () => {
    const marks = realSources().flatMap((s) =>
      s.text.split('\n').map((line, i) => ({ path: s.path, line: i + 1, m: /schema-ok:\s*(.*)/.exec(line) })).filter((x) => x.m))
    // антивакуум: маркери справді є, інакше «усі з причиною» — порожня істина
    expect(marks.length).toBeGreaterThanOrEqual(2)
    for (const x of marks) {
      expect(x.m![1].trim().length, `${x.path}:${x.line}`).toBeGreaterThanOrEqual(MIN_REASON)
      expect(x.m![1], `${x.path}:${x.line}`).toMatch(/schema-contract\.test\.ts/)
    }
  })
})

describe('РЕАЛЬНИЙ код ↔ схема', () => {
  const { findings, stats } = checkSchemaContract(realSources(), schema)

  it('жодна колонка, таблиця, звʼязок чи RPC не розходяться зі схемою', () => {
    expect(findings.map((f) => `${f.path}:${f.line}  ${f.message}`)).toEqual([])
  })

  it('антивакуум: перевіряльник справді бачить запити (а не мовчить, бо осліп)', () => {
    // Числа заміряні на коді (грудень 2026) з запасом на рефакторинг. Падіння тут
    // означає, що перевіряльник перестав розпізнавати ланцюги — а не що запитів стало менше.
    console.info('schema-contract:', JSON.stringify(stats))
    expect(stats.chains).toBeGreaterThanOrEqual(100)
    expect(stats.selects).toBeGreaterThanOrEqual(80)
    expect(stats.columns).toBeGreaterThanOrEqual(600)
    expect(stats.embeds).toBeGreaterThanOrEqual(10)
    expect(stats.filters).toBeGreaterThanOrEqual(120)
    expect(stats.payloads).toBeGreaterThanOrEqual(15)
    expect(stats.rpcs).toBeGreaterThanOrEqual(20)
  })
})
