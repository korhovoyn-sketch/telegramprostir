import ts from 'typescript'
import { posix } from 'node:path'

/**
 * КЛІЄНТ ГОВОРИТЬ ЗІ СХЕМОЮ ТІЄЮ МОВОЮ — перевірка по вихідному коду.
 *
 * Невідома колонка в `select()`, фільтрі чи тілі запису — це не порожнє поле, а
 * PostgREST 400 на ВЕСЬ запит; невідома функція чи аргумент RPC — PGRST202.
 * Так у проді «не зберігалось нічого» до накату 064: фронт просив колонку, якої
 * ще не було. Мок-харнес e2e цього не бачить за побудовою — він віддає
 * фікстуру, яку написано руками.
 *
 * Тут нічого не виконується: вихідники розбираються компілятором TypeScript, а
 * ПРАВДА ПРО СХЕМУ береться зі знімка (supabase/schema-snapshot.json), який
 * стенд міграцій звіряє зі справжньою базою байт у байт.
 *
 * ЩО ПЕРЕВІРЯЄТЬСЯ (для кожного ланцюга `X.from(t).select|insert|update|
 * upsert|delete(...)…`):
 *   • таблиця існує;
 *   • колонки `select`, включно з вкладеними `alias:table(...)` — і звʼязок
 *     (FK) між таблицями існує, і він ОДНОЗНАЧНИЙ (PGRST201);
 *   • перший аргумент фільтрів (`eq`, `in`, `order`, `or('a.eq.1,…')`, `match`…);
 *   • ключі літерала тіла `insert`/`update`/`upsert` та `onConflict`;
 *   • `rpc('імʼя', {аргументи})`: функція є, аргументи відомі, обовʼязкові задані.
 *
 * СТРОКИ ОБЧИСЛЮЮТЬСЯ, а не лише читаються як літерали: списки колонок у коді —
 * це `const A = '…'`, шаблони `${A}, ${B}`, умовні `pre ? A : B` і імпорти з
 * інших файлів. Невеликий інтерпретатор виразів їх розгортає. Усе, чого він не
 * розв'язує (параметр функції, виклик невідомої функції), — це ЗНАХІДКА, а не
 * мовчазний пропуск: гард, що не бачить половини запитів, гірший за відсутній.
 * Виняток — маркер із причиною поруч із ланцюгом:
 *
 *   // schema-ok: таблицю й колонки задає COPY(kind); пару звіряє schema-contract.test.ts
 *
 * Обʼєктні літерали з рядковими полями теж розгортаються (`c.table`,
 * `KIND_TABLE[kind]` — на всіх можливих ключах); якщо таблиць кілька, кожен
 * аргумент мусить існувати в КОЖНІЙ.
 */

export interface FnSig { args: string[]; required: string[] }
export interface Schema {
  tables: Record<string, string[]>
  fks: { table: string; columns: string[]; ref: string }[]
  functions: Record<string, FnSig[]>
}
export interface Src { path: string; text: string }
export interface Finding { path: string; line: number; message: string }
export interface Stats {
  /** ланцюги `.from(t).select|insert|update|upsert|delete` */
  chains: number
  /** розібрані списки `select` (включно з вкладеними) */
  selects: number
  /** перевірені колонки: select + фільтри + тіло запису */
  columns: number
  embeds: number
  filters: number
  /** перевірені літерали тіла запису */
  payloads: number
  /** тіла, яких не розв'язано (параметр, `rows.map(...)`) — НЕ помилка */
  skippedPayloads: number
  rpcs: number
  /** не розв'язано, але є маркер `schema-ok:` з причиною */
  marked: number
}

const MAX_COMBOS = 256
/** Місце інтерполяції, значення якої відоме лише в рантаймі (пошуковий запит користувача). */
const LOOSE = '\uFFFF'
/** Мінімальна довжина причини в маркері — як у rls-ok: «ок» без причини не причина. */
export const MIN_REASON = 30
const MARK = /schema-ok:\s*(.*)/

const TABLE_METHODS = new Set(['select', 'insert', 'update', 'upsert', 'delete'])
/** Методи фільтра, чий ПЕРШИЙ аргумент — колонка. */
const COL_FIRST = new Set([
  'eq', 'neq', 'gt', 'gte', 'lt', 'lte', 'like', 'ilike', 'is', 'in', 'contains', 'containedBy',
  'overlaps', 'not', 'filter', 'order', 'textSearch', 'isDistinct', 'rangeGt', 'rangeGte', 'rangeLt',
  'rangeLte', 'rangeAdjacent', 'likeAllOf', 'likeAnyOf', 'ilikeAllOf', 'ilikeAnyOf',
])

type Decl = { init: ts.Expression; file: string }
type ObjRef = { obj: ts.ObjectLiteralExpression; file: string }

function unwrap(e: ts.Expression): ts.Expression {
  let cur = e
  for (;;) {
    if (
      ts.isParenthesizedExpression(cur) || ts.isAsExpression(cur) || ts.isNonNullExpression(cur)
      || ts.isTypeAssertionExpression(cur) || ts.isSatisfiesExpression(cur)
    ) cur = cur.expression
    else return cur
  }
}

function uniq<T>(xs: T[]): T[] { return [...new Set(xs)] }

function cross(a: string[], b: string[]): string[] | null {
  if (a.length * b.length > MAX_COMBOS) return null
  const out: string[] = []
  for (const x of a) for (const y of b) out.push(x + y)
  return uniq(out)
}

function bindsName(name: ts.BindingName, wanted: string): boolean {
  if (ts.isIdentifier(name)) return name.text === wanted
  return name.elements.some((el) => !ts.isOmittedExpression(el) && bindsName(el.name, wanted))
}

/** Розбір списку `select=` на верхньому рівні дужок. */
export function splitTop(s: string): string[] {
  const parts: string[] = []
  let depth = 0
  let cur = ''
  for (const ch of s) {
    if (ch === '(') depth++
    else if (ch === ')') depth--
    if (ch === ',' && depth === 0) { parts.push(cur); cur = ''; continue }
    cur += ch
  }
  parts.push(cur)
  return parts.map((p) => p.trim()).filter(Boolean)
}

export type SelItem =
  | { kind: 'star' }
  | { kind: 'col'; name: string }
  | { kind: 'embed'; alias: string | null; rel: string; hinted: boolean; inner: string }

export function parseSelect(s: string): SelItem[] {
  return splitTop(s).map((part): SelItem => {
    if (part === '*') return { kind: 'star' }
    const open = part.indexOf('(')
    if (open === -1) {
      // alias:col::cast, col->json->>key
      let name = part
      const colon = name.indexOf(':')
      if (colon !== -1 && name[colon + 1] !== ':') name = name.slice(colon + 1)
      name = name.split('::')[0].split('->')[0].trim()
      return { kind: 'col', name }
    }
    const close = part.lastIndexOf(')')
    let head = part.slice(0, open).replace(/^\.\.\./, '')
    let alias: string | null = null
    const colon = head.indexOf(':')
    if (colon !== -1) { alias = head.slice(0, colon).trim(); head = head.slice(colon + 1) }
    const [rel, ...hints] = head.split('!')
    return { kind: 'embed', alias, rel: rel.trim(), hinted: hints.some((h) => h && h !== 'inner' && h !== 'left'), inner: part.slice(open + 1, close) }
  })
}

class Contract {
  files = new Map<string, ts.SourceFile>()
  findings: Finding[] = []
  stats: Stats = { chains: 0, selects: 0, columns: 0, embeds: 0, filters: 0, payloads: 0, skippedPayloads: 0, rpcs: 0, marked: 0 }
  private seen = new Set<string>()

  constructor(sources: Src[], private schema: Schema) {
    for (const s of sources) {
      const kind = s.path.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
      this.files.set(s.path, ts.createSourceFile(s.path, s.text, ts.ScriptTarget.Latest, true, kind))
    }
  }

  run() {
    for (const [path, sf] of this.files) {
      const visit = (n: ts.Node) => {
        if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
          const name = n.expression.name.text
          if (name === 'from' && n.arguments.length === 1) this.chain(n, path)
          else if (name === 'rpc' && n.arguments.length >= 1) this.rpc(n, path)
        }
        ts.forEachChild(n, visit)
      }
      visit(sf)
    }
    return { findings: this.findings, stats: this.stats }
  }

  // ── діагностика ──────────────────────────────────────────────────────────
  private add(path: string, node: ts.Node, message: string) {
    const sf = this.files.get(path)!
    const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
    const key = `${path}:${line}:${message}`
    if (this.seen.has(key)) return
    this.seen.add(key)
    this.findings.push({ path, line, message })
  }

  /** Маркер `schema-ok:` у вікні над ланцюгом і в ньому самому. */
  private marker(first: ts.Node, last: ts.Node, path: string): { ok: boolean; short: boolean } {
    const sf = this.files.get(path)!
    const lines = sf.text.split('\n')
    const a = sf.getLineAndCharacterOfPosition(first.getStart(sf)).line
    const b = sf.getLineAndCharacterOfPosition(last.getEnd()).line
    for (let i = Math.max(0, a - 6); i <= b; i++) {
      const m = MARK.exec(lines[i] ?? '')
      if (m) return { ok: true, short: m[1].trim().length < MIN_REASON }
    }
    return { ok: false, short: false }
  }

  // ── розв'язання імен ─────────────────────────────────────────────────────
  private resolveModule(from: string, spec: string): string | null {
    let base: string
    if (spec.startsWith('@/')) base = `src/${spec.slice(2)}`
    else if (spec.startsWith('.')) base = posix.normalize(posix.join(posix.dirname(from), spec))
    else return null
    for (const c of [`${base}.ts`, `${base}.tsx`, `${base}/index.ts`, `${base}/index.tsx`, base]) {
      if (this.files.has(c)) return c
    }
    return null
  }

  private topLevel(name: string, file: string): Decl | 'dynamic' | null {
    const sf = this.files.get(file)
    if (!sf) return null
    for (const st of sf.statements) {
      if (!ts.isVariableStatement(st)) continue
      for (const d of st.declarationList.declarations) {
        if (!bindsName(d.name, name)) continue
        const isConst = (st.declarationList.flags & ts.NodeFlags.Const) !== 0
        return ts.isIdentifier(d.name) && isConst && d.initializer ? { init: d.initializer, file } : 'dynamic'
      }
    }
    return null
  }

  private lookup(name: string, from: ts.Node, file: string): Decl | 'dynamic' | null {
    for (let n: ts.Node | undefined = from; n; n = n.parent) {
      if (ts.isFunctionLike(n) && n.parameters.some((p) => bindsName(p.name, name))) return 'dynamic'
      if ((ts.isForOfStatement(n) || ts.isForInStatement(n) || ts.isForStatement(n))
        && n.initializer && ts.isVariableDeclarationList(n.initializer)
        && n.initializer.declarations.some((d) => bindsName(d.name, name))) return 'dynamic'
      if (ts.isCatchClause(n) && n.variableDeclaration && bindsName(n.variableDeclaration.name, name)) return 'dynamic'
      const stmts = ts.isBlock(n) || ts.isSourceFile(n) || ts.isModuleBlock(n) || ts.isCaseClause(n) || ts.isDefaultClause(n)
        ? n.statements : undefined
      if (!stmts) continue
      for (const st of stmts) {
        if (!ts.isVariableStatement(st)) continue
        for (const d of st.declarationList.declarations) {
          if (!bindsName(d.name, name)) continue
          const isConst = (st.declarationList.flags & ts.NodeFlags.Const) !== 0
          return ts.isIdentifier(d.name) && isConst && d.initializer ? { init: d.initializer, file } : 'dynamic'
        }
      }
    }
    const sf = this.files.get(file)
    if (!sf) return null
    for (const st of sf.statements) {
      if (!ts.isImportDeclaration(st) || !st.importClause?.namedBindings || !ts.isNamedImports(st.importClause.namedBindings)) continue
      for (const el of st.importClause.namedBindings.elements) {
        if (el.name.text !== name) continue
        const target = this.resolveModule(file, (st.moduleSpecifier as ts.StringLiteral).text)
        return target ? this.topLevel((el.propertyName ?? el.name).text, target) : null
      }
    }
    return null
  }

  private prop(obj: ts.ObjectLiteralExpression, key: string): ts.Expression | undefined {
    for (const p of obj.properties) {
      if (ts.isPropertyAssignment(p) && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) && p.name.text === key) return p.initializer
      if (ts.isShorthandPropertyAssignment(p) && p.name.text === key) return p.name
    }
    return undefined
  }

  private allProps(obj: ts.ObjectLiteralExpression): ts.Expression[] {
    const out: ts.Expression[] = []
    for (const p of obj.properties) {
      if (ts.isPropertyAssignment(p)) out.push(p.initializer)
      else if (ts.isShorthandPropertyAssignment(p)) out.push(p.name)
    }
    return out
  }

  /** Обʼєктні літерали, які повертає функція (стрілка з виразом або блок із `return`). */
  fnReturns(fn0: ts.Expression, file: string, depth = 0): ObjRef[] | null {
    const fn = unwrap(fn0)
    if (!ts.isArrowFunction(fn) && !ts.isFunctionExpression(fn)) return null
    if (!ts.isBlock(fn.body)) return this.objs(fn.body, file, depth + 1)
    const rets = fn.body.statements.filter(ts.isReturnStatement).map((r) => r.expression).filter((x): x is ts.Expression => !!x)
    const parts = rets.map((r) => this.objs(r, file, depth + 1))
    return rets.length > 0 && parts.every(Boolean) ? parts.flatMap((p) => p!) : null
  }

  /** Усі обʼєктні літерали, якими може бути вираз. */
  objs(e0: ts.Expression, file: string, depth = 0): ObjRef[] | null {
    if (depth > 12) return null
    const e = unwrap(e0)
    if (ts.isObjectLiteralExpression(e)) return [{ obj: e, file }]
    if (ts.isIdentifier(e)) {
      const d = this.lookup(e.text, e, file)
      return d && d !== 'dynamic' ? this.objs(d.init, d.file, depth + 1) : null
    }
    if (ts.isConditionalExpression(e)) {
      const a = this.objs(e.whenTrue, file, depth + 1)
      const b = this.objs(e.whenFalse, file, depth + 1)
      return a && b ? [...a, ...b] : null
    }
    if (ts.isCallExpression(e) && ts.isIdentifier(e.expression)) {
      const d = this.lookup(e.expression.text, e, file)
      return d && d !== 'dynamic' ? this.fnReturns(d.init, d.file, depth + 1) : null
    }
    if (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) {
      const base = this.objs(e.expression, file, depth + 1)
      if (!base) return null
      const keys = ts.isPropertyAccessExpression(e) ? [e.name.text] : this.strs(e.argumentExpression, file, depth + 1)
      const vals = base.flatMap((o) => (keys ? keys.map((k) => this.prop(o.obj, k)) : this.allProps(o.obj)).filter((x): x is ts.Expression => !!x).map((x) => ({ x, file: o.file })))
      const parts = vals.map((v) => this.objs(v.x, v.file, depth + 1))
      return vals.length > 0 && parts.every(Boolean) ? parts.flatMap((p) => p!) : null
    }
    return null
  }

  /**
   * Усі рядки, якими може бути вираз; null — не розв'язано.
   * `loose`: інтерполяцію, значення якої невідоме (параметр, ввід користувача),
   * замінити місцем-заповнювачем замість провалу — для `.or('col.ilike.${q}')`,
   * де нас цікавлять імена колонок, а не значення.
   */
  strs(e0: ts.Expression, file: string, depth = 0, loose = false): string[] | null {
    if (depth > 12) return null
    const e = unwrap(e0)
    if (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) return [e.text]
    if (ts.isTemplateExpression(e)) {
      let acc: string[] | null = [e.head.text]
      for (const span of e.templateSpans) {
        const v = this.strs(span.expression, file, depth + 1, loose) ?? (loose ? [LOOSE] : null)
        if (!v || !acc) return null
        acc = cross(acc, v)
        if (!acc) return null
        acc = acc.map((s) => s + span.literal.text)
      }
      return acc
    }
    if (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      const l = this.strs(e.left, file, depth + 1, loose)
      const r = this.strs(e.right, file, depth + 1, loose)
      return l && r ? cross(l, r) : null
    }
    if (ts.isConditionalExpression(e)) {
      const a = this.strs(e.whenTrue, file, depth + 1, loose)
      const b = this.strs(e.whenFalse, file, depth + 1, loose)
      return a && b ? uniq([...a, ...b]) : null
    }
    if (ts.isIdentifier(e)) {
      const d = this.lookup(e.text, e, file)
      return d && d !== 'dynamic' ? this.strs(d.init, d.file, depth + 1, loose) : null
    }
    if (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e)) {
      const base = this.objs(e.expression, file, depth + 1)
      if (!base) return null
      const keys = ts.isPropertyAccessExpression(e) ? [e.name.text] : this.strs(e.argumentExpression, file, depth + 1)
      const vals = base.flatMap((o) => (keys ? keys.map((k) => this.prop(o.obj, k)) : this.allProps(o.obj)).filter((x): x is ts.Expression => !!x).map((x) => ({ x, file: o.file })))
      const parts = vals.map((v) => this.strs(v.x, v.file, depth + 1))
      return vals.length > 0 && parts.every(Boolean) ? uniq(parts.flatMap((p) => p!)) : null
    }
    // stripOptionalSelect(X) лише ЗНІМАЄ колонки: підмножина X, перевіряємо X.
    if (ts.isCallExpression(e) && ts.isIdentifier(e.expression) && e.expression.text === 'stripOptionalSelect' && e.arguments.length === 1) {
      return this.strs(e.arguments[0], file, depth + 1, loose)
    }
    // [ 'a', `b${x}` ].join(',') — так збирається `.or(...)`.
    if (ts.isCallExpression(e) && ts.isPropertyAccessExpression(e.expression) && e.expression.name.text === 'join') {
      const arr = unwrap(e.expression.expression)
      if (!ts.isArrayLiteralExpression(arr)) return null
      const sep = e.arguments.length > 0 ? this.strs(e.arguments[0], file, depth + 1, loose) : [',']
      if (!sep || sep.length !== 1) return null
      let acc: string[] | null = ['']
      for (let i = 0; i < arr.elements.length; i++) {
        const part = this.strs(arr.elements[i], file, depth + 1, loose)
        if (!part || !acc) return null
        acc = cross(i === 0 ? acc : acc.map((a) => a + sep[0]), part)
      }
      return acc
    }
    return null
  }

  // ── таблиці, звʼязки, колонки ────────────────────────────────────────────
  private cols(table: string): string[] { return this.schema.tables[table] ?? [] }

  /** Таблиця вкладеного вибору: імʼя таблиці, АБО колонка-FK батька. */
  private relTable(parent: string, rel: string, hinted: boolean): { table: string | null; error?: string } {
    if (this.schema.tables[rel]) {
      const edges = this.schema.fks.filter((f) => (f.table === parent && f.ref === rel) || (f.table === rel && f.ref === parent))
      if (edges.length === 0) return { table: null, error: `немає звʼязку (FK) між «${parent}» і «${rel}» — PostgREST відповість «Could not find a relationship»` }
      if (edges.length > 1 && !hinted) return { table: null, error: `між «${parent}» і «${rel}» ${edges.length} звʼязки без підказки (!колонка) — PostgREST відповість PGRST201` }
      return { table: rel }
    }
    const fk = this.schema.fks.find((f) => f.table === parent && f.columns.length === 1 && f.columns[0] === rel)
    if (fk) return { table: fk.ref }
    return { table: null, error: `«${rel}» — ні таблиця, ні колонка-FK «${parent}»` }
  }

  private checkSelect(sel: string, table: string, node: ts.Node, path: string, aliases?: Map<string, string>, inEmbed = false) {
    this.stats.selects++
    for (const it of parseSelect(sel)) {
      if (it.kind === 'star') continue
      if (it.kind === 'col') {
        // `rel(count)` — агрегат вкладеного вибору, а не колонка.
        if (inEmbed && it.name === 'count' && !this.cols(table).includes('count')) continue
        this.stats.columns++
        if (!this.cols(table).includes(it.name)) this.add(path, node, `select: «${table}» не має колонки «${it.name}»`)
        continue
      }
      this.stats.embeds++
      const r = this.relTable(table, it.rel, it.hinted)
      if (!r.table) { this.add(path, node, `select: ${r.error}`); continue }
      aliases?.set(it.alias ?? it.rel, r.table)
      this.checkSelect(it.inner, r.table, node, path, undefined, true)
    }
  }

  /** Колонка фільтра, можливо шлях `rel.col` через вкладений вибір. */
  private checkFilterCol(raw: string, table: string, node: ts.Node, path: string, aliases: Map<string, string>) {
    this.stats.filters++
    this.stats.columns++
    const parts = raw.split('->')[0].split('.')
    let t = table
    for (let i = 0; i < parts.length - 1; i++) {
      const next = aliases.get(parts[i]) ?? this.relTable(t, parts[i], true).table
      if (!next) { this.add(path, node, `фільтр «${raw}»: «${parts[i]}» не розв'язується у вкладений вибір «${t}»`); return }
      t = next
    }
    const col = parts[parts.length - 1]
    if (!this.cols(t).includes(col)) this.add(path, node, `фільтр: «${t}» не має колонки «${col}»`)
  }

  private orColumns(expr: string): string[] {
    const out: string[] = []
    for (const term of splitTop(expr)) {
      const g = /^(?:not\.)?(and|or)\((.*)\)$/.exec(term)
      if (g) { out.push(...this.orColumns(g[2])); continue }
      out.push(term.split('.')[0])
    }
    return out
  }

  private bodyObjects(arg: ts.Expression, file: string): ts.ObjectLiteralExpression[] | null {
    const e = unwrap(arg)
    if (ts.isObjectLiteralExpression(e)) return [e]
    if (ts.isArrayLiteralExpression(e)) {
      const objs = e.elements.map((x) => unwrap(x as ts.Expression)).filter(ts.isObjectLiteralExpression)
      return objs.length > 0 && objs.length === e.elements.length ? objs : null
    }
    if (ts.isIdentifier(e)) {
      const d = this.lookup(e.text, e, file)
      return d && d !== 'dynamic' ? this.bodyObjects(d.init, d.file) : null
    }
    return null
  }

  private bodyKeys(obj: ts.ObjectLiteralExpression, file: string, depth = 0): string[] {
    const keys: string[] = []
    for (const p of obj.properties) {
      if (ts.isPropertyAssignment(p) && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name) || ts.isNumericLiteral(p.name))) keys.push(p.name.text)
      else if (ts.isShorthandPropertyAssignment(p)) keys.push(p.name.text)
      else if (ts.isSpreadAssignment(p) && depth < 4) {
        const inner = this.bodyObjects(p.expression, file)
        if (inner) for (const o of inner) keys.push(...this.bodyKeys(o, file, depth + 1))
      }
    }
    return keys
  }

  // ── ланцюг .from(t)… ─────────────────────────────────────────────────────
  private chain(from: ts.CallExpression, path: string) {
    const methods: { name: string; call: ts.CallExpression }[] = []
    for (let cur: ts.Node = from; ;) {
      const p: ts.Node | undefined = cur.parent
      if (p && ts.isPropertyAccessExpression(p) && p.expression === cur && p.parent && ts.isCallExpression(p.parent) && p.parent.expression === p) {
        methods.push({ name: p.name.text, call: p.parent })
        cur = p.parent
      } else break
    }
    // `.from(bucket).upload(...)` у storage і `Array.from(x).map(...)` — не таблиці.
    if (methods.length === 0 || !TABLE_METHODS.has(methods[0].name)) return
    this.stats.chains++

    // Маркер = «цей ланцюг динамічний, його перевіряє явний контракт у тесті»:
    // пропускаємо ЦІЛИЙ ланцюг, а не лише нерозв'язне місце — коли таблиця
    // залежить від `kind`, навіть розв'язні частини дають хибні знахідки (колонки
    // однієї пари звіряються б із таблицею іншої).
    const last = methods[methods.length - 1].call
    const mk = this.marker(from, last, path)
    if (mk.ok) {
      if (mk.short) this.add(path, from, `маркер schema-ok: без причини (потрібно ≥${MIN_REASON} символів — чому AST цього не розв'язує і де це звіряється)`)
      this.stats.marked++
      return
    }
    const unresolved = (node: ts.Node, what: string) =>
      this.add(path, node, `${what} не розв'язується статично — зроби літерал/константу або постав «// schema-ok: причина (≥${MIN_REASON} символів)»`)

    const tables = this.strs(from.arguments[0], path)
    if (!tables) { unresolved(from, 'таблиця'); return }
    for (const t of tables) if (!this.schema.tables[t]) this.add(path, from, `таблиці «${t}» немає в схемі`)
    const known = tables.filter((t) => this.schema.tables[t])
    if (known.length === 0) return

    const aliases = new Map<string, string>()
    for (const m of methods) {
      const args = m.call.arguments
      if (m.name === 'select') {
        if (args.length === 0) continue
        const sels = this.strs(args[0], path)
        if (!sels) { unresolved(m.call, 'select'); continue }
        for (const s of sels) for (const t of known) this.checkSelect(s, t, m.call, path, aliases)
      } else if (m.name === 'insert' || m.name === 'update' || m.name === 'upsert') {
        if (args.length === 0) continue
        const bodies = this.bodyObjects(args[0], path)
        if (!bodies) { this.stats.skippedPayloads++ } else {
          this.stats.payloads++
          for (const b of bodies) for (const k of this.bodyKeys(b, path)) {
            this.stats.columns++
            for (const t of known) if (!this.cols(t).includes(k)) this.add(path, m.call, `${m.name}: «${t}» не має колонки «${k}»`)
          }
        }
        const opts = args[1] ? unwrap(args[1]) : undefined
        if (m.name === 'upsert' && opts && ts.isObjectLiteralExpression(opts)) {
          const oc = this.prop(opts, 'onConflict')
          const ocs = oc ? this.strs(oc, path) : null
          if (ocs) for (const c of ocs.flatMap((x) => x.split(',').map((y) => y.trim()))) {
            this.stats.columns++
            for (const t of known) if (!this.cols(t).includes(c)) this.add(path, m.call, `upsert onConflict: «${t}» не має колонки «${c}»`)
          }
        }
      } else if (COL_FIRST.has(m.name)) {
        if (args.length === 0) continue
        // order(col, { referencedTable }) — колонка вже іншої таблиці; тут не розв'язуємо.
        const o2 = args[1] ? unwrap(args[1]) : undefined
        if (m.name === 'order' && o2 && ts.isObjectLiteralExpression(o2) && (this.prop(o2, 'referencedTable') || this.prop(o2, 'foreignTable'))) continue
        const cs = this.strs(args[0], path)
        if (!cs) { unresolved(m.call, `колонка фільтра .${m.name}()`); continue }
        for (const c of cs) for (const t of known) this.checkFilterCol(c, t, m.call, path, aliases)
      } else if (m.name === 'or' || m.name === 'and') {
        // loose: у `name.ilike.${q}` значення — ввід користувача, цікаві лише колонки.
        const ex = args.length > 0 ? this.strs(args[0], path, 0, true) : null
        if (!ex) { unresolved(m.call, `вираз .${m.name}()`); continue }
        for (const e of ex) for (const c of this.orColumns(e)) {
          if (c.includes(LOOSE)) { unresolved(m.call, `колонка у виразі .${m.name}()`); continue }
          for (const t of known) this.checkFilterCol(c, t, m.call, path, aliases)
        }
      } else if (m.name === 'match' && args.length > 0) {
        const o = this.bodyObjects(args[0], path)
        if (!o) { unresolved(m.call, 'об\'єкт .match()'); continue }
        for (const b of o) for (const k of this.bodyKeys(b, path)) for (const t of known) this.checkFilterCol(k, t, m.call, path, aliases)
      }
    }
  }

  // ── rpc('name', {…}) ─────────────────────────────────────────────────────
  private rpc(call: ts.CallExpression, path: string) {
    const names = this.strs(call.arguments[0], path)
    // `.rpc()` — не лише supabase: без розв'язаного імені це не наш виклик.
    if (!names) return
    this.stats.rpcs++
    const last = (() => { let c: ts.Node = call; while (c.parent && ts.isPropertyAccessExpression(c.parent) && c.parent.parent && ts.isCallExpression(c.parent.parent)) c = c.parent.parent; return c })()
    const mk = this.marker(call, last, path)
    if (mk.ok) { this.stats.marked++; return }
    for (const name of names) {
      const sigs = this.schema.functions[name]
      if (!sigs) { this.add(path, call, `rpc: функції «${name}» немає в схемі`); continue }
      let keys: string[] | null = []
      if (call.arguments.length >= 2) {
        const bodies = this.bodyObjects(call.arguments[1], path)
        keys = bodies ? bodies.flatMap((b) => this.bodyKeys(b, path)) : null
      }
      if (keys === null) { this.add(path, call, `rpc «${name}»: аргументи не розв'язуються статично — або літерал, або «// schema-ok: причина»`); continue }
      const ok = sigs.some((s) => keys!.every((k) => s.args.includes(k)) && s.required.every((r) => keys!.includes(r)))
      if (!ok) {
        const sig = sigs.map((s) => `(${s.args.join(', ')}) обовʼязкові: ${s.required.join(', ') || '—'}`).join(' | ')
        this.add(path, call, `rpc «${name}»: аргументи {${keys.join(', ')}} не збігаються із сигнатурою ${sig}`)
      }
    }
  }
}

export function checkSchemaContract(sources: Src[], schema: Schema): { findings: Finding[]; stats: Stats } {
  return new Contract(sources, schema).run()
}

/** Для тестів самого перевіряльника: значення виразу в конкретному файлі. */
export function evalConst(sources: Src[], schema: Schema, path: string, name: string): string[] | null {
  const c = new Contract(sources, schema)
  const sf = c.files.get(path)!
  const st = sf.statements.find((s): s is ts.VariableStatement => ts.isVariableStatement(s) && s.declarationList.declarations.some((d) => bindsName(d.name, name)))
  const d = st?.declarationList.declarations.find((x) => bindsName(x.name, name))
  return d?.initializer ? c.strs(d.initializer, path) : null
}

/**
 * Для явних контрактів у тесті: `const NAME = { k1: { a: '…', b: BASE }, k2: {…} }`
 * (або функція, що повертає такий обʼєкт) → для кожного ключа верхнього рівня
 * значення його рядкових полів, розгорнуті так само, як у перевіряльнику.
 * Поле, що не розгортається в рядки, — null.
 */
export function evalObjectEntries(sources: Src[], schema: Schema, path: string, name: string): Record<string, Record<string, string[] | null>> | null {
  const c = new Contract(sources, schema)
  const sf = c.files.get(path)
  const decl = sf?.statements
    .filter(ts.isVariableStatement)
    .flatMap((st) => [...st.declarationList.declarations])
    .find((d) => bindsName(d.name, name) && d.initializer)
  if (!decl?.initializer) return null
  const top = c.fnReturns(decl.initializer, path) ?? c.objs(decl.initializer, path)
  if (!top || top.length !== 1) return null
  const out: Record<string, Record<string, string[] | null>> = {}
  for (const p of top[0].obj.properties) {
    if (!ts.isPropertyAssignment(p) || !(ts.isIdentifier(p.name) || ts.isStringLiteral(p.name))) continue
    const inner = unwrap(p.initializer)
    if (!ts.isObjectLiteralExpression(inner)) continue
    const fields: Record<string, string[] | null> = {}
    for (const f of inner.properties) {
      if (ts.isPropertyAssignment(f) && (ts.isIdentifier(f.name) || ts.isStringLiteral(f.name))) fields[f.name.text] = c.strs(f.initializer, top[0].file)
    }
    out[p.name.text] = fields
  }
  return out
}
