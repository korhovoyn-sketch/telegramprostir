/**
 * Мок-бекенд для справжніх рушіїв (tests/ios, tests/android): віддає зібраний `out/` і рівно ті відповіді
 * Supabase, яких вистачає, щоб увійти власником і дійти до форм. e2e мокає ці ж запити через
 * `page.route`, але в симуляторі й емуляторі Playwright немає — тож тут звичайний HTTP.
 *
 *   node tests/keyboard/mock-server.mjs <тека out> [порт] [файл журналу]
 *
 * У кожну сторінку першим вставляє `page.js` (шлях до екрана, стрічка подій, знімки стану).
 * `/__log` приймає рядки від застосунку-хоста й сторінки — це і є покадрові цифри замірів.
 */
import { createServer } from 'node:http'
import { appendFileSync, existsSync, readFileSync, statSync } from 'node:fs'
import { extname, join, normalize } from 'node:path'

const ROOT = process.argv[2] ?? 'out'
const PORT = Number(process.argv[3] ?? 3000)
const LOG = process.argv[4] ?? 'kb.log'
const PAGE = `<script>${readFileSync(new URL('./page.js', import.meta.url), 'utf8')}</script>`

const NOW = '2026-12-01T09:00:00.000Z'
const OWNER = {
  id: '00000000-0000-0000-0000-000000000001', tg_id: 111222333, first_name: 'Микола', last_name: 'К.',
  tg_username: 'tester', role: 'owner', language_code: 'uk', currency: 'USD', plan: 'free',
  phone: null, email: null, company: null, avatar_url: null, show_phone_public: false,
  created_at: NOW, updated_at: NOW,
}
const DB = {
  id: '10000000-0000-0000-0000-000000000001', owner_id: OWNER.id, name: 'БЦ Рубін', address: 'вул. Хрещатик, 1',
  type: 'business_center', color: 'blue', share_token: 'aabbccddeeff001122334455', share_expires_at: null,
  created_at: NOW, updated_at: NOW,
}
const prop = (n, over = {}) => ({
  id: `20000000-0000-0000-0000-00000000000${n}`, db_id: DB.id, owner_id: OWNER.id, name: `Офіс ${100 + n}`,
  floor: String(n + 1), status: 'free', area_useful: 25, area_total: 38, area_basis: 'total', rent_type: 'per_m2',
  rent_rate: null, utilities_rate: null, has_parking: false, parking_spaces: 0, parking_type: null, ev_charger: false,
  folder_id: null, utilities: [], description: '', address: 'вул. Хрещатик, 1', landlord: 'ТОВ «Цум»',
  sale_price: null, tenant_name: null, lease_start_date: null, lease_end_date: null, sort_order: n * 100,
  share_token: `bb0000000000000000000${n}${n}`, share_expires_at: null, created_at: NOW, updated_at: NOW,
  photos: [], property_photos: [], property_views: [], ...over,
})
const PROPS = [prop(1), prop(2, { rent_rate: 18, utilities_rate: 2.5 }), prop(3, { status: 'occupied', tenant_name: 'ФОП Плотко', rent_rate: 12 })]
const fresh = () => structuredClone({
  users: [OWNER],
  databases: [{ ...DB, properties: PROPS.map(({ status, rent_rate, area_useful, area_total, area_basis, rent_type }) =>
    ({ status, rent_rate, area_useful, area_total, area_basis, rent_type })) }],
  properties: PROPS,
})
/** Кожне відкриття застосунку починає з чистих даних: інакше зданий у сценарії обʼєкт лишився б зданим для наступного. */
let TABLES = fresh()

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url')
const nowS = () => Math.floor(Date.now() / 1000)
const EMAIL = `${OWNER.tg_id}@telegram.propspace.app`
const jwt = () => `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ sub: OWNER.id, email: EMAIL, aud: 'authenticated', role: 'authenticated', iat: nowS(), exp: nowS() + 36000 })}.sig`
const authUser = { id: OWNER.id, email: EMAIL, aud: 'authenticated', role: 'authenticated' }
const session = () => ({ access_token: jwt(), refresh_token: 'refresh-xyz', token_type: 'bearer', expires_in: 36000, expires_at: nowS() + 36000, user: authUser })

const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png', '.webp': 'image/webp', '.woff2': 'font/woff2', '.ttf': 'font/ttf', '.ico': 'image/x-icon', '.txt': 'text/plain' }

function filterRows(url, rows) {
  let out = rows
  for (const [k, raw] of url.searchParams) {
    if (['select', 'order', 'limit', 'offset', 'on_conflict', 'columns'].includes(k)) continue
    const eq = /^eq\.(.*)$/.exec(raw)
    const inn = /^in\.\((.*)\)$/.exec(raw)
    if (eq) out = out.filter((r) => !(k in r) || String(r[k]) === eq[1])
    else if (inn) out = out.filter((r) => !(k in r) || inn[1].split(',').map((x) => x.replace(/"/g, '')).includes(String(r[k])))
  }
  return out
}

function api(req, res, url, body) {
  const send = (status, data, headers = {}) => {
    res.writeHead(status, { 'content-type': 'application/json', 'access-control-allow-origin': '*', 'access-control-allow-headers': '*', 'access-control-allow-methods': '*', ...headers })
    res.end(req.method === 'HEAD' ? undefined : JSON.stringify(data))
  }
  if (req.method === 'OPTIONS') return send(200, {})
  const p = url.pathname
  if (p.startsWith('/functions/v1/telegram-auth')) {
    if (req.method === 'GET') return send(200, { ok: true, checks: {} })
    return send(200, { access_token: jwt(), refresh_token: 'refresh-xyz', user: OWNER, is_new: false })
  }
  if (p.startsWith('/auth/v1/token')) return send(200, session())
  if (p.startsWith('/auth/v1/user')) return send(200, authUser)
  if (p.startsWith('/auth/v1/')) return send(200, {})
  if (p.startsWith('/storage/v1/')) return send(200, [])
  if (p.startsWith('/rest/v1/rpc/')) return send(200, p.endsWith('get_db_currency') ? 'USD' : null)
  const table = p.slice('/rest/v1/'.length).split('?')[0]
  const rows = filterRows(url, TABLES[table] ?? [])
  if (req.method === 'PATCH') {
    let patch = {}
    try { patch = JSON.parse(body || '{}') } catch { /* порожнє тіло */ }
    for (const r of rows) Object.assign(r, patch)
  }
  const wantsObject = (req.headers.accept ?? '').includes('object')
  if (wantsObject && rows.length === 0) return send(406, { code: 'PGRST116', message: 'no rows' })
  return send(200, wantsObject ? rows[0] : rows, { 'content-range': `${rows.length ? `0-${rows.length - 1}` : '*'}/${rows.length}` })
}

function file(res, url) {
  const clean = normalize(decodeURIComponent(url.pathname)).replace(/^(\.\.[/\\])+/, '')
  const tries = [join(ROOT, clean), join(ROOT, `${clean}.html`), join(ROOT, clean, 'index.html')]
  const hit = tries.find((f) => existsSync(f) && statSync(f).isFile())
  if (!hit) { res.writeHead(404); return res.end('not found') }
  res.writeHead(200, { 'content-type': MIME[extname(hit)] ?? 'application/octet-stream', 'cache-control': 'no-store' })
  if (extname(hit) === '.html') TABLES = fresh()
  // Функція, а не рядок: `$&` у коді page.js інакше підставився б як шаблон заміни.
  res.end(extname(hit) === '.html' ? readFileSync(hit, 'utf8').replace(/<head[^>]*>/, (m) => m + PAGE) : readFileSync(hit))
}

createServer((req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`)
  const chunks = []
  req.on('data', (c) => chunks.push(c))
  req.on('end', () => {
    const body = Buffer.concat(chunks).toString('utf8')
    if (url.pathname === '/__log') { appendFileSync(LOG, body.endsWith('\n') ? body : `${body}\n`); res.writeHead(204); return res.end() }
    if (/^\/(rest|auth|functions|storage)\/v1\//.test(url.pathname)) return api(req, res, url, body)
    return file(res, url)
  })
}).listen(PORT, () => console.log(`мок-сервер: http://localhost:${PORT} ← ${ROOT}, журнал ${LOG}`))
