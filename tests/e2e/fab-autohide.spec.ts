import { test, expect, type Page } from '@playwright/test'
import { setupApp, DEFAULT_USER, jsonRoute } from './helpers/harness'
const USER={...DEFAULT_USER,role:'owner' as const}
const DB_ID='10000000-0000-0000-0000-000000000001'; const NOW=new Date().toISOString()
const DB={id:DB_ID,owner_id:USER.id,name:'Міком Палац',address:'a',type:'business_center',color:'pink',share_token:'aabbccddeeff001122334455',share_expires_at:null,created_at:NOW,updated_at:NOW,properties:[]}
function prop(n:number){return{id:`20000000-0000-0000-0000-0000000000${String(n).padStart(2,'0')}`,db_id:DB_ID,owner_id:USER.id,name:`Офіс ${n}`,floor:String(n),status:'occupied',area_useful:175,area_total:195,area_basis:'total',rent_type:'per_m2',rent_rate:13,utilities_rate:2.5,has_parking:false,parking_spaces:0,parking_type:null,ev_charger:false,folder_id:null,utilities:null,description:null,address:null,sale_price:null,tenant_name:'ТОВ Тест',lease_start_date:'2025-08-15',lease_end_date:'2027-08-31',sort_order:n,share_token:`bb000000000000000${String(n).padStart(7,'0')}`,share_expires_at:null,created_at:NOW,updated_at:NOW,photos:[]}}
const PROPERTIES=Array.from({length:10},(_,i)=>prop(i+1))
async function setup(page:Page){
  await setupApp(page,{user:USER})
  await page.route('**/rest/v1/databases**',(r)=>jsonRoute(r,(r.request().headers()['accept']??'').includes('object')?DB:[DB]))
  await page.route('**/rest/v1/properties**',(r)=>jsonRoute(r,PROPERTIES))
  await page.route('**/rest/v1/property_folders**',(r)=>jsonRoute(r,[]))
  await page.route('**/rest/v1/db_members**',(r)=>jsonRoute(r,[]))
  await page.addInitScript(()=>localStorage.setItem('ob_v1',JSON.stringify(['owner-fab','obj-fab','realtor-qr','col-fab'])))
}
// FAB і статус-бейдж картки обидва притиснуті до правого краю, тож кнопка
// постійно накривала бейдж. Тепер вона ховається на гортанні вниз (користувач
// читає список) і повертається на гортанні вгору / біля верху.
test('FAB ховається на гортанні вниз і повертається вгору', async ({ page }) => {
  await setup(page); await page.goto('/')
  await expect(page.getByText('Мої бази')).toBeVisible({timeout:20000})
  await page.getByText('Міком Палац').first().click()
  await expect(page.getByText('Всі (10)')).toBeVisible()
  await page.waitForTimeout(900) // enter animation settles
  const fab = page.locator('.fbtn')
  await expect(fab).not.toHaveClass(/fab-off/)

  await page.locator('.body').evaluate(el=>{el.scrollTop=600}); await page.waitForTimeout(400)
  await expect(fab, 'схована при гортанні вниз').toHaveClass(/fab-off/)
  const offY = await fab.evaluate(el=>el.getBoundingClientRect().top)

  await page.locator('.body').evaluate(el=>{el.scrollTop=300}); await page.waitForTimeout(500)
  await expect(fab, 'повернулась при гортанні вгору').not.toHaveClass(/fab-off/)
  const onY = await fab.evaluate(el=>el.getBoundingClientRect().top)
  expect(offY, 'схована кнопка справді зʼїхала нижче').toBeGreaterThan(onY)

  await page.locator('.body').evaluate(el=>{el.scrollTop=0}); await page.waitForTimeout(400)
  await expect(fab, 'біля верху завжди видима').not.toHaveClass(/fab-off/)
})

// Скарга користувача: кнопка «відстрілювала» на першому ж русі пальця. Причина —
// поріг 8px: його перетинає будь-який дотик зі зсувом, ще до того, як людина
// насправді почала гортати. Ховати треба ЛІНИВО, показувати — ОХОЧЕ.
test('дрібний рух пальця НЕ ховає кнопку, осмислене гортання — ховає', async ({ page }) => {
  await setup(page); await page.goto('/')
  await expect(page.getByText('Мої бази')).toBeVisible({timeout:20000})
  await page.getByText('Міком Палац').first().click()
  await expect(page.getByText('Всі (10)')).toBeVisible()
  await page.waitForTimeout(900)
  const fab = page.locator('.fbtn')

  // 30px — нижче порога ховання (40) і вище TOP_ZONE, щоб гілка «біля верху»
  // не давала фальшиво зелений результат.
  await page.locator('.body').evaluate(el=>{el.scrollTop=30}); await page.waitForTimeout(350)
  await expect(fab, 'дрож/дотик не має ховати кнопку').not.toHaveClass(/fab-off/)

  await page.locator('.body').evaluate(el=>{el.scrollTop=400}); await page.waitForTimeout(350)
  await expect(fab, 'осмислене гортання вниз — ховає').toHaveClass(/fab-off/)

  // Повернення охоче: невеликого руху вгору достатньо.
  await page.locator('.body').evaluate(el=>{el.scrollTop=370}); await page.waitForTimeout(350)
  await expect(fab, 'невеликий рух угору вже повертає').not.toHaveClass(/fab-off/)
})

test('кнопка «створити» — кругла, з плюсом, зона дотику не менша за 44px', async ({ page }) => {
  await setup(page); await page.goto('/')
  await expect(page.getByText('Мої бази')).toBeVisible({timeout:20000})
  await page.getByText('Міком Палац').first().click()
  await expect(page.getByText('Всі (10)')).toBeVisible()
  await page.waitForTimeout(900)

  const fab = page.locator('.fbtn.fplus')
  const box = await fab.boundingBox()
  expect(box, 'кнопка на екрані').toBeTruthy()
  // Коло, а не пігулка: пігулка з підписом над списком читалась наліпкою
  // (рішення власника 12/2026). Підпис — в aria-label і підказці.
  expect(Math.abs(box!.width - box!.height), 'кругла: ширина = висоті').toBeLessThan(1)
  expect(Math.round(box!.height), 'не нижча за Apple HIG 44px').toBeGreaterThanOrEqual(44)
  await expect(fab).toHaveAttribute('aria-label', 'Додати обʼєкт')
  // Підпис не зникає зовсім: підказка-сусід несе той самий текст.
  await expect(page.locator('.fplus-tip')).toHaveText('Додати обʼєкт')
})


async function openDb(page: Page) {
  await setup(page); await page.goto('/')
  await expect(page.getByText('Мої бази')).toBeVisible({timeout:20000})
  await page.getByText('Міком Палац').first().click()
  await expect(page.getByText('Всі (10)')).toBeVisible()
  await page.waitForTimeout(700)
}

test('довгий натиск, з якого палець зісковзнув, не ковтає наступний клік із клавіатури', async ({ page }) => {
  await openDb(page)
  const fab = page.locator('.fbtn.fplus')
  // Довгий натиск (підказка) — і палець зісковзує: click не приходить.
  await fab.dispatchEvent('pointerdown', { pointerType: 'touch', isPrimary: true })
  await page.waitForTimeout(600)
  await fab.dispatchEvent('pointercancel', { pointerType: 'touch', isPrimary: true })
  await expect(page.locator('.fplus-tip')).toHaveClass(/\bon\b/)
  // Тепер Enter із клавіатури мусить відкрити форму, а не загубитись.
  await fab.focus()
  await page.keyboard.press('Enter')
  await expect(page.getByText('Новий обʼєкт').first()).toBeVisible({ timeout: 10_000 })
})

test('хвиля на картці: тап — так, початок гортання — ні', async ({ page }) => {
  await openDb(page)
  const card = page.locator('.obj-card').first()
  // Гортання: pointerdown → браузер забирає жест і шле pointercancel.
  await card.dispatchEvent('pointerdown', { pointerType: 'touch', isPrimary: true, clientX: 60, clientY: 300 })
  await page.waitForTimeout(30)
  await card.dispatchEvent('pointercancel', { pointerType: 'touch', isPrimary: true })
  await page.waitForTimeout(250)
  await expect(card, 'свайп по списку не спалахує хвилею').not.toHaveClass(/tapping/)
  // Короткий тап: pointerup одразу запускає хвилю.
  await card.dispatchEvent('pointerdown', { pointerType: 'touch', isPrimary: true, clientX: 60, clientY: 300 })
  await card.dispatchEvent('pointerup', { pointerType: 'touch', isPrimary: true })
  await expect(card).toHaveClass(/tapping/)
})
