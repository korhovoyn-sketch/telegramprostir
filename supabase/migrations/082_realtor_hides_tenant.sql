-- 082: РІЄЛТОР НЕ БАЧИТЬ ОРЕНДАРЯ — НА СЕРВЕРІ, А НЕ ЛИШЕ НА ЕКРАНІ
--
-- Рішення власника (12/2026): рієлтор здає/продає обʼєкт третім особам, і хто
-- там зараз сидить — не його інформація. Екран уже не малює імʼя (PR #153), але
-- `props_realtor_select` віддавав рієлтору рядок `properties` ЦІЛКОМ, тож
-- `tenant_name` лежав у відповіді API — його бачив будь-хто з devtools. Плюс
-- `share_token` КОЖНОГО обʼєкта: публічний /v-лінк, що переживає відписку
-- (клас із CLAUDE.md §5 «select роздає share_token»).
--
-- ЯК. Postgres не вміє ховати колонку для частини рядків — права на колонки
-- діють на роль, а власник і рієлтор обидва `authenticated`. Тому:
--   1. рієлтор більше не читає `properties` напряму (політику прибрано);
--   2. замість неї — представлення `properties_realtor` з УСІМА колонками
--      таблиці, де `tenant_name` і `share_token` завжди NULL. Колонки ті самі,
--      тож клієнт міняє лише імʼя джерела, а вкладені вибори (`photos:`,
--      `property:` з підбірок) PostgREST розвʼязує через представлення за
--      зовнішніми ключами базової таблиці.
--   Імʼя з префіксом `properties` навмисне: мок-харнес e2e ловить
--   `rest/v1/properties**`, тож усі наявні фікстури рієлтора працюють як є.
--
-- БЕЗПЕКА ПРЕДСТАВЛЕННЯ. Воно виконується з правами власника (обходить RLS),
-- тож ЄДИНИЙ фільтр — `WHERE` нижче: рівно бази, на які рієлтор підписаний
-- (`get_realtor_db_ids` сам звіряє ідентичність, 057). `security_barrier` —
-- щоб фільтр користувача не виконувався раніше за цей. І головне: представлення
-- з простих колонок АВТООНОВЛЮВАНЕ, а Supabase за замовчуванням дає
-- `anon/authenticated` ALL на нові обʼєкти. Без REVOKE рієлтор міг би
-- `UPDATE properties_realtor` і змінити чужий обʼєкт в обхід RLS. Тому —
-- REVOKE ALL і лише SELECT; стенд перевіряє це через has_table_privilege.
--
-- ФАЙЛИ. Дві політики `property_files` пускали рієлтора підзапитом у
-- `properties` — під RLS цей підзапит тепер порожній. Переводимо на
-- `get_realtor_property_ids` (SECURITY DEFINER). `property_files_select`
-- існувала лише в проді (створена руками) і дублювала дві інші — прибираємо.
--
-- ПОРЯДОК ДЕПЛОЮ: фронт і міграція мусять піти РАЗОМ — старий фронт після
-- накату бачить порожні бази рієлтора, новий до накату отримує 404 на
-- представлення. На момент написання в проді немає жодного рієлтора (0
-- підписок, 27.12.2026), тож вікно між ними нікого не зачіпає; запасного
-- шляху на `properties` клієнт свідомо не має — він тихо повернув би витік.

BEGIN;

DROP POLICY IF EXISTS props_realtor_select ON properties;

CREATE OR REPLACE VIEW properties_realtor WITH (security_barrier = true) AS
SELECT
  p.id, p.db_id, p.owner_id, p.folder_id, p.name, p.floor, p.status,
  p.area_useful, p.area_total, p.area_basis,
  p.rent_type, p.rent_rate, p.utilities_rate, p.sale_price,
  p.has_parking, p.parking_spaces, p.parking_type, p.ev_charger,
  p.description, p.address, p.utilities,
  NULL::varchar(200) AS tenant_name,
  p.landlord_name, p.lease_start_date, p.lease_end_date,
  NULL::text AS share_token, p.share_expires_at,
  p.sort_order, p.created_at, p.updated_at
FROM properties p
WHERE p.db_id IN (SELECT get_realtor_db_ids(current_app_user_id()));

REVOKE ALL ON properties_realtor FROM PUBLIC, anon, authenticated;
GRANT SELECT ON properties_realtor TO authenticated;
GRANT SELECT ON properties_realtor TO service_role;

DROP POLICY IF EXISTS pfiles_select_realtor ON property_files;
CREATE POLICY pfiles_select_realtor ON property_files FOR SELECT
  USING (property_id IN (SELECT get_realtor_property_ids(current_app_user_id())));
DROP POLICY IF EXISTS property_files_select ON property_files;

NOTIFY pgrst, 'reload schema';

COMMIT;
