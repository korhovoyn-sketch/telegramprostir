-- 081: КОМУНІКАЦІЇ НА ПУБЛІЧНІЙ СТОРІНЦІ ОБʼЄКТА (/v)
--
-- Власник відмічає в обʼєкті комунікації (електро-, водо-, тепло-, газопостачання,
-- резервне живлення), але публічне оголошення їх не показувало: функція превʼю
-- просто не віддавала колонку `utilities`. Для того, хто шукає приміщення, це
-- суттєва інформація — рішення власника (12/2026) показувати її на /v.
--
-- Нова колонка стоїть ОСТАННЬОЮ: клієнт читає поля за іменем, але контракт
-- превʼю в `verify-rls.sql` тримає повний список у порядку — жодна наявна
-- колонка не зникає й не зсувається. Тип результату змінюється, тож функцію
-- треба перестворити (DROP + CREATE), як у 064; грант — той самий: превʼю за
-- нездогадним share-токеном із перевіркою терміну, тобто знання токена І Є
-- авторизацією (CLAUDE.md §5). Приватного (орендар, договір) тут, як і раніше,
-- немає.
--
-- Фронт від міграції не залежить: без неї колонки у відповіді немає, і /v
-- просто не малює блок комунікацій.

BEGIN;

DROP FUNCTION IF EXISTS get_public_property_preview(TEXT);
CREATE FUNCTION get_public_property_preview(p_token TEXT)
RETURNS TABLE(
  property_id uuid, property_name text, property_status text, property_floor text,
  property_area_useful double precision, property_area_total double precision,
  property_area_basis text, property_rent_type text, property_rent_rate double precision,
  property_utilities_rate double precision, property_description text, property_address text,
  property_has_parking boolean, property_parking_spaces integer, property_parking_type text,
  property_ev_charger boolean, property_sale_price double precision,
  share_expires_at timestamptz, db_id uuid, db_name text, db_type text, db_color text,
  owner_first_name text, owner_last_name text, owner_tg_username text, owner_phone text,
  owner_currency text, photos text[],
  property_landlord_name text,
  property_utilities text[]
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT
    p.id, p.name, p.status, p.floor,
    p.area_useful, p.area_total, p.area_basis,
    p.rent_type, p.rent_rate, p.utilities_rate,
    p.description, p.address, p.has_parking, p.parking_spaces,
    p.parking_type, p.ev_charger, p.sale_price,
    p.share_expires_at,
    d.id, d.name, d.type, d.color,
    u.first_name, u.last_name, u.tg_username,
    CASE WHEN u.public_phone THEN u.phone ELSE NULL END,   -- 061
    u.currency,
    ARRAY(
      SELECT ph.storage_path FROM property_photos ph
      WHERE ph.property_id = p.id
      ORDER BY ph.sort_order
    ),
    COALESCE(p.landlord_name, d.landlord_name)::TEXT,      -- 064
    COALESCE(p.utilities, '{}')                            -- 081
  FROM properties p
  JOIN databases d ON d.id = p.db_id
  JOIN users u ON u.id = p.owner_id
  WHERE p.share_token = p_token
    AND (p.share_expires_at IS NULL OR p.share_expires_at > now())
  LIMIT 1;
$$;
REVOKE ALL ON FUNCTION get_public_property_preview(TEXT) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION get_public_property_preview(TEXT) TO anon, authenticated, service_role;

NOTIFY pgrst, 'reload schema';

COMMIT;
