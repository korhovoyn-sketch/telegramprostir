-- 086: СПОВІЩЕННЯ — видалення, яке не повертається; вимикач, що вимикає;
--      перегляди без чужих очей (аудит сповіщень 02.01.2027)
--
-- 1. Видалене нагадування приходило ЗНОВУ. Дедуп обох RPC — це «чи є рядок у
--    `notifications`», а клієнт видаляв саме рядок. Планувальник ходить до
--    п'яти разів на день, тож видалене зранку нагадування ввечері приходило в
--    Telegram і в застосунок ще раз. Тепер видалення — позначка `hidden_at`:
--    рядок зникає з очей, але лишається маркером дедупу. Заодно стає можливим
--    «Скасувати» (INSERT клієнтові заборонено з 035). Сховані понад 30 днів
--    стирає `purge_hidden_notifications()` — маркер потрібен лише в той самий
--    день, коли RPC віддає обʼєкт.
-- 2. Перемикач «повідомлення в Telegram» (`users.notification_push`) не читав
--    НІХТО: вимкнений, він не вимикав нічого. RPC віддають `push` і `lang`, а
--    функція розсилки вирішує: з вимкненим — лише рядок у застосунку.
-- 3. Дедуп оплати — за ДАТОЮ платежу, а не за місяцем створення рядка:
--    перенесений день оплати мовчки лишався без нагадування до кінця місяця.
-- 4. Перегляди: гість не міг залишити сліду зовсім (політика вставки знала
--    власника, рієлтора й редактора), а рієлтор, навпаки, читав, хто ще
--    дивиться базу власника, — інших рієлторів поіменно. Йому ці рядки не
--    потрібні: відкриття власних підбірок дає `views_col_realtor_select`.

BEGIN;

-- ── 1. Позначка видалення ──────────────────────────────────────────────────
ALTER TABLE public.notifications ADD COLUMN IF NOT EXISTS hidden_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_notifications_hidden
  ON public.notifications (hidden_at) WHERE hidden_at IS NOT NULL;

CREATE OR REPLACE FUNCTION public.purge_hidden_notifications()
RETURNS INT
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
  WITH gone AS (
    DELETE FROM notifications WHERE hidden_at < now() - INTERVAL '30 days' RETURNING 1
  )
  SELECT count(*)::INT FROM gone;
$$;

-- ── 2–3. Нагадування: налаштування людини і дедуп за датою платежу ─────────
-- Тип результату змінюється, тож DROP, а не REPLACE (42P13, урок 044). Тіла —
-- з 070 і 065; нове позначено `086`.
DROP FUNCTION IF EXISTS public.get_due_reminders_today();
CREATE FUNCTION public.get_due_reminders_today()
RETURNS TABLE (
  owner_id      UUID,
  tg_id         BIGINT,
  property_id   UUID,
  property_name TEXT,
  due_day       INT,
  tenant_name   TEXT,
  due_date      DATE,
  push          BOOLEAN,
  lang          TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE v_today DATE := current_date;
BEGIN
  RETURN QUERY
  SELECT rp.owner_id, u.tg_id, rp.property_id,
         p.name::TEXT,
         rp.due_day::INT,
         p.tenant_name::TEXT,
         d.due,
         COALESCE(u.notification_push, true),   -- 086
         u.language_code::TEXT                  -- 086
  FROM rent_payments rp
  JOIN properties p ON p.id = rp.property_id
  JOIN users u ON u.id = rp.owner_id
  CROSS JOIN LATERAL (SELECT v_today + rp.notify_days_before::INT AS due) d
  WHERE rp.is_active = true
    AND p.status = 'occupied'
    AND rp.owner_id = p.owner_id   -- 053
    AND u.tg_id IS NOT NULL        -- 058
    AND EXTRACT(DAY FROM d.due)::INT = rp.due_day
    AND (p.lease_start_date IS NULL OR d.due >= p.lease_start_date)   -- 070
    AND NOT EXISTS (                                                   -- 070
      SELECT 1 FROM rent_payment_records r
      WHERE r.property_id = rp.property_id AND r.due_date = d.due AND r.status = 'paid'
    )
    AND NOT EXISTS (                                                   -- 086
      SELECT 1 FROM notifications n
      WHERE n.user_id = rp.owner_id
        AND n.type = 'rent_reminder'
        AND (n.data->>'property_id')::UUID = rp.property_id
        AND n.data->>'due_date' = d.due::TEXT
    );
END;
$$;

DROP FUNCTION IF EXISTS public.get_due_guest_reminders();
CREATE FUNCTION public.get_due_guest_reminders()
RETURNS TABLE (
  guest_id      UUID,
  tg_id         BIGINT,
  property_id   UUID,
  property_name TEXT,
  due_day       INT,
  due_date      DATE,
  push          BOOLEAN,
  lang          TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE v_today DATE := current_date;
BEGIN
  RETURN QUERY
  SELECT DISTINCT ON (u.id, rp.property_id)
    u.id, u.tg_id, rp.property_id,
    p.name::TEXT,
    rp.due_day::INT,
    d.due,
    COALESCE(u.notification_push, true),   -- 086
    u.language_code::TEXT                  -- 086
  FROM rent_payments rp
  JOIN properties p ON p.id = rp.property_id
  JOIN guest_links gl ON (gl.property_id = rp.property_id OR gl.db_id = p.db_id)
                      AND gl.status = 'active'
                      AND gl.owner_id = p.owner_id   -- 086: як у `is_guest_of_property` (046)
  JOIN users u ON u.id = gl.guest_user_id
  CROSS JOIN LATERAL (SELECT v_today + rp.notify_days_before::INT AS due) d
  WHERE rp.is_active = true
    AND p.status = 'occupied'
    AND u.tg_id IS NOT NULL        -- 058
    AND EXTRACT(DAY FROM d.due)::INT = rp.due_day
    AND (p.lease_start_date IS NULL OR d.due >= p.lease_start_date)   -- 070
    AND NOT EXISTS (                                                   -- 070
      SELECT 1 FROM rent_payment_records r
      WHERE r.property_id = rp.property_id AND r.due_date = d.due AND r.status = 'paid'
    )
    AND NOT EXISTS (                                                   -- 086
      SELECT 1 FROM notifications n
      WHERE n.user_id = u.id
        AND n.type = 'rent_reminder'
        AND (n.data->>'property_id')::UUID = rp.property_id
        AND n.data->>'due_date' = d.due::TEXT
    )
  ORDER BY u.id, rp.property_id;
END;
$$;

DROP FUNCTION IF EXISTS public.get_due_lease_reminders();
CREATE FUNCTION public.get_due_lease_reminders()
RETURNS TABLE (
  owner_id        UUID,
  tg_id           BIGINT,
  property_id     UUID,
  property_name   TEXT,
  tenant_name     TEXT,
  lease_end_date  DATE,
  days_left       INT,
  push            BOOLEAN,
  lang            TEXT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE v_today DATE := current_date;
BEGIN
  RETURN QUERY
  SELECT p.owner_id,
         u.tg_id,
         p.id,
         p.name::TEXT,
         p.tenant_name::TEXT,
         p.lease_end_date,
         (p.lease_end_date - v_today)::INT,
         COALESCE(u.notification_push, true),   -- 086
         u.language_code::TEXT                  -- 086
  FROM properties p
  JOIN users u ON u.id = p.owner_id
  WHERE p.status = 'occupied'
    AND p.lease_end_date IS NOT NULL
    AND u.tg_id IS NOT NULL
    AND (p.lease_end_date - v_today)::INT IN (30, 7, 1, 0)
    AND NOT EXISTS (
      SELECT 1 FROM notifications n
      WHERE n.user_id = p.owner_id
        AND n.type = 'lease_reminder'
        AND (n.data->>'property_id')::UUID = p.id
        AND (n.data->>'lease_end_date') = p.lease_end_date::TEXT
        AND (n.data->>'days_left')::INT = (p.lease_end_date - v_today)::INT
    );
END;
$$;

REVOKE ALL ON FUNCTION public.get_due_reminders_today()      FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.get_due_guest_reminders()      FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.get_due_lease_reminders()      FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.purge_hidden_notifications()   FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.get_due_reminders_today()    TO service_role;
GRANT EXECUTE ON FUNCTION public.get_due_guest_reminders()    TO service_role;
GRANT EXECUTE ON FUNCTION public.get_due_lease_reminders()    TO service_role;
GRANT EXECUTE ON FUNCTION public.purge_hidden_notifications() TO service_role;

-- ── 4. Перегляди ───────────────────────────────────────────────────────────
DROP POLICY IF EXISTS "views_realtor_select" ON public.property_views;

DROP POLICY IF EXISTS "views_insert_auth" ON public.property_views;
CREATE POLICY "views_insert_auth" ON public.property_views
  FOR INSERT WITH CHECK (
    (SELECT auth.role()) = 'authenticated'
    AND (viewer_id IS NULL OR viewer_id = (SELECT current_app_user_id()))
    AND (
      (
        property_id IS NOT NULL AND (
          property_id IN (SELECT get_owner_property_ids(current_app_user_id()))
          OR property_id IN (SELECT get_realtor_property_ids(current_app_user_id()))
          OR property_id IN (SELECT get_editor_property_ids(current_app_user_id()))
          OR is_guest_of_property(property_id)
        )
      )
      OR
      (
        property_id IS NULL AND db_id IS NOT NULL AND (
          db_id IN (SELECT get_owner_db_ids(current_app_user_id()))
          OR db_id IN (SELECT get_realtor_db_ids(current_app_user_id()))
          OR db_id IN (SELECT get_editor_db_ids(current_app_user_id()))
          -- Той самий предикат, що в `db_guest_select` (066): лінк дійсний
          -- лише від справжнього власника бази.
          OR EXISTS (
            SELECT 1 FROM guest_links gl
            JOIN databases d ON d.id = gl.db_id
            WHERE gl.db_id = property_views.db_id
              AND gl.guest_user_id = (SELECT current_app_user_id())
              AND gl.status = 'active'
              AND gl.owner_id = d.owner_id
          )
        )
      )
    )
  );

COMMIT;

NOTIFY pgrst, 'reload schema';
