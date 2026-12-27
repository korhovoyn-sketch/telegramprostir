-- ============================================================================
-- 079: ГІГІЄНА БАЗИ ПЕРЕД ЗАПУСКОМ — те, що показав advisor Supabase (12/2026)
-- ============================================================================
-- Жодна зміна тут не відкриває й не закриває доступу до даних: RLS, гранти
-- клієнтських функцій і тіла функцій не чіпаються. Це прибирання, без якого
-- база гірше переживе перших реальних користувачів.
--
-- 1. `public.objects` — ЗАЛИШОК, якого немає в жодній міграції. Таблиця жила
--    лише в проді (замір 27.12.2026: 0 рядків, жодного зовнішнього ключа на
--    неї, клієнт і edge-функції її не згадують), мала RLS без політик — тобто
--    недосяжна, але видима в схемі GraphQL і в advisor як «RLS без політик».
--    `IF EXISTS`: на стенді міграцій її й не було.
--
-- 2. ДУБЛІКАТИ ІНДЕКСІВ — кожен платить на кожному записі, нічого не даючи:
--    `idx_property_files_property_id` ≡ `idx_property_files_property`;
--    `idx_guest_links_token` ≡ унікальний `guest_links_invite_token_key`;
--    `idx_property_files_owner` — префікс `idx_property_files_owner_id`
--    (owner_id, created_at); `idx_property_views_prop` — префікс
--    `idx_property_views_prop_date` (property_id, created_at). Пошук за
--    першою колонкою складений індекс обслуговує сам.
--
-- 3. ЗОВНІШНІ КЛЮЧІ БЕЗ ІНДЕКСУ. Головна ціна не в читанні, а у ВИДАЛЕННІ:
--    `ON DELETE CASCADE/SET NULL` шукає дочірні рядки за колонкою ключа, і
--    без індексу кожне видалення обʼєкта, бази чи акаунта сканує таблицю
--    цілком, тримаючи блокування. На порожній базі цього не видно — це
--    з'являється рівно тоді, коли користувачів стає багато.
--
-- 4. `views_insert_auth` викликав `auth.role()` на КОЖЕН рядок (advisor
--    `auth_rls_initplan`). Обгортка `(SELECT …)` робить з нього InitPlan —
--    одне обчислення на запит. Предикат той самий, що в 063, символ у символ,
--    крім цієї обгортки й такої ж для особи переглядача.
--
-- 5. `rls_auto_enable()` — функція платформного event trigger `ensure_rls`.
--    Викликати її через /rest/v1/rpc неможливо (event_trigger-функцію
--    напряму не кличуть), але advisor бачить SECURITY DEFINER з грантом anon.
--    Знімаємо грант: event trigger виконується від власника DDL, якому
--    EXECUTE не потрібен. `to_regprocedure`: на стенді функції немає.
-- ============================================================================

BEGIN;

-- ── 1. Залишок стартового шаблону ─────────────────────────────────────────
DROP TABLE IF EXISTS public.objects;

-- ── 2. Дублікати індексів ─────────────────────────────────────────────────
DROP INDEX IF EXISTS public.idx_property_files_property_id;
DROP INDEX IF EXISTS public.idx_guest_links_token;
DROP INDEX IF EXISTS public.idx_property_files_owner;
DROP INDEX IF EXISTS public.idx_property_views_prop;

-- ── 3. Індекси під зовнішні ключі ─────────────────────────────────────────
CREATE INDEX IF NOT EXISTS idx_collection_properties_property ON public.collection_properties (property_id);
CREATE INDEX IF NOT EXISTS idx_db_activity_actor              ON public.db_activity (actor_id);
CREATE INDEX IF NOT EXISTS idx_db_activity_property           ON public.db_activity (property_id);
CREATE INDEX IF NOT EXISTS idx_guest_links_db                 ON public.guest_links (db_id);
CREATE INDEX IF NOT EXISTS idx_guest_links_property           ON public.guest_links (property_id);
CREATE INDEX IF NOT EXISTS idx_property_folders_owner         ON public.property_folders (owner_id);
CREATE INDEX IF NOT EXISTS idx_property_views_viewer          ON public.property_views (viewer_id);
CREATE INDEX IF NOT EXISTS idx_rent_payment_parts_created_by  ON public.rent_payment_parts (created_by);
CREATE INDEX IF NOT EXISTS idx_tenancies_owner                ON public.tenancies (owner_id);

-- ── 4. Політика вставки переглядів — одне обчислення ролі на запит ────────
DROP POLICY IF EXISTS "views_insert_auth" ON property_views;

CREATE POLICY "views_insert_auth" ON property_views
  FOR INSERT WITH CHECK (
    (SELECT auth.role()) = 'authenticated'
    AND (viewer_id IS NULL OR viewer_id = (SELECT current_app_user_id()))
    AND (
      (
        property_id IS NOT NULL AND (
          property_id IN (SELECT get_owner_property_ids(current_app_user_id()))
          OR property_id IN (SELECT get_realtor_property_ids(current_app_user_id()))
          OR property_id IN (SELECT get_editor_property_ids(current_app_user_id()))
        )
      )
      OR
      (
        property_id IS NULL AND db_id IS NOT NULL AND (
          db_id IN (SELECT get_owner_db_ids(current_app_user_id()))
          OR db_id IN (SELECT get_realtor_db_ids(current_app_user_id()))
          OR db_id IN (SELECT get_editor_db_ids(current_app_user_id()))
        )
      )
    )
  );

-- ── 5. Функція платформного event trigger — без гранту anon ───────────────
DO $$
BEGIN
  IF to_regprocedure('public.rls_auto_enable()') IS NOT NULL THEN
    REVOKE ALL ON FUNCTION public.rls_auto_enable() FROM PUBLIC, anon, authenticated;
  END IF;
END $$;

NOTIFY pgrst, 'reload schema';

COMMIT;
