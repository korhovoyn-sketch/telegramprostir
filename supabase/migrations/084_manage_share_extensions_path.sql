-- 084: КЕРУВАННЯ ПОСИЛАННЯМ БАЗИ НЕ ПРАЦЮВАЛО НА ПРОДІ З 069
--
-- `manage_share` (069) — SECURITY DEFINER із `SET search_path = public` і
-- викликом `gen_random_bytes` у тілі. На Supabase pgcrypto живе в схемі
-- `extensions`, тож функція падала з «function gen_random_bytes(integer) does
-- not exist» на БУДЬ-ЯКІЙ дії: Postgres розбирає весь UPDATE (з CASE для
-- rotate/revoke) ще до виконання, тож падали й «строк дії», і «без терміну», і
-- тихе першогенерування посилання при відкритті шита. Тобто з жовтня 2026 ні
-- оновити, ні відкликати посилання бази чи обʼєкта власник не міг.
--
-- Стенд цього не бачив, бо ставив pgcrypto у `public`. Тепер `pg-shim.sql`
-- кладе його в `extensions`, як Supabase, і ті самі перевірки 069 відтворюють
-- падіння без цієї міграції (фальсифіковано).
--
-- `extensions` у search_path SECURITY DEFINER-функції безпечний: схема
-- належить postgres, писати в неї клієнтські ролі не можуть.
--
-- Уже накочено на прод 28.12.2026 (сухий прогін → ALTER → перевірка).

BEGIN;
ALTER FUNCTION manage_share(TEXT, UUID, TEXT, INTEGER) SET search_path = public, extensions;
NOTIFY pgrst, 'reload schema';
COMMIT;
