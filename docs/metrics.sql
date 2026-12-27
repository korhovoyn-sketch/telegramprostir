-- Метрики продукту, збої та зворотний звʼязок — одним прогоном.
--
-- Запускати: Supabase Dashboard → SQL Editor, або попросити Claude через
-- конектор Supabase («покажи метрики»). Лише ЧИТАННЯ, нічого не змінює.
-- Активність (DAU/WAU) і збої рахуються з `app_events` (міграція 083), тобто
-- лише з моменту її накату; воронка — з наявних таблиць, тож працює «назад у
-- часі» з першого дня.

-- 1. Воронка: хто дійшов до якого кроку.
SELECT
  (SELECT count(*) FROM users)                                                    AS users_total,
  (SELECT count(DISTINCT owner_id) FROM databases)                                AS made_db,
  (SELECT count(DISTINCT owner_id) FROM properties)                               AS added_property,
  (SELECT count(DISTINCT d.owner_id) FROM databases d
     WHERE EXISTS (SELECT 1 FROM realtor_subscriptions s WHERE s.db_id = d.id)
        OR EXISTS (SELECT 1 FROM db_members m WHERE m.db_id = d.id AND m.status = 'active')
        OR EXISTS (SELECT 1 FROM guest_links g WHERE g.db_id = d.id OR g.property_id IN
                     (SELECT id FROM properties p WHERE p.db_id = d.id)))        AS shared_with_someone,
  (SELECT count(DISTINCT owner_id) FROM rent_payments)                            AS uses_payments,
  (SELECT count(*) FROM users WHERE created_at > now() - interval '7 days')       AS new_users_7d;

-- 2. Активність (з 083): унікальні користувачі за день / тиждень / місяць.
SELECT
  count(DISTINCT user_id) FILTER (WHERE created_at >= date_trunc('day', now()))      AS dau,
  count(DISTINCT user_id) FILTER (WHERE created_at >= now() - interval '7 days')     AS wau,
  count(DISTINCT user_id) FILTER (WHERE created_at >= now() - interval '30 days')    AS mau
FROM app_events WHERE kind = 'open';

-- 3. Активність по днях за 30 днів (для графіка).
SELECT created_at::date AS day, count(DISTINCT user_id) AS users
FROM app_events WHERE kind = 'open' AND created_at > now() - interval '30 days'
GROUP BY 1 ORDER BY 1;

-- 4. Збої за 7 днів: що ламається найчастіше і в скількох людей.
SELECT name AS screen, left(message, 160) AS error, app_version,
       count(*) AS times, count(DISTINCT user_id) AS users, max(created_at) AS last_seen
FROM app_events WHERE kind = 'error' AND created_at > now() - interval '7 days'
GROUP BY 1, 2, 3 ORDER BY times DESC LIMIT 30;

-- 5. Зворотний звʼязок: найсвіжіше зверху. `chat_id` — куди відповісти в Telegram
--    (для повідомлень із бота); для форми в застосунку — tg_id автора.
SELECT e.created_at, e.name AS source, e.message,
       u.first_name, u.tg_username, COALESCE((e.context->>'chat_id')::bigint, u.tg_id) AS reply_to
FROM app_events e LEFT JOIN users u ON u.id = e.user_id
WHERE e.kind = 'feedback'
ORDER BY e.created_at DESC LIMIT 50;
