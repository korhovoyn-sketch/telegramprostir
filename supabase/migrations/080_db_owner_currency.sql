-- 080: ВАЛЮТА ВЛАСНИКА БАЗИ для всіх, хто з цією базою працює
--
-- Суми в застосунку форматувались валютою ГЛЯДАЧА (`user.currency`). Для
-- власника це те саме; для решти — ні, і наслідки різні за тяжкістю:
--   • рієлтор і гість бачили оренду доларового власника як «₴2 160» —
--     та сама цифра, хибні гроші;
--   • редактор команди ВВОДИВ ставку у формі під своїм символом (₴), а
--     зберігалась вона числом у базі власника, який рахує в $ — тобто хибні
--     гроші потрапляли в ДАНІ, а не лише на екран.
-- Гроші належать власнику бази, а не глядачу. Але чужий рядок `users` RLS не
-- віддає (`users_own`), а превʼю з валютою є лише за share-токеном, якого гість
-- і редактор не мають.
--
-- Функція віддає РІВНО одне поле, і лише тому, хто цю базу і так бачить:
-- власник, редактор, рієлтор бази, гість будь-якого її обʼєкта чи самої бази.
-- UUID не секрет, тож перевірка доступу — всередині (CLAUDE.md §5, IDOR);
-- анонім доступу не має. Для чужої бази — NULL, а не помилка: клієнт тоді
-- лишає власну валюту.
--
-- Фронт від міграції не залежить: до накату виклик дає PGRST202, і екрани
-- поводяться як раніше.

CREATE OR REPLACE FUNCTION get_db_currency(p_db_id UUID)
RETURNS TEXT LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT u.currency
    FROM databases d
    JOIN users u ON u.id = d.owner_id
   WHERE d.id = p_db_id
     AND current_app_user_id() IS NOT NULL
     AND (    d.owner_id = current_app_user_id()
           OR d.id IN (SELECT get_editor_db_ids(current_app_user_id()))
           OR d.id IN (SELECT get_realtor_db_ids(current_app_user_id()))
           OR EXISTS (SELECT 1 FROM properties p
                       WHERE p.db_id = d.id AND is_guest_of_property(p.id)));
$$;

REVOKE ALL ON FUNCTION get_db_currency(UUID) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION get_db_currency(UUID) TO authenticated;
