-- 085: РОЛЬ МОЖНА ПЕРЕМИКАТИ В ОБИДВА БОКИ (рішення власника 28.12.2026)
--
-- `prevent_privilege_escalation` (031) блокував guest→owner/realtor і
-- realtor→owner. Наслідок був гірший за будь-який виграш: хто обрав «Ріелтор»
-- на старті або став ним автоматично при першій підписці (055, коли власних
-- баз 0), чи гостем через клейм лінка, назавжди втрачав вкладку «Мої бази» —
-- створити власну базу він уже не міг ніяк.
--
-- Захисту блок не давав: права на сервері від `users.role` не залежать
-- ЗОВСІМ (перевірено по pg_proc і pg_policies на проді — роль пишуть лише
-- клейм і підписка, жодна політика й жодна перевірка доступу її не читає).
-- Доступ дає власність рядка: база моя (`owner_id`), я редактор (`db_members`),
-- підписка (`realtor_subscriptions`), гостьовий лінк (`guest_links`). Роль
-- лише вибирає домашній екран і вкладки в застосунку.
--
-- Тариф лишається під замком: `plan` змінює тільки службовий ключ.
-- Допустимі значення ролі тримає `users_role_check` (owner/realtor/guest).

BEGIN;

CREATE OR REPLACE FUNCTION prevent_privilege_escalation()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  NEW.plan := OLD.plan;
  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION prevent_privilege_escalation() FROM PUBLIC, anon, authenticated;

COMMIT;
