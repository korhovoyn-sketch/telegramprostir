-- 083: ЗБОЇ, ЗВОРОТНИЙ ЗВʼЯЗОК І ВІДКРИТТЯ ЗАСТОСУНКУ — У ВЛАСНІЙ БАЗІ
--
-- Три сліпі зони, усі знайдені аудитом 27.12.2026:
--   • збій у користувача не бачив НІХТО: звіти йдуть у Sentry лише за наявності
--     NEXT_PUBLIC_SENTRY_DSN, а без неї `reportError` — no-op;
--   • «Написати нам» у Профілі вів у чат бота, а бот на будь-який текст
--     відповідав довідкою — повідомлення не зберігалось НІДЕ;
--   • скільки людей реально користується застосунком щодня — невідомо.
--
-- Одна таблиця на все, без сторонніх сервісів: дані користувачів лишаються в
-- цій же базі. Читає її лише власник проєкту (service_role / Dashboard / SQL):
-- політик для клієнта немає ЗОВСІМ, а пише клієнт тільки через RPC нижче, яка
-- сама ставить автора, обрізає розміри й тримає ліміт частоти. Бот пише
-- службовим ключем.
--
-- PII: клієнт шле текст помилки й стек ПІСЛЯ `scrubText` (без query і
-- share-токенів), назву екрана й версію збірки — без даних обʼєктів.
-- Зворотний звʼязок — те, що людина сама написала.

BEGIN;

CREATE TABLE IF NOT EXISTS app_events (
  id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  user_id     UUID REFERENCES users(id) ON DELETE CASCADE,
  kind        TEXT NOT NULL CHECK (kind IN ('error', 'feedback', 'open')),
  name        TEXT CHECK (char_length(name) <= 80),
  message     TEXT CHECK (char_length(message) <= 2000),
  context     JSONB CHECK (context IS NULL OR pg_column_size(context) <= 4096),
  app_version TEXT CHECK (char_length(app_version) <= 40)
);
ALTER TABLE app_events ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS app_events_service ON app_events;
CREATE POLICY app_events_service ON app_events FOR ALL TO service_role USING (true) WITH CHECK (true);
REVOKE ALL ON app_events FROM PUBLIC, anon, authenticated;
GRANT ALL ON app_events TO service_role;

CREATE INDEX IF NOT EXISTS idx_app_events_user_kind ON app_events (user_id, kind, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_app_events_kind_time ON app_events (kind, created_at DESC);

-- Повертає true, якщо подію прийнято (або «відкриття» вже записане сьогодні).
-- Без входу — false: анонімний anon-ключ лежить у бандлі, і запис від нього
-- був би відкритим краном для сміття.
CREATE OR REPLACE FUNCTION log_app_event(
  p_kind TEXT, p_name TEXT DEFAULT NULL, p_message TEXT DEFAULT NULL,
  p_context JSONB DEFAULT NULL, p_version TEXT DEFAULT NULL
) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public AS $$
DECLARE
  uid UUID := current_app_user_id();
  n   INT;
  -- Ліміт за годину. Окремою змінною: plpgsql читає умову IF до першого THEN,
  -- тож `CASE … THEN …` усередині умови ламає розбір.
  lim INT := CASE p_kind WHEN 'feedback' THEN 10 ELSE 30 END;
BEGIN
  IF uid IS NULL OR p_kind IS NULL OR p_kind NOT IN ('error', 'feedback', 'open') THEN
    RETURN false;
  END IF;
  IF p_kind = 'feedback' AND COALESCE(btrim(p_message), '') = '' THEN
    RETURN false;
  END IF;

  IF p_kind = 'open' THEN
    -- Одне «відкриття» на користувача на добу (UTC) — для DAU/WAU цього досить,
    -- і таблиця не росте від кожного старту.
    IF EXISTS (SELECT 1 FROM app_events
                WHERE user_id = uid AND kind = 'open' AND created_at >= date_trunc('day', now())) THEN
      RETURN true;
    END IF;
  ELSE
    SELECT count(*) INTO n FROM app_events
     WHERE user_id = uid AND kind = p_kind AND created_at > now() - interval '1 hour';
    IF n >= lim THEN
      RETURN false;
    END IF;
  END IF;

  INSERT INTO app_events (user_id, kind, name, message, context, app_version)
  VALUES (uid, p_kind, left(p_name, 80), left(p_message, 2000),
          CASE WHEN p_context IS NOT NULL AND pg_column_size(p_context) <= 4096 THEN p_context END,
          left(p_version, 40));

  -- Прибирання без крона: зрідка, і лише технічне. Зворотний звʼязок не
  -- старіє — його видаляє лише видалення акаунта (ON DELETE CASCADE).
  IF random() < 0.01 THEN
    DELETE FROM app_events WHERE kind IN ('error', 'open') AND created_at < now() - interval '180 days';
  END IF;
  RETURN true;
END $$;

REVOKE ALL ON FUNCTION log_app_event(TEXT, TEXT, TEXT, JSONB, TEXT) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION log_app_event(TEXT, TEXT, TEXT, JSONB, TEXT) TO authenticated, service_role;

NOTIFY pgrst, 'reload schema';

COMMIT;
