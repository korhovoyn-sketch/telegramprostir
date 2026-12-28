-- Мінімальний скелет Supabase, потрібний, щоб міграції ВЗАГАЛІ виконались.
-- Не емуляція платформи — лише ті обʼєкти, на які міграції посилаються.
CREATE SCHEMA IF NOT EXISTS auth;
CREATE SCHEMA IF NOT EXISTS storage;
CREATE SCHEMA IF NOT EXISTS extensions;
-- Як на Supabase: pgcrypto живе в схемі `extensions`, а не в `public`, і
-- видимий лише через search_path сесії ("$user", public, extensions). Доти
-- стенд ставив його в `public` — і пропустив `manage_share` із
-- `SET search_path = public`, яка на проді падала на `gen_random_bytes`
-- з 069 (жовтень–грудень 2026): не працювало ЖОДНЕ керування посиланням бази.
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA extensions;
DO $$ BEGIN
  EXECUTE format('ALTER DATABASE %I SET search_path TO "$user", public, extensions', current_database());
END $$;
SET search_path TO "$user", public, extensions;

-- Ролі Supabase.
DO $$ BEGIN
  CREATE ROLE anon NOLOGIN;            EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN
  CREATE ROLE authenticated NOLOGIN;   EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN
  CREATE ROLE service_role NOLOGIN;    EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN
  CREATE ROLE supabase_auth_admin NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$;
DO $$ BEGIN
  CREATE ROLE authenticator NOINHERIT NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$;
GRANT USAGE ON SCHEMA public TO anon, authenticated, service_role;

-- auth.users: міграції читають email і id; з 076 — ще й засвідчення особи.
-- `raw_app_meta_data` пише лише адмін-API (службовий ключ), тобто наша
-- edge-функція; рядок, вставлений без нього, моделює акаунт, створений НЕ
-- нею (самореєстрація, зміна email) — саме таким він і мусить лишатись.
CREATE TABLE IF NOT EXISTS auth.users (
  id    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email TEXT UNIQUE,
  raw_app_meta_data  JSONB,
  email_confirmed_at TIMESTAMPTZ,
  is_anonymous       BOOLEAN NOT NULL DEFAULT false
);
-- Що робить edge-функція `telegram-auth` при створенні користувача:
-- `admin.createUser({ email, email_confirm: true, app_metadata: { tg_id } })`.
-- Перевірки сіють своїх користувачів цією функцією, а не голим INSERT, —
-- інакше вони моделювали б не наших користувачів, а самозванців.
CREATE OR REPLACE FUNCTION auth.shim_create_user(p_id UUID, p_email TEXT) RETURNS UUID
LANGUAGE sql AS $$
  INSERT INTO auth.users (id, email, email_confirmed_at, raw_app_meta_data)
  VALUES (COALESCE(p_id, gen_random_uuid()), p_email, now(),
          CASE WHEN p_email ~ '^\d{1,20}@telegram\.propspace\.app$'
               THEN jsonb_build_object('tg_id', split_part(p_email, '@', 1)) END)
  RETURNING id
$$;

-- auth.uid()/auth.role() — у проді їх дає GoTrue через JWT-клейми.
CREATE OR REPLACE FUNCTION auth.uid() RETURNS UUID
  LANGUAGE sql STABLE AS $$ SELECT NULLIF(current_setting('request.jwt.claim.sub', true), '')::UUID $$;
CREATE OR REPLACE FUNCTION auth.role() RETURNS TEXT
  LANGUAGE sql STABLE AS $$ SELECT current_setting('request.jwt.claim.role', true) $$;
CREATE OR REPLACE FUNCTION auth.email() RETURNS TEXT
  LANGUAGE sql STABLE AS $$ SELECT current_setting('request.jwt.claim.email', true) $$;
CREATE OR REPLACE FUNCTION auth.jwt() RETURNS JSONB
  LANGUAGE sql STABLE AS $$ SELECT COALESCE(NULLIF(current_setting('request.jwt.claims', true), '')::jsonb, '{}'::jsonb) $$;

-- storage.objects: політики й 051 працюють саме з нею.
CREATE TABLE IF NOT EXISTS storage.buckets (
  id TEXT PRIMARY KEY, name TEXT, public BOOLEAN DEFAULT false,
  file_size_limit    BIGINT,
  allowed_mime_types TEXT[],
  owner              UUID,
  created_at         TIMESTAMPTZ DEFAULT now(),
  updated_at         TIMESTAMPTZ DEFAULT now()
);
CREATE TABLE IF NOT EXISTS storage.objects (
  id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  bucket_id  TEXT REFERENCES storage.buckets(id),
  name       TEXT,
  owner      UUID,
  created_at TIMESTAMPTZ DEFAULT now(),
  updated_at TIMESTAMPTZ DEFAULT now(),
  metadata   JSONB
);
ALTER TABLE storage.objects ENABLE ROW LEVEL SECURITY;
INSERT INTO storage.buckets (id, name, public) VALUES
  ('photos', 'photos', true), ('property-files', 'property-files', false)
  ON CONFLICT (id) DO NOTHING;

-- Публікація для realtime (міграції додають до неї таблиці).
DO $$ BEGIN
  CREATE PUBLICATION supabase_realtime; EXCEPTION WHEN duplicate_object THEN NULL; END $$;

-- Права на ТАБЛИЦІ дає сама платформа Supabase, а не міграції: у проді
-- `anon`/`authenticated` мають повний доступ до схеми `public`, і єдине, що
-- їх обмежує, — RLS. Без цього рядка RLS-перевірки нижче падали б на
-- `permission denied for table`, тобто проходили б із ХИБНОЇ причини:
-- «доступу немає» через привілеї, а не через політику.
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO anon, authenticated, service_role;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO anon, authenticated, service_role;

-- І на ФУНКЦІЇ — цього рядка тут не було, і саме ця прогалина сховала діру,
-- знайдену лише на живій базі: Supabase видає EXECUTE на КОЖНУ нову функцію
-- `anon` і `authenticated` ПРЯМИМ грантом, тож `REVOKE ... FROM PUBLIC` у
-- міграції його не знімає. Без емуляції стенд показував службову функцію
-- закритою, а прод віддавав її анонімно (get_due_lease_reminders, 065).
-- Знімає це 075 — так само, як у проді.
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT EXECUTE ON FUNCTIONS TO anon, authenticated, service_role;

-- Схема storage теж належить платформі: у проді `anon`/`authenticated` мають
-- USAGE і права на `storage.objects`, а обмежує їх RLS. Без цього перевірка
-- storage-політик «проходила» б із ХИБНОЇ причини — `permission denied for
-- schema storage` замість роботи політики. Наступано.
GRANT USAGE ON SCHEMA storage TO anon, authenticated, service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON storage.objects TO anon, authenticated, service_role;
GRANT SELECT ON storage.buckets TO anon, authenticated, service_role;

-- Захист платформи від ПРЯМОГО видалення з таблиць сховища — дослівно як у
-- проді (`storage.protect_delete`). Тригер статементний, тож кидає 42501 на
-- будь-який DELETE без прапорця, навіть на нуль рядків. Сервер Storage ставить
-- `storage.allow_delete_query` сам перед своїми видаленнями; SQL-функція
-- мусить зробити це явно. Без цієї емуляції стенд показував
-- `delete_my_account()` робочою, а в проді вона падала для КОЖНОГО (лікує 077).
-- Звідси правило для перевірок: шлях, що МОДЕЛЮЄ Storage API (видалення фото
-- користувачем), ставить прапорець сам; прямий SQL — ні.
CREATE OR REPLACE FUNCTION storage.protect_delete() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF COALESCE(current_setting('storage.allow_delete_query', true), 'false') != 'true' THEN
    RAISE EXCEPTION 'Direct deletion from storage tables is not allowed. Use the Storage API instead.'
      USING HINT = 'This prevents accidental data loss from orphaned objects.',
            ERRCODE = '42501';
  END IF;
  RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS protect_objects_delete ON storage.objects;
CREATE TRIGGER protect_objects_delete BEFORE DELETE ON storage.objects
  FOR EACH STATEMENT EXECUTE FUNCTION storage.protect_delete();
DROP TRIGGER IF EXISTS protect_buckets_delete ON storage.buckets;
CREATE TRIGGER protect_buckets_delete BEFORE DELETE ON storage.buckets
  FOR EACH STATEMENT EXECUTE FUNCTION storage.protect_delete();
