-- Знімок схеми `public`, яким користується гард «клієнт говорить зі схемою
-- тією мовою» (tests/unit/schema-contract.test.ts).
--
-- ЧОМУ ЗНІМОК, А НЕ ЖИВИЙ ЗАПИТ. Гард працює в vitest, тобто без Postgres:
-- він мусить пройти на ноутбуці й у unit-завданні CI за секунди. Правду про
-- схему тримає стенд (scripts/verify-migrations.sh): він накочує ВСІ міграції
-- на одноразову базу, знімає цей дамп і вимагає, щоб він збігався з файлом
-- supabase/schema-snapshot.json БАЙТ У БАЙТ. Тобто знімок не може протухнути:
-- нова колонка без перезйомки валить стенд, а перезйомка — це один прогін
-- `UPDATE_SCHEMA_SNAPSHOT=1 bash scripts/verify-migrations.sh`.
--
-- Що саме знімається — рівно те, чим клієнт може схибити:
--   tables     таблиці/в'юхи public і їхні колонки (select, фільтри, тіло запису);
--   fks        зовнішні ключі — за ними PostgREST розв'язує вкладений вибір
--              `database:databases(...)` / `owner:owner_id(...)`;
--   functions  RPC: імена, імена вхідних аргументів і які з них обовʼязкові.
--              Невідомий аргумент чи функція — це PGRST202 («schema cache»), і
--              клієнт бачить лише «помилка запиту».
--
-- Порядок стабільний (ORDER BY скрізь, jsonb сортує ключі сам), тож дифи
-- читабельні, а байтове порівняння не флейкає.
SELECT jsonb_pretty(jsonb_build_object(
  'tables', (
    SELECT COALESCE(jsonb_object_agg(t.table_name, t.cols), '{}'::jsonb)
      FROM (
        SELECT c.table_name, jsonb_agg(c.column_name::text ORDER BY c.column_name) AS cols
          FROM information_schema.columns c
         WHERE c.table_schema = 'public'
         GROUP BY c.table_name
      ) t
  ),
  'fks', (
    -- Представлення (082 `properties_realtor`) PostgREST розвʼязує за ключами
    -- БАЗОВОЇ таблиці, якщо колонка ключа проходить крізь представлення як є.
    -- Тож ребро базової таблиці дублюється для представлення — інакше гард
    -- вважав би `photos:property_photos(...)` з представлення неоднозначним
    -- чи відсутнім, хоча на дроті воно працює.
    WITH base AS (
      SELECT cl.relname AS tbl, rf.relname AS ref,
             array_to_string(con.conkey::text[], ',') AS key,
             ARRAY(SELECT a.attname::text FROM unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord)
                     JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum ORDER BY k.ord) AS cols,
             ARRAY(SELECT a.attname::text FROM unnest(con.confkey) WITH ORDINALITY AS k(attnum, ord)
                     JOIN pg_attribute a ON a.attrelid = con.confrelid AND a.attnum = k.attnum ORDER BY k.ord) AS refcols
        FROM pg_constraint con
        JOIN pg_class cl ON cl.oid = con.conrelid
        JOIN pg_class rf ON rf.oid = con.confrelid
       WHERE con.contype = 'f'
         AND cl.relnamespace = 'public'::regnamespace
         AND rf.relnamespace = 'public'::regnamespace
    ),
    -- (представлення, базова таблиця, колонка), що проходить крізь нього під тим самим імʼям.
    pass AS (
      SELECT u.view_name::text AS v, u.table_name::text AS b, u.column_name::text AS c
        FROM information_schema.view_column_usage u
        JOIN information_schema.columns vc
          ON vc.table_schema = 'public' AND vc.table_name = u.view_name AND vc.column_name = u.column_name
       WHERE u.view_schema = 'public' AND u.table_schema = 'public'
    ),
    edges AS (
      SELECT tbl, cols, ref, key FROM base
      UNION
      SELECT p.v, b.cols, b.ref, b.key FROM base b
        JOIN (SELECT DISTINCT v, b FROM pass) p ON p.b = b.tbl
       WHERE NOT EXISTS (SELECT 1 FROM unnest(b.cols) c
                          WHERE NOT EXISTS (SELECT 1 FROM pass q WHERE q.v = p.v AND q.b = b.tbl AND q.c = c))
      UNION
      SELECT b.tbl, b.cols, p.v, b.key FROM base b
        JOIN (SELECT DISTINCT v, b FROM pass) p ON p.b = b.ref
       WHERE NOT EXISTS (SELECT 1 FROM unnest(b.refcols) c
                          WHERE NOT EXISTS (SELECT 1 FROM pass q WHERE q.v = p.v AND q.b = b.ref AND q.c = c))
    )
    SELECT COALESCE(jsonb_agg(jsonb_build_object('table', e.tbl, 'columns', to_jsonb(e.cols), 'ref', e.ref)
                              ORDER BY e.tbl || ':' || e.key || '>' || e.ref), '[]'::jsonb)
      FROM edges e
  ),
  'functions', (
    SELECT COALESCE(jsonb_object_agg(s.proname, s.sigs), '{}'::jsonb)
      FROM (
        SELECT g.proname,
               jsonb_agg(jsonb_build_object('args', g.args, 'required', g.req) ORDER BY g.args::text) AS sigs
          FROM (
            SELECT p.proname,
                   COALESCE(jsonb_agg(u.n ORDER BY u.ord) FILTER (WHERE u.n IS NOT NULL), '[]'::jsonb) AS args,
                   -- без значення за замовчуванням: перші `pronargs - pronargdefaults`
                   -- вхідних аргументів (дефолти завжди ХВІСТ списку).
                   COALESCE(jsonb_agg(u.n ORDER BY u.ord)
                            FILTER (WHERE u.n IS NOT NULL AND u.in_pos <= p.pronargs - p.pronargdefaults), '[]'::jsonb) AS req
              FROM pg_proc p
              LEFT JOIN LATERAL (
                SELECT n, ord,
                       row_number() OVER (ORDER BY ord) AS in_pos
                  FROM unnest(p.proargnames, p.proargmodes) WITH ORDINALITY AS x(n, m, ord)
                 WHERE m IS NULL OR m IN ('i', 'b', 'v')
              ) u ON true
             WHERE p.pronamespace = 'public'::regnamespace
               AND p.prokind = 'f'
             GROUP BY p.oid, p.proname
          ) g
         GROUP BY g.proname
      ) s
  )
));
