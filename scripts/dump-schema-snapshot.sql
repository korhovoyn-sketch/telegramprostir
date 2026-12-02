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
    SELECT COALESCE(jsonb_agg(f.j ORDER BY f.sort_key), '[]'::jsonb)
      FROM (
        SELECT cl.relname || ':' || array_to_string(con.conkey::text[], ',') || '>' || rf.relname AS sort_key,
               jsonb_build_object(
                 'table',   cl.relname::text,
                 'columns', (SELECT jsonb_agg(a.attname::text ORDER BY k.ord)
                               FROM unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord)
                               JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum),
                 'ref',     rf.relname::text
               ) AS j
          FROM pg_constraint con
          JOIN pg_class cl ON cl.oid = con.conrelid
          JOIN pg_class rf ON rf.oid = con.confrelid
         WHERE con.contype = 'f'
           AND cl.relnamespace = 'public'::regnamespace
           AND rf.relnamespace = 'public'::regnamespace
      ) f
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
