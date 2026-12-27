# Бекап і відновлення бази

## Чому це існує

Supabase-проєкт на **безкоштовному тарифі**: щоденних знімків і PITR, з яких можна
відновитись, там немає. До грудня 2026 бекапів не було взагалі — помилкова міграція
чи видалення бази каскадом були безповоротними.

## Що робиться

`.github/workflows/backup-db.yml` щоночі о 02:41 UTC:

1. `supabase db dump` — схема (`schema.sql`) і дані (`data.sql`, `COPY`) схеми `public`;
2. перевіряє, що дамп не порожній і містить `properties`;
3. шифрує `gpg --symmetric` (AES-256) фразою `BACKUP_PASSPHRASE`, відкритий текст видаляє;
4. вантажить `.gpg` артефактом, зберігання 30 днів.

**Чого НЕ покриває:**
- файли сховища (фото, документи) — вони не в базі. Зараз це ~64 МБ / 37 файлів;
- схеми `auth`/`storage` — записи `auth.users` відтворює edge-функція `telegram-auth`
  на першому вході користувача (детермінований пароль), тож втрата їх не критична.

## Що треба налаштувати один раз (власнику)

GitHub → Settings → Secrets and variables → Actions → New repository secret:

| секрет | звідки |
|---|---|
| `SUPABASE_DB_PASSWORD` | Supabase Dashboard → Project Settings → Database → пароль (або «Reset») |
| `BACKUP_PASSPHRASE` | будь-яка довга випадкова фраза (≥ 20 символів). **Збережіть її ще й поза GitHub** (менеджер паролів) — без неї дамп не розшифрувати |

`SUPABASE_DB_PASSWORD` заодно вмикає автонакат міграцій (`migrate.yml`), який без
нього пропускався на кожному коміті — але перед першим автонакатом потрібен baseline
(див. CLAUDE.md → Database schema & migrations).

Перевірка: Actions → Nightly DB backup → Run workflow. Зелений запуск і артефакт
`prostir-db-backup-…` = працює. Без секретів запуск червоний свідомо: бекап не може
«мовчки нічого не зробити».

## Відновлення

```bash
gpg -d prostir-db-2026-12-28.tar.gz.gpg > backup.tar.gz   # спитає BACKUP_PASSPHRASE
tar -xzf backup.tar.gz                                    # → dump/schema.sql, dump/data.sql
```

**У порожній проєкт** (новий Supabase або після втрати): спершу `schema.sql`, потім
`data.sql`:

```bash
psql "$DB_URL" -v ON_ERROR_STOP=1 -f dump/schema.sql
psql "$DB_URL" -v ON_ERROR_STOP=1 -c "SET session_replication_role = replica" -f dump/data.sql
```

`session_replication_role = replica` вимикає тригери на час заливки (інакше, напр.,
тригер очищення сховища чи журнал дій спрацювали б на кожному рядку).

**Окремі рядки в живий прод** (хтось видалив базу): не заливати дамп цілком —
відновити в тимчасову локальну базу (`docker run postgres:17`), вибрати потрібні рядки й
вставити їх через `execute_sql` після сухого прогону, як будь-яку зміну проду.
