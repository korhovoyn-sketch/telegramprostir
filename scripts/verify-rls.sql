-- ============================================================================
-- RLS ПО-СПРАВЖНЬОМУ: перевірка, якої в цьому проєкті не було НІКОЛИ
-- ============================================================================
-- Уся модель безпеки застосунку — це RLS. При цьому ВЕСЬ e2e-набір ганяється
-- проти герметичного мока (`page.route`), де політик не існує в принципі:
-- вони доводять, що ЕКРАН правильно малює те, що йому дали, і нічого не
-- кажуть про те, чи сервер це дав би. Юніт-гарди читають SQL як ТЕКСТ.
--
-- Тобто досі жодна політика жодного разу не була ВИКОНАНА — а саме на них
-- тримаються всі знайдені за останні раунди діри (046 guest_links, 045
-- регресія ідентичності, 041 права редактора).
--
-- Механіка: `current_app_user_id()` резолвить особу з email-клейма JWT, тож
-- «увійти» = виставити `request.jwt.claims` + `SET ROLE authenticated`.
-- Кожен блок перемикається назад на postgres, щоб посіяти наступні дані.
-- ============================================================================

\set ON_ERROR_STOP on

-- ── Дійові особи ────────────────────────────────────────────────────────────
INSERT INTO auth.users (id,email,email_confirmed_at,raw_app_meta_data)
    SELECT v.id::uuid, v.email, now(), jsonb_build_object('tg_id', split_part(v.email,'@',1))
      FROM (VALUES
  ('e0000000-0000-0000-0000-00000000000a','900001@telegram.propspace.app'),  -- Аліса, власниця
  ('e0000000-0000-0000-0000-00000000000b','900002@telegram.propspace.app'),  -- Богдан, чужий власник
  ('e0000000-0000-0000-0000-00000000000c','900003@telegram.propspace.app')) v(id,email);  -- Клим, рієлтор/гість
INSERT INTO users (id,tg_id,first_name,role) VALUES
  ('a0000000-0000-0000-0000-00000000000a',900001,'Аліса','owner'),
  ('a0000000-0000-0000-0000-00000000000b',900002,'Богдан','owner'),
  ('a0000000-0000-0000-0000-00000000000c',900003,'Клим','realtor');

INSERT INTO databases (id,owner_id,name,type,share_token) VALUES
  ('d0000000-0000-0000-0000-00000000000a','a0000000-0000-0000-0000-00000000000a','База Аліси','business_center','tok_alice_db'),
  ('d0000000-0000-0000-0000-00000000000b','a0000000-0000-0000-0000-00000000000b','База Богдана','business_center','tok_bohdan_db');
INSERT INTO properties (id,db_id,owner_id,name,status,tenant_name,share_token) VALUES
  ('f0000000-0000-0000-0000-00000000000a','d0000000-0000-0000-0000-00000000000a','a0000000-0000-0000-0000-00000000000a','Офіс Аліси','occupied','Орендар А','tok_alice_prop'),
  ('f0000000-0000-0000-0000-00000000000b','d0000000-0000-0000-0000-00000000000b','a0000000-0000-0000-0000-00000000000b','Офіс Богдана','occupied','Орендар Б','tok_bohdan_prop');

CREATE OR REPLACE FUNCTION pg_temp.login(p_email TEXT) RETURNS VOID
LANGUAGE plpgsql AS $$ BEGIN
  -- З 076 особу засвідчує обліковий запис, створений edge-функцією, а не сам
  -- email у токені. Частина блоків сіє лише профіль, тож «вхід» створює
  -- запис тим самим шляхом, що й справжній перший вхід. Самозванця (запис
  -- БЕЗ засвідчення) це не чіпає: рядок із таким email уже є.
  IF NOT EXISTS (SELECT 1 FROM auth.users WHERE email = p_email) THEN
    PERFORM auth.shim_create_user(NULL, p_email);
  END IF;
  PERFORM set_config('request.jwt.claims', json_build_object('email',p_email)::TEXT, false);
  PERFORM set_config('request.jwt.claim.sub', '', false);
  -- `auth.role()` у шимі читає ОКРЕМИЙ клейм, і доти його не виставляв ніхто.
  -- Наслідок був тихий і небезпечний: політика з кон'юнктом
  -- `auth.role() = 'authenticated'` отримувала NULL і ЗАВЖДИ відмовляла, тож
  -- будь-яка перевірка на неї «доводила» відмову з хибної причини. Спіймано
  -- на 063: позитивний контроль падав при цілком коректній політиці.
  PERFORM set_config('request.jwt.claim.role', 'authenticated', false);
END $$;

DO $$
DECLARE n INT;
BEGIN
  -- ── 1. Власник не бачить чужого ─────────────────────────────────────────
  PERFORM pg_temp.login('900001@telegram.propspace.app');
  SET LOCAL ROLE authenticated;

  SELECT count(*) INTO n FROM databases;
  IF n <> 1 THEN RAISE EXCEPTION 'RLS: Аліса бачить % баз замість своєї однієї', n; END IF;
  SELECT count(*) INTO n FROM properties;
  IF n <> 1 THEN RAISE EXCEPTION 'RLS: Аліса бачить % обʼєктів замість свого одного', n; END IF;

  -- ── 2. 053: запис у ЧУЖУ базу з ВЛАСНИМ owner_id не проходить ──────────
  -- До 053 `WITH CHECK` питав лише «owner_id — це я?», не питаючи, чи база
  -- моя. Підкинутий рядок бачили публічна /v жертви й усі її рієлтори, а
  -- сама жертва — ні, тобто не могла його прибрати.
  BEGIN
    INSERT INTO properties (db_id,owner_id,name,status)
    VALUES ('d0000000-0000-0000-0000-00000000000b','a0000000-0000-0000-0000-00000000000a','Підкидень','free');
    RAISE EXCEPTION '053: Аліса ВСТАВИЛА обʼєкт у базу Богдана — він зʼявиться на її публічній /v';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  -- ── 2b. 053: те саме на платежах ───────────────────────────────────────
  -- Підкинутий на чужий обʼєкт розклад змушував крон надсилати
  -- АТАКУВАЛЬНИКУ назву обʼєкта жертви та імʼя її орендаря.
  BEGIN
    INSERT INTO rent_payments (property_id,owner_id,due_day,notify_days_before,is_active)
    VALUES ('f0000000-0000-0000-0000-00000000000b','a0000000-0000-0000-0000-00000000000a',5,3,true);
    RAISE EXCEPTION '053: Аліса створила розклад на обʼєкт Богдана — крон надсилатиме їй його дані';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    INSERT INTO rent_payment_records (property_id,owner_id,due_date,status)
    VALUES ('f0000000-0000-0000-0000-00000000000b','a0000000-0000-0000-0000-00000000000a',current_date,'pending');
    RAISE EXCEPTION '053: Аліса створила платіжний запис на обʼєкт Богдана';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  -- ── 3. Мовчазна відмова: UPDATE/DELETE чужого рядка дає НУЛЬ рядків ────
  -- Це і є та поведінка, заради якої в клієнті існує `assertAffected`:
  -- помилки немає, набір порожній. Гард доводить, що вона саме така.
  UPDATE properties SET name = 'Захоплено' WHERE id = 'f0000000-0000-0000-0000-00000000000b';
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 0 THEN RAISE EXCEPTION 'RLS: Аліса змінила обʼєкт Богдана (% рядків)', n; END IF;

  DELETE FROM databases WHERE id = 'd0000000-0000-0000-0000-00000000000b';
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 0 THEN RAISE EXCEPTION 'RLS: Аліса видалила базу Богдана'; END IF;

  -- ── 3b. АНТИВАКУУМ: те, що МОЖНА, мусить працювати ────────────────────
  -- Без цієї половини блок доводив би лише «відмовили», а «відмовили ВСІМ»
  -- і «відмовили правильно» нерозрізненні — рівно та пастка, на якій
  -- спалився storage-гард (054). Помилка в 053 (напр. одруківка в назві
  -- хелпера) зламала б створення обʼєктів для всіх, і денайні перевірки
  -- лишились би зеленими.
  INSERT INTO properties (db_id,owner_id,name,status)
  VALUES ('d0000000-0000-0000-0000-00000000000a','a0000000-0000-0000-0000-00000000000a','Свій новий','free');
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 1 THEN RAISE EXCEPTION '053: власник НЕ МОЖЕ створити обʼєкт у ВЛАСНІЙ базі'; END IF;

  INSERT INTO rent_payments (property_id,owner_id,due_day,notify_days_before,is_active)
  VALUES ('f0000000-0000-0000-0000-00000000000a','a0000000-0000-0000-0000-00000000000a',5,3,true);
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 1 THEN RAISE EXCEPTION '053: власник НЕ МОЖЕ створити розклад на ВЛАСНОМУ обʼєкті'; END IF;

  UPDATE properties SET name = 'Перейменовано' WHERE id = 'f0000000-0000-0000-0000-00000000000a';
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 1 THEN RAISE EXCEPTION '053: власник НЕ МОЖЕ перейменувати ВЛАСНИЙ обʼєкт'; END IF;

  RESET ROLE;
  RAISE NOTICE '  ✓ RLS: власник не чіпає чуже — і при цьому вільно працює зі своїм';
END $$;

DO $$
DECLARE n INT; v JSONB;
BEGIN
  -- ── 4. 046: гостьовий лінк на ЧУЖУ ціль не створюється ─────────────────
  -- До 046 рядок із чужим `db_id` вставлявся легально, а після клейму
  -- третьою особою віддавав усю базу жертви.
  PERFORM pg_temp.login('900003@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  BEGIN
    INSERT INTO guest_links (owner_id, db_id, label)
    VALUES ('a0000000-0000-0000-0000-00000000000c','d0000000-0000-0000-0000-00000000000a','Чужа база');
    RAISE EXCEPTION '046: Клим створив гостьовий лінк на базу Аліси';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RESET ROLE;

  -- АНТИВАКУУМ: політика не мусить відмовляти ВСІМ. Аліса створює лінк на
  -- ВЛАСНУ базу — без цієї половини «Клим не зміг» однаково пояснюється і
  -- правильною перевіркою цілі, і повністю зламаною політикою.
  SET LOCAL ROLE authenticated;
  PERFORM set_config('request.jwt.claims','{"email":"900001@telegram.propspace.app"}',true);
  INSERT INTO guest_links (owner_id, db_id, label)
  VALUES ('a0000000-0000-0000-0000-00000000000a','d0000000-0000-0000-0000-00000000000a','Свій лінк');
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 1 THEN RAISE EXCEPTION '046: власник НЕ МОЖЕ створити лінк на ВЛАСНУ базу'; END IF;
  RESET ROLE;

  -- ── 5. Гість бачить РІВНО ціль свого лінка, а не всю базу ──────────────
  INSERT INTO guest_links (id,owner_id,property_id,invite_token,label,status)
  VALUES ('c0000000-0000-0000-0000-00000000000a','a0000000-0000-0000-0000-00000000000a',
          'f0000000-0000-0000-0000-00000000000a','tok_guest_rls','Орендар','pending');
  INSERT INTO properties (id,db_id,owner_id,name,status)
  VALUES ('f0000000-0000-0000-0000-00000000000c','d0000000-0000-0000-0000-00000000000a',
          'a0000000-0000-0000-0000-00000000000a','Сусідній офіс Аліси','free');

  PERFORM pg_temp.login('900003@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  v := claim_guest_link('tok_guest_rls');
  IF v->>'error' IS NOT NULL THEN RAISE EXCEPTION 'RLS: клейм гостя відмовив: %', v->>'error'; END IF;

  SELECT count(*) INTO n FROM properties WHERE db_id = 'd0000000-0000-0000-0000-00000000000a';
  IF n <> 1 THEN
    RAISE EXCEPTION 'RLS: гість бачить % обʼєктів бази замість ОДНОГО, на який його запросили', n;
  END IF;
  -- І нічого не пише
  UPDATE properties SET name='Гість тут був' WHERE id='f0000000-0000-0000-0000-00000000000a';
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 0 THEN RAISE EXCEPTION 'RLS: гість ЗМІНИВ обʼєкт власника'; END IF;
  RESET ROLE;

  RAISE NOTICE '  ✓ RLS: гість — рівно своя ціль, лише читання; чужий лінк не створити (046)';
END $$;

DO $$
DECLARE n INT; v JSONB; tok TEXT;
BEGIN
  -- ── 6. 041: редактор команди пише, але не привласнює ───────────────────
  INSERT INTO db_members (db_id, label, status)
  VALUES ('d0000000-0000-0000-0000-00000000000a','Менеджер','pending')
  RETURNING invite_token INTO tok;

  PERFORM pg_temp.login('900002@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  v := claim_team_invite(tok);
  IF v->>'error' IS NOT NULL THEN RAISE EXCEPTION '041: клейм інвайта відмовив: %', v->>'error'; END IF;

  -- Пише в чужу базу — але ЛИШЕ з owner_id власника бази.
  INSERT INTO properties (db_id, owner_id, name, status)
  VALUES ('d0000000-0000-0000-0000-00000000000a','a0000000-0000-0000-0000-00000000000a','Обʼєкт редактора','free');

  BEGIN
    INSERT INTO properties (db_id, owner_id, name, status)
    VALUES ('d0000000-0000-0000-0000-00000000000a','a0000000-0000-0000-0000-00000000000b','Привласнений','free');
    RAISE EXCEPTION '041: редактор привласнив обʼєкт собі (owner_id = він сам)';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RESET ROLE;

  RAISE NOTICE '  ✓ RLS: редактор пише в чужу базу, але owner_id лишається власника (041)';
END $$;

DO $$
DECLARE n INT; fid UUID; pid UUID := 'f0000000-0000-0000-0000-00000000000a';
BEGIN
  -- ── 6б. 043: папки — що можна редактору, а що стороннім ────────────────────
  -- Редактор (900002) — член команди бази Аліси; гість (900003) має доступ лише
  -- до ОДНОГО обʼєкта і папок бази не бачить. Кожна відмова тут має пару-
  -- позитив: інакше «відмовлено» не відрізнити від «політика не пускає нікого».
  PERFORM pg_temp.login('900002@telegram.propspace.app');
  SET LOCAL ROLE authenticated;

  INSERT INTO property_folders (db_id, owner_id, name)
  VALUES ('d0000000-0000-0000-0000-00000000000a','a0000000-0000-0000-0000-00000000000a','Папка редактора')
  RETURNING id INTO fid;

  BEGIN
    INSERT INTO property_folders (db_id, owner_id, name)
    VALUES ('d0000000-0000-0000-0000-00000000000a','a0000000-0000-0000-0000-00000000000b','Привласнена');
    RAISE EXCEPTION '043: редактор створив папку з owner_id, що не належить власнику бази';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  UPDATE property_folders SET name = 'Перейменована' WHERE id = fid;
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 1 THEN RAISE EXCEPTION '043: редактор не зміг перейменувати папку своєї команди'; END IF;

  UPDATE properties SET folder_id = fid WHERE id = pid;
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 1 THEN RAISE EXCEPTION '043: редактор не зміг покласти обʼєкт у папку'; END IF;
  RESET ROLE;

  -- Гість: папок бази НЕ бачить і не змінює (позитив — редактор бачив її вище).
  PERFORM pg_temp.login('900003@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  SELECT count(*) INTO n FROM property_folders WHERE db_id = 'd0000000-0000-0000-0000-00000000000a';
  IF n <> 0 THEN RAISE EXCEPTION '043: гість бачить % папок чужої бази', n; END IF;
  DELETE FROM property_folders WHERE id = fid;
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 0 THEN RAISE EXCEPTION '043: гість ВИДАЛИВ папку чужої бази'; END IF;
  BEGIN
    INSERT INTO property_folders (db_id, owner_id, name)
    VALUES ('d0000000-0000-0000-0000-00000000000a','a0000000-0000-0000-0000-00000000000a','Гостьова');
    RAISE EXCEPTION '043: гість створив папку в чужій базі';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RESET ROLE;

  -- Видалення папки РОЗГРУПОВУЄ, а не видаляє: редактор видаляє — обʼєкт лишається.
  PERFORM pg_temp.login('900002@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  DELETE FROM property_folders WHERE id = fid;
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 1 THEN RAISE EXCEPTION '043: редактор не зміг видалити папку'; END IF;
  SELECT count(*) INTO n FROM properties WHERE id = pid AND folder_id IS NULL;
  IF n <> 1 THEN RAISE EXCEPTION '043: після видалення папки обʼєкт зник або лишився привʼязаним до неї'; END IF;
  RESET ROLE;

  RAISE NOTICE '  ✓ RLS: папки — редактор керує ними з owner_id власника, гість не бачить; видалення папки розгруповує (043)';
END $$;

DO $$
DECLARE n INT;
BEGIN
  -- ── 7. anon не дістає ДАНИХ із таблиць ──────────────────────────────────
  -- Публічна /v ходить ВИКЛЮЧНО через SECURITY DEFINER превʼю з токеном.
  --
  -- Відмовити anon можна ДВОМА способами, і обидва прийнятні: порожній
  -- результат (політика не матчить) або `permission denied` (політика кличе
  -- функцію, якої anon не має — так сьогодні поводиться `properties`, бо
  -- `props_guest_select` викликає `is_guest_of_property`, а 027 забрала її в
  -- PUBLIC). Гард тому перевіряє РЕЗУЛЬТАТ — «даних не отримав», — а не
  -- конкретний механізм відмови: інакше він фіксував би сьогоднішню
  -- випадковість замість вимоги.
  -- Клейми скидаються в КОЖНОМУ блоці: підтранзакція, що впала на
  -- `permission denied`, відкочує і `set_config(..., true)`, тож наступний
  -- блок біг би з роллю anon, але з ЧУЖОЮ особою в JWT — комбінація, якої в
  -- проді не буває, і гард репортував би неіснуючий витік. Наступано тут же.
  -- АНТИВАКУУМ: рядки мусять реально ІСНУВАТИ. Інакше «anon нічого не бачить»
  -- означало б «дивитись не було на що» — і гард лишався б зеленим на порожній
  -- базі, тобто не перевіряв би нічого.
  SELECT count(*) INTO n FROM databases;
  IF n < 2 THEN RAISE EXCEPTION 'anon-гард вакуумний: у базі % рядків databases', n; END IF;
  SELECT count(*) INTO n FROM properties;
  IF n < 2 THEN RAISE EXCEPTION 'anon-гард вакуумний: у базі % рядків properties', n; END IF;

  BEGIN
    SET LOCAL ROLE anon;
    PERFORM set_config('request.jwt.claims', '', true);
    SELECT count(*) INTO n FROM properties;
    IF n <> 0 THEN RAISE EXCEPTION 'anon читає % обʼєктів напряму з таблиці', n; END IF;
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    SET LOCAL ROLE anon;
    PERFORM set_config('request.jwt.claims', '', true);
    SELECT count(*) INTO n FROM databases;
    IF n <> 0 THEN RAISE EXCEPTION 'anon читає % баз напряму з таблиці', n; END IF;
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    SET LOCAL ROLE anon;
    PERFORM set_config('request.jwt.claims', '', true);
    SELECT count(*) INTO n FROM users;
    IF n <> 0 THEN RAISE EXCEPTION 'anon читає % профілів напряму з таблиці', n; END IF;
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RESET ROLE;

  RAISE NOTICE '  ✓ RLS: anon не читає таблиці напряму — лише токенні превʼю';
END $$;

DO $$
DECLARE n INT;
BEGIN
  -- ── 8. 053: сам крон не розсилає чужих даних НАВІТЬ за підкинутого рядка ─
  -- Глибинний захист: політика вже не пропустить нового підкидня, а ремонт у
  -- 053 прибрав старих — але канал закритий і з боку споживача. Саджаємо
  -- рядок від postgres (тобто обходячи RLS, як зробила б будь-яка майбутня
  -- діра в записі) і перевіряємо, що функція його ІГНОРУЄ.
  INSERT INTO rent_payments (property_id, owner_id, due_day, notify_days_before, is_active)
  SELECT 'f0000000-0000-0000-0000-00000000000b','a0000000-0000-0000-0000-00000000000a',
         d, 3, true
  FROM (SELECT EXTRACT(DAY FROM current_date + INTERVAL '3 day')::INT AS d) s
  WHERE s.d BETWEEN 1 AND 28;

  SELECT count(*) INTO n FROM get_due_reminders_today()
  WHERE owner_id = 'a0000000-0000-0000-0000-00000000000a'
    AND property_id = 'f0000000-0000-0000-0000-00000000000b';
  IF n <> 0 THEN
    RAISE EXCEPTION '053: крон надішле Алісі дані обʼєкта Богдана (% рядків)', n;
  END IF;

  -- АНТИВАКУУМ: ЗАКОННЕ нагадування (розклад і обʼєкт однієї особи) мусить
  -- повертатись. Інакше «підкидня немає» однаково пояснюється і предикатом
  -- `rp.owner_id = p.owner_id`, і функцією, зламаною настільки, що вона не
  -- віддає нічого взагалі — а саме таким і був її стан до 052.
  -- Береться ВЛАСНИЙ обʼєкт Аліси з її ж розкладом (створений у 3b): і рядок,
  -- і обʼєкт однієї особи, тобто нагадування законне. На обʼєкті Богдана це
  -- зробити НЕ МОЖНА — `rent_payments.property_id` UNIQUE, і слот уже зайняв
  -- підкидень. Це, до речі, самостійний наслідок дефекту 053: підкинувши
  -- розклад першим, атакувальник ще й ПОЗБАВЛЯЄ жертву власного.
  UPDATE properties SET status='occupied' WHERE id='f0000000-0000-0000-0000-00000000000a';
  UPDATE rent_payments rp
     SET due_day = q.d, notify_days_before = 3, is_active = true
    FROM (SELECT EXTRACT(DAY FROM current_date + INTERVAL '3 day')::INT AS d) q
   WHERE rp.property_id = 'f0000000-0000-0000-0000-00000000000a' AND q.d BETWEEN 1 AND 28;

  IF EXISTS (SELECT 1 FROM rent_payments rp
             WHERE rp.property_id='f0000000-0000-0000-0000-00000000000a'
               AND rp.due_day = EXTRACT(DAY FROM current_date + INTERVAL '3 day')::INT) THEN
    SELECT count(*) INTO n FROM get_due_reminders_today()
    WHERE property_id = 'f0000000-0000-0000-0000-00000000000a';
    IF n <> 1 THEN
      RAISE EXCEPTION '053: ЗАКОННЕ нагадування власника не повертається (% рядків) — гард був би вакуумним', n;
    END IF;
  END IF;

  RAISE NOTICE '  ✓ RLS: підкинутий розклад не потрапляє в розсилку (053, глибинний захист)';
END $$;

DO $$
DECLARE n INT;
BEGIN
  -- ── 9. Storage: ОДНЕ джерело особи (054) ────────────────────────────────
  -- Цей блок починався з ВАКУУМНОГО тесту: «Аліса не зітре фото Богдана»
  -- проходив, бо Аліса не могла зітерти й ВЛАСНЕ фото — політика відмовляла
  -- всім. Тому тут ОБОВʼЯЗКОВА пара: спершу «своє зникає», потім «чуже
  -- лишається». Без першої половини друга нічого не доводить.
  --
  -- Ключова умова заміру: виставляємо ЛИШЕ `sub`-клейм. Саме так виглядає
  -- storage-контекст, заради ненадійності якого 030 і завела
  -- `*_from_auth_uid`-варіанти. До 054 підзапит усередині політики йшов по
  -- `properties` під RLS, тобто мовчки вимагав ще й email-клейм.
  INSERT INTO storage.objects (bucket_id,name,owner) VALUES
    ('photos','f0000000-0000-0000-0000-00000000000a/mine.jpg',NULL),
    ('photos','f0000000-0000-0000-0000-00000000000b/hers.jpg',NULL);

  SET LOCAL ROLE authenticated;
  PERFORM set_config('request.jwt.claims', '', true);
  PERFORM set_config('request.jwt.claim.sub', 'e0000000-0000-0000-0000-00000000000a', true);
  -- Видалення фото користувачем іде через Storage API, а той ставить прапорець
  -- захисту платформи сам (pg-shim). Без нього тут спрацював би тригер, а не
  -- політика, — тобто перевірка проходила б із хибної причини.
  PERFORM set_config('storage.allow_delete_query', 'true', true);

  DELETE FROM storage.objects WHERE name = 'f0000000-0000-0000-0000-00000000000a/mine.jpg';
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 1 THEN
    RAISE EXCEPTION '054: власник НЕ МОЖЕ видалити власне фото (% рядків) — політика вимагає email-клейм, якого в storage-контексті може не бути', n;
  END IF;

  DELETE FROM storage.objects WHERE name = 'f0000000-0000-0000-0000-00000000000b/hers.jpg';
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 0 THEN
    RAISE EXCEPTION 'storage: Аліса видалила фото Богдана';
  END IF;
  RESET ROLE;

  RAISE NOTICE '  ✓ storage: своє видаляється лише по sub-клейму, чуже — ні (054)';
END $$;

DO $$
DECLARE bad TEXT;
BEGIN
  -- ── 10. Каскадне видалення бази не лишає сиріт ──────────────────────────
  -- OWASP-таблиця в CLAUDE.md стверджує «Cascade deletes tested» (A08) — але
  -- жоден тест цього не виконував: e2e ганяються проти мока, де FK не існує.
  -- Тут перевіряється РЕЗУЛЬТАТ по всіх одинадцяти залежних таблицях одразу.
  --
  -- Дві НЕ-каскадні звʼязки лишаються свідомо і перевіряються окремо:
  -- `guest_links.guest_user_id` (SET NULL — лінк переживає видалення гостя) і
  -- `property_views.viewer_id` (NO ACTION — саме тому `delete_my_account`
  -- знеособлює його ПЕРЕД видаленням, інакше одна переглядова позначка
  -- блокувала б видалення акаунта).
  INSERT INTO auth.users (id,email,email_confirmed_at,raw_app_meta_data)
    SELECT v.id::uuid, v.email, now(), jsonb_build_object('tg_id', split_part(v.email,'@',1))
      FROM (VALUES ('e1000000-0000-0000-0000-000000000001','910001@telegram.propspace.app')) v(id,email);
  INSERT INTO users (id,tg_id,first_name,role) VALUES ('a1000000-0000-0000-0000-000000000001',910001,'Каскад','owner');
  INSERT INTO databases (id,owner_id,name,type) VALUES ('d1000000-0000-0000-0000-000000000001','a1000000-0000-0000-0000-000000000001','Каскадна','business_center');
  INSERT INTO property_folders (id,db_id,owner_id,name) VALUES ('90000000-0000-0000-0000-000000000001','d1000000-0000-0000-0000-000000000001','a1000000-0000-0000-0000-000000000001','Папка');
  INSERT INTO properties (id,db_id,owner_id,name,status,folder_id) VALUES ('f1000000-0000-0000-0000-000000000001','d1000000-0000-0000-0000-000000000001','a1000000-0000-0000-0000-000000000001','Обʼєкт','occupied','90000000-0000-0000-0000-000000000001');
  INSERT INTO property_photos (property_id,storage_path,sort_order) VALUES ('f1000000-0000-0000-0000-000000000001','f1000000-0000-0000-0000-000000000001/a.jpg',0);
  INSERT INTO property_files (property_id,owner_id,file_name,storage_path,mime_type,file_size) VALUES ('f1000000-0000-0000-0000-000000000001','a1000000-0000-0000-0000-000000000001','d.pdf','f1000000-0000-0000-0000-000000000001/d.pdf','application/pdf',10);
  INSERT INTO rent_payments (property_id,owner_id,due_day,notify_days_before,is_active) VALUES ('f1000000-0000-0000-0000-000000000001','a1000000-0000-0000-0000-000000000001',5,3,true);
  INSERT INTO rent_payment_records (property_id,owner_id,due_date,status) VALUES ('f1000000-0000-0000-0000-000000000001','a1000000-0000-0000-0000-000000000001',current_date,'pending');
  -- `property_views_one_target`: рівно ОДНА ціль на рядок, тож лише property_id.
  INSERT INTO property_views (property_id) VALUES ('f1000000-0000-0000-0000-000000000001');
  INSERT INTO guest_links (owner_id,property_id,label) VALUES ('a1000000-0000-0000-0000-000000000001','f1000000-0000-0000-0000-000000000001','Гість');
  INSERT INTO db_members (db_id,label) VALUES ('d1000000-0000-0000-0000-000000000001','Редактор');
  INSERT INTO realtor_subscriptions (realtor_id,db_id) VALUES ('a1000000-0000-0000-0000-000000000001','d1000000-0000-0000-0000-000000000001');

  -- Антивакуум: дані мусять реально ІСНУВАТИ до видалення, інакше «сиріт
  -- немає» означало б «нічого й не було».
  IF (SELECT count(*) FROM property_views WHERE property_id='f1000000-0000-0000-0000-000000000001') <> 1 THEN
    RAISE EXCEPTION 'каскад: фікстура не посіялась — перевірка була б вакуумною';
  END IF;
  -- Архів оренд (067) несе імена ОРЕНДАРІВ, тобто дані третіх осіб, і
  -- зберігає їх ПІСЛЯ звільнення. Видалення бази — єдиний спосіб їх прибрати,
  -- тож каскад тут не косметика. Обʼєкт у фікстурі зайнятий, отже тригер
  -- мусив відкрити оренду — без цього «сиріт немає» нічого б не доводило.
  IF (SELECT count(*) FROM tenancies WHERE db_id='d1000000-0000-0000-0000-000000000001') <> 1 THEN
    RAISE EXCEPTION 'каскад: тригер не відкрив оренду на зайнятому обʼєкті — перевірка архіву вакуумна';
  END IF;

  DELETE FROM databases WHERE id='d1000000-0000-0000-0000-000000000001';

  SELECT string_agg(t||'='||c, ', ') INTO bad FROM (
    SELECT 'properties' t, count(*) c FROM properties WHERE db_id='d1000000-0000-0000-0000-000000000001'
    UNION ALL SELECT 'photos', count(*) FROM property_photos WHERE property_id='f1000000-0000-0000-0000-000000000001'
    UNION ALL SELECT 'files', count(*) FROM property_files WHERE property_id='f1000000-0000-0000-0000-000000000001'
    UNION ALL SELECT 'rent_payments', count(*) FROM rent_payments WHERE property_id='f1000000-0000-0000-0000-000000000001'
    UNION ALL SELECT 'rent_records', count(*) FROM rent_payment_records WHERE property_id='f1000000-0000-0000-0000-000000000001'
    UNION ALL SELECT 'views', count(*) FROM property_views WHERE property_id='f1000000-0000-0000-0000-000000000001'
    UNION ALL SELECT 'guest_links', count(*) FROM guest_links WHERE property_id='f1000000-0000-0000-0000-000000000001'
    UNION ALL SELECT 'db_members', count(*) FROM db_members WHERE db_id='d1000000-0000-0000-0000-000000000001'
    UNION ALL SELECT 'subs', count(*) FROM realtor_subscriptions WHERE db_id='d1000000-0000-0000-0000-000000000001'
    UNION ALL SELECT 'folders', count(*) FROM property_folders WHERE db_id='d1000000-0000-0000-0000-000000000001'
    UNION ALL SELECT 'tenancies', count(*) FROM tenancies WHERE db_id='d1000000-0000-0000-0000-000000000001'
  ) s WHERE c > 0;

  IF bad IS NOT NULL THEN
    RAISE EXCEPTION 'каскад: після видалення бази лишились сироти — %', bad;
  END IF;

  RAISE NOTICE '  ✓ каскад: видалення бази не лишає сиріт у жодній із 11 залежних таблиць (включно з архівом оренд)';
END $$;

DO $$
DECLARE r RECORD; v JSONB; n INT;
BEGIN
  -- ── 11. Відкликання СПРАВДІ відкликає ───────────────────────────────────
  -- Клас «дія скасовує ефект безпекової операції» цей проєкт уже ловив
  -- (revoke ставив expiry, а токен лишався, тож будь-який set_expiry оживляв
  -- мертвий лінк). Тут перевіряються ДВА входи, які досі не виконувались
  -- жодного разу, і ОБИДВА — парою з позитивом: «not_found» однаково
  -- пояснюється і правильною відмовою, і зламаною функцією.
  INSERT INTO auth.users (id,email,email_confirmed_at,raw_app_meta_data)
    SELECT v.id::uuid, v.email, now(), jsonb_build_object('tg_id', split_part(v.email,'@',1))
      FROM (VALUES
    ('e2000000-0000-0000-0000-000000000001','920001@telegram.propspace.app'),
    ('e2000000-0000-0000-0000-000000000002','920002@telegram.propspace.app')) v(id,email);
  INSERT INTO users (id,tg_id,first_name,role) VALUES
    ('a2000000-0000-0000-0000-000000000001',920001,'Власник2','owner'),
    ('a2000000-0000-0000-0000-000000000002',920002,'Рієлтор2','realtor');
  INSERT INTO databases (id,owner_id,name,type,share_token,share_expires_at) VALUES
    ('d2000000-0000-0000-0000-000000000001','a2000000-0000-0000-0000-000000000001','Протермінована','business_center','tok_expired', now() - INTERVAL '1 day'),
    ('d2000000-0000-0000-0000-000000000002','a2000000-0000-0000-0000-000000000001','Жива','business_center','tok_alive', NULL);
  INSERT INTO guest_links (id,owner_id,db_id,invite_token,label,status) VALUES
    ('c2000000-0000-0000-0000-000000000001','a2000000-0000-0000-0000-000000000001','d2000000-0000-0000-0000-000000000002','tok_revoked_guest','Гість','revoked');

  SET LOCAL ROLE authenticated;
  PERFORM set_config('request.jwt.claims','{"email":"920002@telegram.propspace.app"}',true);

  -- ПОЗИТИВ: живий токен мусить працювати, інакше негатив нижче вакуумний.
  SELECT * INTO r FROM subscribe_to_shared_db('tok_alive');
  IF r.error IS NOT NULL THEN
    RAISE EXCEPTION 'підписка: ЖИВИЙ токен відмовив (%) — негативна перевірка була б вакуумною', r.error;
  END IF;

  -- НЕГАТИВ: протермінований не пускає і не створює підписки.
  SELECT * INTO r FROM subscribe_to_shared_db('tok_expired');
  IF r.error IS DISTINCT FROM 'not_found' THEN
    RAISE EXCEPTION 'підписка: ПРОТЕРМІНОВАНИЙ токен віддав % замість not_found', COALESCE(r.error,'NULL');
  END IF;
  SELECT count(*) INTO n FROM realtor_subscriptions rs WHERE rs.db_id='d2000000-0000-0000-0000-000000000001';
  IF n <> 0 THEN RAISE EXCEPTION 'підписка: створена по ПРОТЕРМІНОВАНОМУ токену'; END IF;

  -- Відкликаний гостьовий лінк не клеймиться і не воскресає.
  v := claim_guest_link('tok_revoked_guest');
  IF v->>'error' IS DISTINCT FROM 'revoked' THEN
    RAISE EXCEPTION 'гість: ВІДКЛИКАНИЙ лінк віддав % замість revoked', COALESCE(v->>'error','NULL');
  END IF;
  RESET ROLE;

  IF (SELECT gl.status FROM guest_links gl WHERE gl.id='c2000000-0000-0000-0000-000000000001') <> 'revoked' THEN
    RAISE EXCEPTION 'гість: спроба клейму ОЖИВИЛА відкликаний лінк';
  END IF;

  RAISE NOTICE '  ✓ відкликання: протермінований шер і revoked-лінк не пускають, живий — пускає';
END $$;

DO $$
DECLARE r RECORD; v JSONB; n INT; tok TEXT;
BEGIN
  -- ── 12. КОЖЕН клієнтський RPC — на УСПІШНІЙ гілці ────────────────────────
  -- Узагальнення знахідки 055: `subscribe_to_shared_db` падала рівно на
  -- успішній гілці (`ON CONFLICT` з неоднозначним `db_id`), а всі негативні
  -- перевірки її проходили, бо виходили з функції раніше. Отже кожен RPC,
  -- виданий anon/authenticated, мусить бути ВИКЛИКАНИЙ там, де він має
  -- ПРАЦЮВАТИ, а не лише там, де має відмовити.
  INSERT INTO auth.users (id,email,email_confirmed_at,raw_app_meta_data)
    SELECT v.id::uuid, v.email, now(), jsonb_build_object('tg_id', split_part(v.email,'@',1))
      FROM (VALUES ('e3000000-0000-0000-0000-000000000001','930001@telegram.propspace.app')) v(id,email);
  INSERT INTO users (id,tg_id,first_name,role) VALUES ('a3000000-0000-0000-0000-000000000001',930001,'Свіп','realtor');
  INSERT INTO databases (id,owner_id,name,type,share_token) VALUES
    ('d3000000-0000-0000-0000-000000000001','a2000000-0000-0000-0000-000000000001','Свіп-база','business_center','tok_sweep_db');
  INSERT INTO properties (id,db_id,owner_id,name,status,share_token) VALUES
    ('f3000000-0000-0000-0000-000000000001','d3000000-0000-0000-0000-000000000001','a2000000-0000-0000-0000-000000000001','Свіп-обʼєкт','free','tok_sweep_prop');
  INSERT INTO collections (id,realtor_id,name,share_token) VALUES
    ('11113000-0000-0000-0000-000000000001','a3000000-0000-0000-0000-000000000001','Свіп-підбірка','tok_sweep_col');
  INSERT INTO collection_properties (collection_id,property_id) VALUES
    ('11113000-0000-0000-0000-000000000001','f3000000-0000-0000-0000-000000000001');
  -- Підписка ОБОВʼЯЗКОВА для фікстури: публічна підбірка показує лише ті
  -- обʼєкти, до баз яких рієлтор має доступ. Без цього рядка превʼю законно
  -- віддає нуль — і перша версія свіпу репортувала «дефект», якого немає.
  INSERT INTO realtor_subscriptions (realtor_id,db_id) VALUES
    ('a3000000-0000-0000-0000-000000000001','d3000000-0000-0000-0000-000000000001');

  -- 056: підбірка мусить бути ОПУБЛІКОВАНА — `is_draft` дефолтом TRUE, а
  -- превʼю має `AND c.is_draft = false`. Саме на цьому спалилась перша
  -- «спростована гіпотеза»: нуль рядків пояснювався чернеткою, а не
  -- фільтрацією чужого обʼєкта.
  UPDATE collections SET is_draft = false WHERE id='11113000-0000-0000-0000-000000000001';

  -- anon-гілка: усі три публічні превʼю + лічильник переглядів.
  SET LOCAL ROLE anon;
  PERFORM set_config('request.jwt.claims','',true);

  SELECT count(*) INTO n FROM get_public_db_preview('tok_sweep_db');
  IF n < 1 THEN RAISE EXCEPTION 'RPC-свіп: get_public_db_preview не віддала жодного рядка'; END IF;
  SELECT count(*) INTO n FROM get_public_property_preview('tok_sweep_prop');
  IF n < 1 THEN RAISE EXCEPTION 'RPC-свіп: get_public_property_preview не віддала жодного рядка'; END IF;
  SELECT count(*) INTO n FROM get_public_collection_preview('tok_sweep_col');
  IF n < 1 THEN RAISE EXCEPTION 'RPC-свіп: get_public_collection_preview не віддала жодного рядка'; END IF;
  PERFORM record_public_view('tok_sweep_db','db');
  PERFORM record_public_view('tok_sweep_prop','property');
  RESET ROLE;

  -- authenticated-гілка: lookup-и й ротація власного шеру.
  SET LOCAL ROLE authenticated;
  PERFORM set_config('request.jwt.claims','{"email":"930001@telegram.propspace.app"}',true);
  SELECT count(*) INTO n FROM lookup_shared_db('tok_sweep_db');
  IF n < 1 THEN RAISE EXCEPTION 'RPC-свіп: lookup_shared_db не знайшла базу за живим токеном'; END IF;
  SELECT count(*) INTO n FROM lookup_shared_property('tok_sweep_prop');
  IF n < 1 THEN RAISE EXCEPTION 'RPC-свіп: lookup_shared_property не знайшла обʼєкт'; END IF;
  SELECT count(*) INTO n FROM lookup_shared_collection('tok_sweep_col');
  IF n < 1 THEN RAISE EXCEPTION 'RPC-свіп: lookup_shared_collection не знайшла підбірку'; END IF;
  RESET ROLE;

  -- manage_share на ВЛАСНІЙ базі: ротація мусить справді змінити токен.
  SET LOCAL ROLE authenticated;
  PERFORM set_config('request.jwt.claims','{"email":"920001@telegram.propspace.app"}',true);
  SELECT * INTO r FROM manage_share('db','d3000000-0000-0000-0000-000000000001','rotate',NULL);
  IF r.error IS NOT NULL THEN
    RAISE EXCEPTION 'RPC-свіп: manage_share(rotate) на ВЛАСНІЙ базі відмовила: %', r.error;
  END IF;
  RESET ROLE;

  SELECT d.share_token INTO tok FROM databases d WHERE d.id='d3000000-0000-0000-0000-000000000001';
  IF tok = 'tok_sweep_db' THEN
    RAISE EXCEPTION 'RPC-свіп: manage_share(rotate) відзвітувала успіх, але токен не змінився';
  END IF;

  -- З 069 ротація забирає доступ у ВЖЕ підписаних (саме це обіцяє шит), тож
  -- рієлтор свіпу тут втрачає базу — а блок 13 нижче на неї спирається.
  -- Повторна підписка НОВИМ токеном повертає фікстуру і заодно доводить
  -- успішну гілку: роздане заново посилання пускає.
  SET LOCAL ROLE authenticated;
  PERFORM set_config('request.jwt.claims','{"email":"930001@telegram.propspace.app"}',true);
  SELECT * INTO r FROM subscribe_to_shared_db(tok);
  IF r.error IS NOT NULL THEN
    RAISE EXCEPTION 'RPC-свіп: підписка НОВИМ токеном після ротації відмовила: %', r.error;
  END IF;
  RESET ROLE;

  RAISE NOTICE '  ✓ RPC-свіп: усі клієнтські функції відпрацьовують на УСПІШНІЙ гілці';
END $$;

DO $$
DECLARE n INT;
BEGIN
  -- ── 13. 056: чужий обʼєкт не потрапляє у ПУБЛІЧНУ підбірку ──────────────
  -- Гіпотеза, яку я спершу «спростував» ХИБНИМ заміром (підбірка була
  -- чернеткою, тож превʼю віддавало нуль рядків з іншої причини). На
  -- ОПУБЛІКОВАНІЙ підбірці вона підтвердилась: рієлтор публікував назву,
  -- ціну й фото чужого обʼєкта поруч зі СВОЇМИ контактами.
  INSERT INTO auth.users (id,email,email_confirmed_at,raw_app_meta_data)
    SELECT v.id::uuid, v.email, now(), jsonb_build_object('tg_id', split_part(v.email,'@',1))
      FROM (VALUES ('e9000000-0000-0000-0000-000000000001','940001@telegram.propspace.app')) v(id,email);
  INSERT INTO users (id,tg_id,first_name,role) VALUES ('a9000000-0000-0000-0000-000000000001',940001,'ЖертваК','owner');
  INSERT INTO databases (id,owner_id,name,type,share_token) VALUES
    ('d9000000-0000-0000-0000-000000000001','a9000000-0000-0000-0000-000000000001','База жертви','business_center','tok_victim9');
  INSERT INTO properties (id,db_id,owner_id,name,status,share_token) VALUES
    ('f9000000-0000-0000-0000-000000000001','d9000000-0000-0000-0000-000000000001','a9000000-0000-0000-0000-000000000001','ТАЄМНИЙ ОБʼЄКТ ЖЕРТВИ','for_sale','tok_vprop9');
  -- Рієлтор `a3000000…` НЕ підписаний на базу жертви, підбірка опублікована.
  UPDATE collections SET is_draft = false WHERE id='11113000-0000-0000-0000-000000000001';

  -- ДРУГИЙ обʼєкт у ДОСТУПНІЙ базі — для позитивного контролю нижче.
  INSERT INTO properties (id,db_id,owner_id,name,status) VALUES
    ('f3000000-0000-0000-0000-000000000002','d3000000-0000-0000-0000-000000000001',
     'a2000000-0000-0000-0000-000000000001','Свіп-обʼєкт-2','free');

  SET LOCAL ROLE authenticated;
  PERFORM set_config('request.jwt.claims','{"email":"930001@telegram.propspace.app"}',true);
  BEGIN
    INSERT INTO collection_properties (collection_id, property_id)
    VALUES ('11113000-0000-0000-0000-000000000001','f9000000-0000-0000-0000-000000000001');
    RAISE EXCEPTION '056: рієлтор поклав ЧУЖИЙ обʼєкт у свою підбірку';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  -- АНТИВАКУУМ, і він тут НЕ формальність: без нього `WITH CHECK (false)` —
  -- тобто політика, що вбиває підбірки ЦІЛКОМ, — проходила цей блок зеленою.
  -- Перевірено виконанням. Позитив мусить іти саме через RLS (той самий
  -- `SET LOCAL ROLE authenticated`), бо фікстури вставляються від postgres,
  -- тобто повз політику, і доказом її працездатності не є.
  BEGIN
    INSERT INTO collection_properties (collection_id, property_id)
    VALUES ('11113000-0000-0000-0000-000000000001','f3000000-0000-0000-0000-000000000002');
    GET DIAGNOSTICS n = ROW_COUNT;
  EXCEPTION WHEN insufficient_privilege THEN n := 0;
  END;
  IF n <> 1 THEN
    RAISE EXCEPTION '056: рієлтор НЕ МОЖЕ додати ДОСТУПНИЙ обʼєкт — підбірки зламані ЦІЛКОМ (додано % рядків)', n;
  END IF;
  RESET ROLE;

  -- Друга половина: рядок, посаджений В ОБХІД політики (як зробила б будь-яка
  -- майбутня діра або як лежать легасі-рядки), не мусить світитись публічно.
  INSERT INTO collection_properties (collection_id, property_id)
  VALUES ('11113000-0000-0000-0000-000000000001','f9000000-0000-0000-0000-000000000001');

  SET LOCAL ROLE anon;
  PERFORM set_config('request.jwt.claims','',true);
  SELECT count(*) INTO n FROM get_public_collection_preview('tok_sweep_col')
   WHERE property_name = 'ТАЄМНИЙ ОБʼЄКТ ЖЕРТВИ';
  IF n <> 0 THEN
    RAISE EXCEPTION '056: публічна підбірка світить ЧУЖИЙ обʼєкт (% рядків)', n;
  END IF;
  -- Антивакуум: ВЛАСНИЙ обʼєкт підбірки мусить лишатись видимим.
  SELECT count(*) INTO n FROM get_public_collection_preview('tok_sweep_col')
   WHERE property_name = 'Свіп-обʼєкт';
  IF n <> 1 THEN
    RAISE EXCEPTION '056: фікс приховав і ЗАКОННИЙ обʼєкт підбірки (% рядків)', n;
  END IF;
  RESET ROLE;

  RAISE NOTICE '  ✓ 056: чужий обʼєкт не потрапляє й не світиться в публічній підбірці';
END $$;

DO $$
DECLARE n INT; victim UUID := 'a0000000-0000-0000-0000-00000000000a';
BEGIN
  -- ── 14. 057: хелпери не віддають ЧУЖИЙ id-граф ──────────────────────────
  -- Сім SECURITY DEFINER хелперів беруть UUID користувача параметром і мають
  -- EXECUTE від дефолтного PUBLIC. Доти будь-хто — включно з `anon` — питав
  -- про будь-кого. `users.id` жертви не секрет: `GuestHomeScreen` читає
  -- `guest_links.owner_id`, а `lookup_shared_db` віддає `owner_id` кожному,
  -- хто має шер-лінк.
  SET LOCAL ROLE authenticated;
  PERFORM set_config('request.jwt.claims','{"email":"900003@telegram.propspace.app"}',true);

  SELECT count(*) INTO n FROM get_owner_property_ids(victim);
  IF n <> 0 THEN
    RAISE EXCEPTION '057: Клим перелічив % обʼєктів Аліси', n;
  END IF;
  SELECT count(*) INTO n FROM get_owner_db_ids(victim);
  IF n <> 0 THEN
    RAISE EXCEPTION '057: Клим перелічив % баз Аліси', n;
  END IF;
  RESET ROLE;

  -- anon — те саме, і без жодного клейма.
  SET LOCAL ROLE anon;
  PERFORM set_config('request.jwt.claims','',true);
  SELECT count(*) INTO n FROM get_owner_property_ids(victim);
  IF n <> 0 THEN RAISE EXCEPTION '057: anon перелічив % обʼєктів Аліси', n; END IF;
  RESET ROLE;

  -- АНТИВАКУУМ: про СЕБЕ питати можна, інакше RLS-політики, які й кличуть ці
  -- хелпери, перестали б бачити власні дані — тобто «нуль» вище однаково
  -- пояснювався б і фіксом, і повністю зламаним хелпером.
  SET LOCAL ROLE authenticated;
  PERFORM set_config('request.jwt.claims','{"email":"900001@telegram.propspace.app"}',true);
  SELECT count(*) INTO n FROM get_owner_property_ids(victim);
  IF n < 1 THEN
    RAISE EXCEPTION '057: власник НЕ БАЧИТЬ власних обʼєктів через хелпер — RLS зламано цілком';
  END IF;
  RESET ROLE;

  RAISE NOTICE '  ✓ 057: хелпери віддають лише СВІЙ id-граф (анти-enumeration)';
END $$;

DO $$
DECLARE n INT; ok BOOLEAN;
BEGIN
  -- ── 15. 059: UUID обʼєкта — НЕ токен ────────────────────────────────────
  -- Правило 2 чеклісту §5: UUID не секрет. `get_public_db_preview` віддає
  -- `property_id` кожного обʼєкта бази, тож одного шер-лінка досить, щоб
  -- зібрати їх усі. Доти обидві функції приймали такий UUID замість токена:
  -- `record_public_view` (грант anon!) дозволяла накручувати ЧУЖУ аналітику,
  -- `lookup_shared_property` — діставати `db_id`.
  SET LOCAL ROLE anon;
  PERFORM set_config('request.jwt.claims','',true);

  ok := record_public_view('f3000000-0000-0000-0000-000000000001', 'prop');
  IF ok THEN
    RAISE EXCEPTION '059: anon накрутив перегляд по UUID обʼєкта — чужа аналітика підробляється';
  END IF;

  -- АНТИВАКУУМ: справжній токен мусить рахуватись, інакше «false» вище
  -- однаково пояснюється і фіксом, і функцією, зламаною цілком.
  ok := record_public_view('tok_sweep_prop', 'prop');
  IF NOT ok THEN
    RAISE EXCEPTION '059: справжній share-токен перестав рахувати перегляди — лічильник зламано';
  END IF;
  RESET ROLE;

  SET LOCAL ROLE authenticated;
  PERFORM set_config('request.jwt.claims','{"email":"930001@telegram.propspace.app"}',true);
  SELECT count(*) INTO n FROM lookup_shared_property('f3000000-0000-0000-0000-000000000001');
  IF n <> 0 THEN
    RAISE EXCEPTION '059: lookup_shared_property віддала обʼєкт за СИРИМ UUID';
  END IF;
  SELECT count(*) INTO n FROM lookup_shared_property('tok_sweep_prop');
  IF n <> 1 THEN
    RAISE EXCEPTION '059: lookup_shared_property не знаходить за СПРАВЖНІМ токеном (% рядків)', n;
  END IF;
  RESET ROLE;

  RAISE NOTICE '  ✓ 059: UUID обʼєкта не приймається як токен; справжній токен працює';
END $$;

DO $$
DECLARE r RECORD; tok_before TEXT; tok_after TEXT; n INT;
BEGIN
  -- ── 16. 060: «Відкликати» ЗНИЩУЄ токен, а не лише протермінює ────────────
  -- Токен — bearer-креденшл: хто зберіг, той тримає назавжди. Доти revoke
  -- ставив лише `share_expires_at = now()`, тож будь-який наступний
  -- `clear_expiry` ОЖИВЛЯВ старе посилання для всіх, хто його мав.
  SET LOCAL ROLE authenticated;
  PERFORM set_config('request.jwt.claims','{"email":"920001@telegram.propspace.app"}',true);

  SELECT d.share_token INTO tok_before FROM databases d
   WHERE d.id='d2000000-0000-0000-0000-000000000002';

  SELECT * INTO r FROM manage_share('db','d2000000-0000-0000-0000-000000000002','revoke',NULL);
  IF r.error IS NOT NULL THEN RAISE EXCEPTION '060: revoke відмовив: %', r.error; END IF;

  SELECT d.share_token INTO tok_after FROM databases d
   WHERE d.id='d2000000-0000-0000-0000-000000000002';
  IF tok_after = tok_before THEN
    RAISE EXCEPTION '060: revoke лишив ТОЙ САМИЙ токен — старе посилання можна оживити';
  END IF;

  -- І головне: «оживлення» терміну не воскрешає СТАРИЙ лінк.
  PERFORM manage_share('db','d2000000-0000-0000-0000-000000000002','clear_expiry',NULL);
  RESET ROLE;

  SET LOCAL ROLE anon;
  PERFORM set_config('request.jwt.claims','',true);
  SELECT count(*) INTO n FROM get_public_db_preview(tok_before);
  IF n <> 0 THEN
    RAISE EXCEPTION '060: СТАРИЙ токен ожив після clear_expiry (% рядків)', n;
  END IF;
  -- АНТИВАКУУМ: новий токен власника мусить працювати, інакше «нуль» вище
  -- однаково пояснюється і фіксом, і зламаним шарингом узагалі.
  SELECT count(*) INTO n FROM get_public_db_preview(tok_after);
  IF n < 1 THEN
    RAISE EXCEPTION '060: НОВИЙ токен не працює — шаринг зламано (% рядків)', n;
  END IF;
  RESET ROLE;

  RAISE NOTICE '  ✓ 060: revoke знищує токен; старий лінк не оживає, новий працює';
END $$;

DO $$
DECLARE ph TEXT; n INT;
BEGIN
  -- ── 17. 061: телефон на публічній /v — лише за згодою ───────────────────
  -- Токен безстроковий за замовчуванням, тож «один раз надіслав лінк» = «номер
  -- у нього назавжди». Контакт лишається (є `tg_username` — рідний канал
  -- Telegram), але НОМЕР тепер під прапорцем.
  -- ВЛАСНА фікстура, і це не педантизм: блок 16 щойно ЗРОТУВАВ `tok_alive`
  -- (у цьому й суть 060), тож спиратись на нього тут означало б міряти
  -- неіснуючий токен. Спіймав це власний антивакуум цього ж блоку.
  INSERT INTO databases (id,owner_id,name,type,share_token) VALUES
    ('d6100000-0000-0000-0000-000000000001','a2000000-0000-0000-0000-000000000001','База 061','business_center','tok_phone_061');
  INSERT INTO properties (id,db_id,owner_id,name,status) VALUES
    ('f6100000-0000-0000-0000-000000000001','d6100000-0000-0000-0000-000000000001','a2000000-0000-0000-0000-000000000001','Обʼєкт 061','free');
  UPDATE users SET phone = '+380501112233', public_phone = false, tg_username = 'vlasnyk'
   WHERE id = 'a2000000-0000-0000-0000-000000000001';

  SET LOCAL ROLE anon;
  PERFORM set_config('request.jwt.claims','',true);
  SELECT owner_phone INTO ph FROM get_public_db_preview('tok_phone_061') LIMIT 1;
  IF ph IS NOT NULL THEN
    RAISE EXCEPTION '061: номер телефону віддається публічно без згоди (%)', ph;
  END IF;
  -- Контакт не зникає повністю — інакше це не приватність, а зламана сторінка.
  SELECT count(*) INTO n FROM get_public_db_preview('tok_phone_061')
   WHERE owner_tg_username IS NOT NULL OR owner_first_name IS NOT NULL;
  IF n < 1 THEN
    RAISE EXCEPTION '061: разом із номером зникли ВСІ контакти — глядачу нічим звʼязатись';
  END IF;
  RESET ROLE;

  -- АНТИВАКУУМ: увімкнув — віддається. Інакше «NULL» вище однаково
  -- пояснюється і прапорцем, і тим, що колонку взагалі відірвали.
  UPDATE users SET public_phone = true WHERE id = 'a2000000-0000-0000-0000-000000000001';
  SET LOCAL ROLE anon;
  SELECT owner_phone INTO ph FROM get_public_db_preview('tok_phone_061') LIMIT 1;
  IF ph IS DISTINCT FROM '+380501112233' THEN
    RAISE EXCEPTION '061: власник УВІМКНУВ показ, а номер не віддається (%)', COALESCE(ph,'NULL');
  END IF;
  RESET ROLE;

  RAISE NOTICE '  ✓ 061: номер лише за згодою; решта контактів лишається';
END $$;

-- ── 063: перегляди редакторів і перегляди БАЗ ────────────────────────────────
-- Політика з 036 вимагала `property_id IN (owner ∪ realtor)`. Тобто редактор
-- команди не міг лишити слід перегляду взагалі, а рядок БАЗИ (`property_id`
-- NULL) не міг записати НІХТО: `NULL IN (...)` дає NULL, не TRUE.
--
-- Кожна перевірка тут ПАРНА. «Редактор не пише в чужу базу» саме по собі
-- однаково пояснюється і правильною політикою, і політикою, що не пускає
-- нікуди — рівно та пастка, на якій свого часу спалився storage-гард.
INSERT INTO auth.users (id,email,email_confirmed_at,raw_app_meta_data)
    SELECT v.id::uuid, v.email, now(), jsonb_build_object('tg_id', split_part(v.email,'@',1))
      FROM (VALUES
  ('e0000000-0000-0000-0000-0000000630ed','963001@telegram.propspace.app')) v(id,email);
INSERT INTO users (id,tg_id,first_name,role) VALUES
  ('a0000000-0000-0000-0000-0000000630ed',963001,'Едіт-редактор','owner');
INSERT INTO db_members (db_id,user_id,status,member_name) VALUES
  ('d0000000-0000-0000-0000-00000000000a','a0000000-0000-0000-0000-0000000630ed','active','Едіт');

DO $$
DECLARE n INT;
BEGIN
  PERFORM pg_temp.login('963001@telegram.propspace.app');
  SET LOCAL ROLE authenticated;

  -- ПОЗИТИВ 1: редактор лишає слід на КАРТЦІ бази, яку редагує.
  INSERT INTO property_views (property_id,viewer_id,viewer_name,action)
  VALUES ('f0000000-0000-0000-0000-00000000000a','a0000000-0000-0000-0000-0000000630ed','Едіт','view');

  -- ПОЗИТИВ 2: і на самій БАЗІ (рядок без обʼєкта) — те, чого не міг ніхто.
  INSERT INTO property_views (property_id,db_id,viewer_id,viewer_name,action)
  VALUES (NULL,'d0000000-0000-0000-0000-00000000000a','a0000000-0000-0000-0000-0000000630ed','Едіт','view');

  -- НЕГАТИВ 1: чужа картка (база Богдана) — не можна.
  BEGIN
    INSERT INTO property_views (property_id,viewer_id,viewer_name,action)
    VALUES ('f0000000-0000-0000-0000-00000000000b','a0000000-0000-0000-0000-0000000630ed','Едіт','view');
    RAISE EXCEPTION '063: редактор записав перегляд ЧУЖОЇ картки';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  -- НЕГАТИВ 2: чужа база.
  BEGIN
    INSERT INTO property_views (property_id,db_id,viewer_id,viewer_name,action)
    VALUES (NULL,'d0000000-0000-0000-0000-00000000000b','a0000000-0000-0000-0000-0000000630ed','Едіт','view');
    RAISE EXCEPTION '063: редактор записав перегляд ЧУЖОЇ бази';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  -- НЕГАТИВ 3: підставити ЧУЖУ особу (інваріант із 036 мусить вижити).
  BEGIN
    INSERT INTO property_views (property_id,viewer_id,viewer_name,action)
    VALUES ('f0000000-0000-0000-0000-00000000000a','a0000000-0000-0000-0000-00000000000a','Аліса','view');
    RAISE EXCEPTION '063: вдалось записати перегляд від ЧУЖОГО імені';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RESET ROLE;

  -- Власник БАЧИТЬ обидва сліди редактора — інакше фіча запису безглузда.
  PERFORM pg_temp.login('900001@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  SELECT count(*) INTO n FROM property_views
   WHERE viewer_id = 'a0000000-0000-0000-0000-0000000630ed';
  IF n <> 2 THEN
    RAISE EXCEPTION '063: власник бачить % слідів редактора замість 2', n;
  END IF;
  RESET ROLE;

  RAISE NOTICE '  ✓ 063: редактор пише сліди на своїй базі й картці, не пише на чужих';
END $$;

-- ── 064: орендодавець, успадкування база → обʼєкт ───────────────────────────
-- Дві половини, і друга важливіша. «Нова колонка віддається» саме по собі
-- НЕ ловить того, що коштувало гостьового екрана в 050: перевизначаючи
-- функцію, легко зсунути або втратити наявну колонку, і клієнт почне читати
-- сусіднє значення. Тому окремо звіряється ПОВНИЙ список колонок кожного
-- превʼю — імена й порядок.
INSERT INTO users (id,tg_id,first_name,role,public_phone) VALUES
  ('a0000000-0000-0000-0000-0000000640ed',964001,'Ліда-власниця','owner',false);
INSERT INTO databases (id,owner_id,name,type,share_token,landlord_name) VALUES
  ('d0000000-0000-0000-0000-0000000640ed','a0000000-0000-0000-0000-0000000640ed',
   'База Ліди','business_center','tok_ll_db','ТОВ «Дефолт-Інвест»');
INSERT INTO properties (id,db_id,owner_id,name,status,share_token,landlord_name) VALUES
  -- успадковує з бази
  ('f0000000-0000-0000-0000-0000006401aa','d0000000-0000-0000-0000-0000000640ed',
   'a0000000-0000-0000-0000-0000000640ed','Успадкований','free','tok_ll_inherit',NULL),
  -- перевизначає
  ('f0000000-0000-0000-0000-0000006402bb','d0000000-0000-0000-0000-0000000640ed',
   'a0000000-0000-0000-0000-0000000640ed','Перевизначений','free','tok_ll_own','ФОП Кравець');

DO $$
DECLARE v TEXT; cols TEXT;
BEGIN
  SET LOCAL ROLE anon;

  -- ПОЗИТИВ 1: обʼєкт без власного значення успадковує базу.
  SELECT property_landlord_name INTO v
    FROM get_public_property_preview('tok_ll_inherit');
  IF v IS DISTINCT FROM 'ТОВ «Дефолт-Інвест»' THEN
    RAISE EXCEPTION '064: успадкування з бази не працює (%)', COALESCE(v,'NULL');
  END IF;

  -- ПОЗИТИВ 2: власне значення ПЕРЕВАЖАЄ базу. Без цієї пари перша перевірка
  -- однаково проходила б і на функції, що завжди віддає значення бази.
  SELECT property_landlord_name INTO v
    FROM get_public_property_preview('tok_ll_own');
  IF v IS DISTINCT FROM 'ФОП Кравець' THEN
    RAISE EXCEPTION '064: перевизначення на обʼєкті не діє (%)', COALESCE(v,'NULL');
  END IF;

  -- Те саме для превʼю БАЗИ: обидва рядки в одній вибірці.
  SELECT string_agg(COALESCE(property_landlord_name,'∅'), '|' ORDER BY property_name)
    INTO v FROM get_public_db_preview('tok_ll_db');
  IF v IS DISTINCT FROM 'ФОП Кравець|ТОВ «Дефолт-Інвест»' THEN
    RAISE EXCEPTION '064: превʼю бази віддає хибне злиття (%)', COALESCE(v,'NULL');
  END IF;
  RESET ROLE;

  -- КОНТРАКТ: жодна наявна колонка не зникла і не зсунулась. Список — повний
  -- і в порядку; нова стоїть ОСТАННЬОЮ.
  SELECT string_agg(a.attname, ',' ORDER BY a.attnum) INTO cols
    FROM pg_proc p
    JOIN LATERAL unnest(p.proallargtypes, p.proargnames, p.proargmodes)
                 WITH ORDINALITY AS a(atttypid, attname, attmode, attnum) ON TRUE
   WHERE p.proname = 'get_public_property_preview' AND a.attmode = 't';
  IF cols IS DISTINCT FROM
     'property_id,property_name,property_status,property_floor,property_area_useful,'
     'property_area_total,property_area_basis,property_rent_type,property_rent_rate,'
     'property_utilities_rate,property_description,property_address,property_has_parking,'
     'property_parking_spaces,property_parking_type,property_ev_charger,property_sale_price,'
     'share_expires_at,db_id,db_name,db_type,db_color,owner_first_name,owner_last_name,'
     'owner_tg_username,owner_phone,owner_currency,photos,property_landlord_name,'
     'property_utilities' THEN
    RAISE EXCEPTION '064/081: контракт get_public_property_preview зламано — %', cols;
  END IF;

  RAISE NOTICE '  ✓ 064: орендодавець успадковується й перевизначається; контракт превʼю цілий';
END $$;


-- ═══════════════════════════════════════════════════════════════════════════
-- 15. 066 — якір особи, перелічення бакета фото, ціль гостьового лінка
-- ═══════════════════════════════════════════════════════════════════════════
DO $$
DECLARE
  v_uid  UUID;
  n      INT;
BEGIN
  -- ── ЯКІР ОСОБИ ───────────────────────────────────────────────────────────
  -- ПОЗИТИВ найперший і найважливіший: справжня адреса ЩЕ резолвиться. Без
  -- цього «чужа адреса не резолвиться» означало б лише «не резолвиться ніхто»
  -- — і ми б із чистою совістю поклали ВЕСЬ граф RLS.
  PERFORM pg_temp.login('900001@telegram.propspace.app');
  SELECT current_app_user_id() INTO v_uid;
  IF v_uid IS NULL THEN
    RAISE EXCEPTION '066: якір зламав НОРМАЛЬНИЙ вхід — current_app_user_id() віддає NULL';
  END IF;

  -- НЕГАТИВ 1: суфікс збігається, але локальна частина не самі цифри.
  PERFORM pg_temp.login('900001@evil.com@telegram.propspace.app');
  IF current_app_user_id() IS NOT NULL THEN
    RAISE EXCEPTION '066: адреса з двома @ резолвиться в особу — якоря немає';
  END IF;

  -- НЕГАТИВ 2: чужий домен із тим самим початком.
  PERFORM pg_temp.login('900001@telegram.propspace.app.evil.com');
  IF current_app_user_id() IS NOT NULL THEN
    RAISE EXCEPTION '066: домен-суфікс не заякорено справа';
  END IF;

  -- НЕГАТИВ 3: tg_id <= 0.
  PERFORM pg_temp.login('0@telegram.propspace.app');
  IF current_app_user_id() IS NOT NULL THEN
    RAISE EXCEPTION '066: tg_id = 0 резолвиться в особу';
  END IF;

  PERFORM set_config('request.jwt.claims', '', false);
  RAISE NOTICE '  ✓ 066: особа резолвиться лише з заякореної адреси й tg_id > 0';
END $$;

DO $$
DECLARE n INT;
BEGIN
  -- ── ПЕРЕЛІЧЕННЯ БАКЕТА ФОТО ──────────────────────────────────────────────
  -- Політика має бути НЕ для PUBLIC. Перевіряємо саме ролі: `USING` тут
  -- перевірити виконанням складно (потрібен реальний storage-контекст), а от
  -- «кому вона адресована» — рівно те, що було зламано.
  SELECT COUNT(*) INTO n
    FROM pg_policies
   WHERE schemaname = 'storage' AND tablename = 'objects'
     AND policyname = 'storage_photos_select'
     AND 'authenticated' = ANY(roles) AND NOT ('public' = ANY(roles));
  IF n <> 1 THEN
    RAISE EXCEPTION '066: storage_photos_select не звужено до authenticated (знайдено %)', n;
  END IF;

  -- І сам предикат мусить питати про власність, а не лише про бакет:
  -- `USING (bucket_id = ''photos'')` — це і був дефект.
  SELECT COUNT(*) INTO n
    FROM pg_policies
   WHERE schemaname = 'storage' AND tablename = 'objects'
     AND policyname = 'storage_photos_select'
     AND qual LIKE '%get_owner_property_ids%';
  IF n <> 1 THEN
    RAISE EXCEPTION '066: storage_photos_select не перевіряє власність';
  END IF;
  RAISE NOTICE '  ✓ 066: бакет фото більше не перелічується анонімом';
END $$;

DO $$
DECLARE
  v_owner  UUID;
  v_victim UUID;
  v_guest  UUID;
  v_db     UUID;
  n        INT;
BEGIN
  -- ── ГОСТЬОВИЙ ЛІНК: ЦІЛЬ МУСИТЬ НАЛЕЖАТИ ВИДАВЦЮ ─────────────────────────
  INSERT INTO users (tg_id, first_name, role) VALUES (966001, 'Аліса-видавець', 'owner')
    RETURNING id INTO v_owner;
  INSERT INTO users (tg_id, first_name, role) VALUES (966002, 'Богдан-жертва', 'owner')
    RETURNING id INTO v_victim;
  INSERT INTO users (tg_id, first_name, role) VALUES (966003, 'Клим-гість', 'owner')
    RETURNING id INTO v_guest;

  INSERT INTO databases (owner_id, name, type, color)
    VALUES (v_victim, 'База Богдана', 'business_center', 'blue') RETURNING id INTO v_db;

  -- Рядок, який 046 більше не дасть створити, але який МІГ бути посаджений
  -- до неї: видавець — Аліса, ціль — база Богдана.
  INSERT INTO guest_links (owner_id, db_id, guest_user_id, status, invite_token, label)
    VALUES (v_owner, v_db, v_guest, 'active', 'tok_066_cross', 'підкидень');

  PERFORM pg_temp.login('966003@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  SELECT COUNT(*) INTO n FROM databases WHERE id = v_db;
  RESET ROLE;
  IF n <> 0 THEN
    RAISE EXCEPTION '066: гість читає базу ЖЕРТВИ за лінком із чужою ціллю (% рядків)', n;
  END IF;

  -- ПОЗИТИВ: законний лінк (ціль належить видавцю) ЧИТАЄТЬСЯ. Без цієї пари
  -- «не видно нічого» і «не видно зайвого» нерозрізненні — рівно та помилка,
  -- через яку 056 колись «спростували» хибно.
  UPDATE guest_links SET owner_id = v_victim WHERE invite_token = 'tok_066_cross';
  PERFORM pg_temp.login('966003@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  SELECT COUNT(*) INTO n FROM databases WHERE id = v_db;
  RESET ROLE;
  IF n <> 1 THEN
    RAISE EXCEPTION '066: законний гостьовий лінк перестав відкривати базу (% рядків)', n;
  END IF;

  PERFORM set_config('request.jwt.claims', '', false);
  RAISE NOTICE '  ✓ 066: гість бачить базу лише коли ціль належить видавцю лінка';
END $$;

DO $$
DECLARE n INT; v_open UUID;
BEGIN
  -- ── 067/068: архів оренд — хто бачить і хто ПЕРЕПИСУЄ ─────────────────────
  -- Архів цінний рівно тим, що він правдивий: це історія правовідносин, до якої
  -- повертаються при спорі з орендарем. Тому питань тут два, а не одне:
  --   1) хто бачить (власник і редактор — так; чужий, гість, рієлтор, anon — ні);
  --   2) хто ПЕРЕПИСУЄ — НІХТО з клієнтів. Пише лише тригер (SECURITY DEFINER).
  -- Друге питання 067 пропускала: політики були FOR ALL, тобто РЕДАКТОР
  -- команди — принципал, якого запрошують і відкликають, — міг стерти або
  -- переписати всю історію власника.

  -- Антивакуум: фікстури вставили ЗАЙНЯТІ обʼєкти, тож тригер мусив відкрити
  -- по оренді в кожній базі. Без цього «бачить 0» нічого б не доводило.
  SELECT id INTO v_open FROM tenancies
   WHERE db_id = 'd0000000-0000-0000-0000-00000000000a' AND ended_at IS NULL LIMIT 1;
  IF v_open IS NULL THEN RAISE EXCEPTION '067: тригер не відкрив оренду на зайнятому обʼєкті — стенд вакуумний'; END IF;
  SELECT count(*) INTO n FROM tenancies WHERE db_id = 'd0000000-0000-0000-0000-00000000000b';
  IF n < 1 THEN RAISE EXCEPTION '067: у базі Богдана немає оренди — перевірка «чужого» вакуумна'; END IF;

  -- ── власник: СВОЄ бачить, чуже — ні ──
  PERFORM pg_temp.login('900001@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  SELECT count(*) INTO n FROM tenancies WHERE db_id = 'd0000000-0000-0000-0000-00000000000a';
  IF n < 1 THEN RAISE EXCEPTION '067: власник НЕ БАЧИТЬ власного архіву'; END IF;
  SELECT count(*) INTO n FROM tenancies WHERE db_id = 'd0000000-0000-0000-0000-00000000000b';
  IF n <> 0 THEN RAISE EXCEPTION '067: Аліса бачить % оренд у базі Богдана', n; END IF;

  -- власник теж НЕ ПЕРЕПИСУЄ: історія, яку можна відредагувати, доказом не є.
  -- Відмова буває двох форм, і обидві прийнятні: 0 рядків (політика не
  -- матчить) або `permission denied` (068 відкликала табличне право). Гард
  -- перевіряє РЕЗУЛЬТАТ, а не механізм — той самий підхід, що для anon вище.
  BEGIN
    UPDATE tenancies SET tenant_name = 'ПІДРОБКА' WHERE id = v_open;
    GET DIAGNOSTICS n = ROW_COUNT;
    IF n <> 0 THEN RAISE EXCEPTION '068: власник ПЕРЕПИСАВ орендаря в архіві'; END IF;
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    INSERT INTO tenancies (owner_id, db_id, property_name, tenant_name)
    VALUES ('a0000000-0000-0000-0000-00000000000a','d0000000-0000-0000-0000-00000000000a','Вигадана','Вигаданий');
    RAISE EXCEPTION '068: клієнт ВСТАВИВ вигадану оренду в архів';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RESET ROLE;

  -- ── редактор (Богдан, блок 6): БАЧИТЬ, але не стирає й не переписує ──
  PERFORM pg_temp.login('900002@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  SELECT count(*) INTO n FROM tenancies WHERE db_id = 'd0000000-0000-0000-0000-00000000000a';
  IF n < 1 THEN RAISE EXCEPTION '067: редактор команди НЕ БАЧИТЬ архіву бази, яку веде'; END IF;
  BEGIN
    UPDATE tenancies SET tenant_name = 'ПІДРОБКА' WHERE db_id = 'd0000000-0000-0000-0000-00000000000a';
    GET DIAGNOSTICS n = ROW_COUNT;
    IF n <> 0 THEN RAISE EXCEPTION '068: РЕДАКТОР переписав % рядків архіву власника', n; END IF;
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    DELETE FROM tenancies WHERE db_id = 'd0000000-0000-0000-0000-00000000000a';
    GET DIAGNOSTICS n = ROW_COUNT;
    IF n <> 0 THEN RAISE EXCEPTION '068: РЕДАКТОР стер % рядків архіву власника', n; END IF;
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RESET ROLE;

  -- ── гість (Клим, блок 5) і рієлтор-підписник: не бачать нічого ──
  INSERT INTO realtor_subscriptions (realtor_id, db_id)
  VALUES ('a0000000-0000-0000-0000-00000000000c','d0000000-0000-0000-0000-00000000000a')
  ON CONFLICT DO NOTHING;
  PERFORM pg_temp.login('900003@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  -- позитив поруч: той самий Клим реально має доступ до БАЗИ (як рієлтор),
  -- тобто «0 оренд» — це відмова саме архіву, а не відсутність будь-якого доступу.
  SELECT count(*) INTO n FROM databases WHERE id = 'd0000000-0000-0000-0000-00000000000a';
  IF n < 1 THEN RAISE EXCEPTION '067: фікстура рієлтора не дала доступу до бази — перевірка вакуумна'; END IF;
  SELECT count(*) INTO n FROM tenancies;
  IF n <> 0 THEN RAISE EXCEPTION '067: рієлтор/гість бачить % рядків архіву власника', n; END IF;
  RESET ROLE;

  -- ── anon ──
  PERFORM set_config('request.jwt.claims', '', false);
  PERFORM set_config('request.jwt.claim.role', 'anon', false);
  SET LOCAL ROLE anon;
  BEGIN
    SELECT count(*) INTO n FROM tenancies;
    IF n <> 0 THEN RAISE EXCEPTION '067: anon читає % рядків архіву', n; END IF;
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RESET ROLE;

  -- ── і головне: без клієнтських прав на запис ТРИГЕР ПИШЕ ДАЛІ ──
  -- Якби функція виконувалась від імені викликача, прибрані політики тихо
  -- зупинили б архів — і звільнення знову стирало б правовідносини безслідно.
  PERFORM pg_temp.login('900001@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  UPDATE properties SET status = 'free', tenant_name = NULL
   WHERE id = 'f0000000-0000-0000-0000-00000000000a';
  RESET ROLE;
  SELECT count(*) INTO n FROM tenancies WHERE id = v_open AND ended_at IS NOT NULL AND tenant_name = 'Орендар А';
  IF n <> 1 THEN RAISE EXCEPTION '068: після звільнення оренда НЕ ЗАКРИЛАСЬ (або з підробленим орендарем)'; END IF;

  PERFORM set_config('request.jwt.claims', '', false);
  RAISE NOTICE '  ✓ 067/068: архів бачать власник і редактор; ніхто з клієнтів не переписує; тригер пише далі';
END $$;

-- ── 069: роль, яку забирали, і доступ, якого не забирали ─────────────────────
-- Обидва дефекти — «сервер робить не те, що обіцяє інтерфейс», і обидва
-- знайдено ВИКОНАННЯМ, а не читанням. Кожна перевірка має три сторони: що
-- мусить змінитись, що мусить ЛИШИТИСЬ (антигард на надто широкий фікс), і
-- позитив, без якого «нуль» нічого не доводить.
INSERT INTO auth.users (id,email,email_confirmed_at,raw_app_meta_data)
    SELECT v.id::uuid, v.email, now(), jsonb_build_object('tg_id', split_part(v.email,'@',1))
      FROM (VALUES
  ('e6900000-0000-0000-0000-000000000001','969001@telegram.propspace.app'),
  ('e6900000-0000-0000-0000-000000000002','969002@telegram.propspace.app'),
  ('e6900000-0000-0000-0000-000000000003','969003@telegram.propspace.app'),
  ('e6900000-0000-0000-0000-000000000004','969004@telegram.propspace.app'),
  ('e6900000-0000-0000-0000-000000000005','969005@telegram.propspace.app')) v(id,email);
INSERT INTO users (id,tg_id,first_name,role) VALUES
  ('a6900000-0000-0000-0000-000000000001',969001,'Власник69','owner'),
  ('a6900000-0000-0000-0000-000000000002',969002,'Рієлтор69','realtor'),
  ('a6900000-0000-0000-0000-000000000003',969003,'Новачок69','owner'),
  ('a6900000-0000-0000-0000-000000000004',969004,'Інший69','owner'),
  ('a6900000-0000-0000-0000-000000000005',969005,'Редактор69','realtor');
INSERT INTO databases (id,owner_id,name,type,share_token) VALUES
  ('d6900000-0000-0000-0000-000000000001','a6900000-0000-0000-0000-000000000001','База69','business_center','tok69_live'),
  ('d6900000-0000-0000-0000-000000000004','a6900000-0000-0000-0000-000000000004','Чужа69','business_center','tok69_other');
INSERT INTO properties (id,db_id,owner_id,name,status,share_token) VALUES
  ('f6900000-0000-0000-0000-000000000001','d6900000-0000-0000-0000-000000000001','a6900000-0000-0000-0000-000000000001','Офіс69','free','tok69_p1'),
  ('f6900000-0000-0000-0000-000000000004','d6900000-0000-0000-0000-000000000004','a6900000-0000-0000-0000-000000000004','Склад69','free','tok69_p4');
-- Інший69 запрошує гостями двох людей на свій обʼєкт.
INSERT INTO guest_links (id,owner_id,property_id,invite_token,label,status) VALUES
  ('c6900000-0000-0000-0000-000000000001','a6900000-0000-0000-0000-000000000004','f6900000-0000-0000-0000-000000000004','gtok69_owner','Власнику з базою','pending'),
  ('c6900000-0000-0000-0000-000000000002','a6900000-0000-0000-0000-000000000004','f6900000-0000-0000-0000-000000000004','gtok69_new','Новачку','pending');
-- Редактор команди бази Власника69 — щоб довести, що відкликання ЛІНКА
-- команди не чіпає (окремий механізм зі своїм відкликанням).
INSERT INTO db_members (db_id,user_id,role,status) VALUES
  ('d6900000-0000-0000-0000-000000000001','a6900000-0000-0000-0000-000000000005','editor','active');

DO $$
DECLARE v JSONB; r RECORD; n INT; tok TEXT;
BEGIN
  -- ── 1. Гостьове запрошення не знижує власника, що МАЄ бази ──────────────
  PERFORM pg_temp.login('969001@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  v := claim_guest_link('gtok69_owner');
  IF v ? 'error' THEN RAISE EXCEPTION '069: клейм власником із базою відмовив: %', v->>'error'; END IF;
  -- Позитив: доступ гостя справді надано, інакше «роль лишилась» нічого не варта.
  SELECT count(*) INTO n FROM properties WHERE id = 'f6900000-0000-0000-0000-000000000004';
  IF n <> 1 THEN RAISE EXCEPTION '069: прийняте запрошення не дало доступу до обʼєкта (% рядків)', n; END IF;
  RESET ROLE;
  IF (SELECT role FROM users WHERE id = 'a6900000-0000-0000-0000-000000000001') <> 'owner' THEN
    RAISE EXCEPTION '069: власника з базою ЗНИЖЕНО до гостя — його власні бази зникли з таббару, а повернути роль не можна';
  END IF;

  -- Антигард: дефолтний власник БЕЗ баз (онбординг) гостем стати МУСИТЬ —
  -- інакше гість після клейму опинився б на порожньому екрані «Мої бази».
  PERFORM pg_temp.login('969003@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  v := claim_guest_link('gtok69_new');
  IF v ? 'error' THEN RAISE EXCEPTION '069: клейм новачком відмовив: %', v->>'error'; END IF;
  RESET ROLE;
  IF (SELECT role FROM users WHERE id = 'a6900000-0000-0000-0000-000000000003') <> 'guest' THEN
    RAISE EXCEPTION '069: дефолтний власник без баз НЕ став гостем — фікс надто широкий';
  END IF;

  -- ── 2. Оновлення й відкликання посилання забирають доступ у ПІДПИСАНИХ ──
  PERFORM pg_temp.login('969002@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  SELECT * INTO r FROM subscribe_to_shared_db('tok69_live');
  IF r.error IS NOT NULL THEN RAISE EXCEPTION '069: підписка живим токеном відмовила: %', r.error; END IF;
  SELECT count(*) INTO n FROM properties_realtor WHERE db_id = 'd6900000-0000-0000-0000-000000000001';
  IF n < 1 THEN RAISE EXCEPTION '069: підписаний рієлтор не бачить базу — перевірки нижче були б вакуумні'; END IF;
  RESET ROLE;

  -- Термін — про ЛІНК (нові приєднання), а не про тих, хто вже працює.
  PERFORM pg_temp.login('969001@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  SELECT * INTO r FROM manage_share('db','d6900000-0000-0000-0000-000000000001','set_expiry',7);
  IF r.error IS NOT NULL THEN RAISE EXCEPTION '069: set_expiry відмовив: %', r.error; END IF;
  RESET ROLE;
  PERFORM pg_temp.login('969002@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  SELECT count(*) INTO n FROM properties_realtor WHERE db_id = 'd6900000-0000-0000-0000-000000000001';
  IF n < 1 THEN RAISE EXCEPTION '069: ТЕРМІН дії лінка забрав доступ у вже підписаного рієлтора — так не задумано'; END IF;
  RESET ROLE;

  -- «Оновити посилання»: «Усі, з ким ви ділились, втратять доступ».
  PERFORM pg_temp.login('969001@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  SELECT * INTO r FROM manage_share('db','d6900000-0000-0000-0000-000000000001','rotate',NULL);
  IF r.error IS NOT NULL THEN RAISE EXCEPTION '069: rotate відмовив: %', r.error; END IF;
  tok := r.share_token;
  RESET ROLE;
  PERFORM pg_temp.login('969002@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  SELECT count(*) INTO n FROM properties_realtor WHERE db_id = 'd6900000-0000-0000-0000-000000000001';
  IF n <> 0 THEN RAISE EXCEPTION '069: «Оновити посилання» НЕ забрав доступ у підписаного рієлтора (% обʼєктів)', n; END IF;
  SELECT count(*) INTO n FROM databases WHERE id = 'd6900000-0000-0000-0000-000000000001';
  IF n <> 0 THEN RAISE EXCEPTION '069: після оновлення посилання рієлтор і далі бачить саму базу'; END IF;
  -- Позитив: НОВЕ посилання працює — інакше «нуль» пояснювався б зламаним шарингом.
  SELECT * INTO r FROM subscribe_to_shared_db(tok);
  IF r.error IS NOT NULL THEN RAISE EXCEPTION '069: НОВЕ посилання не пускає: %', r.error; END IF;
  SELECT count(*) INTO n FROM properties_realtor WHERE db_id = 'd6900000-0000-0000-0000-000000000001';
  IF n < 1 THEN RAISE EXCEPTION '069: підписка НОВИМ посиланням не дала доступу'; END IF;
  RESET ROLE;

  -- «Відкликати доступ».
  PERFORM pg_temp.login('969001@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  SELECT * INTO r FROM manage_share('db','d6900000-0000-0000-0000-000000000001','revoke',NULL);
  IF r.error IS NOT NULL THEN RAISE EXCEPTION '069: revoke відмовив: %', r.error; END IF;
  RESET ROLE;
  PERFORM pg_temp.login('969002@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  SELECT count(*) INTO n FROM properties_realtor WHERE db_id = 'd6900000-0000-0000-0000-000000000001';
  IF n <> 0 THEN RAISE EXCEPTION '069: «Відкликати доступ» НЕ забрав доступ у підписаного рієлтора (% обʼєктів)', n; END IF;
  RESET ROLE;

  -- Команда — окремий механізм: відкликання ЛІНКА її не чіпає.
  PERFORM pg_temp.login('969005@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  SELECT count(*) INTO n FROM properties WHERE db_id = 'd6900000-0000-0000-0000-000000000001';
  IF n < 1 THEN RAISE EXCEPTION '069: відкликання посилання вигнало редактора КОМАНДИ — це інший механізм'; END IF;
  RESET ROLE;

  PERFORM set_config('request.jwt.claims', '', false);
  RAISE NOTICE '  ✓ 069: власник із базами лишається власником; rotate/revoke забирають доступ у підписаних, термін і команду — ні';
END $$;

-- ════════════════════════════════════════════════════════════════════════════
-- 071: НАДХОДЖЕННЯ — пише лише той, хто володіє обʼєктом або редагує базу
-- ════════════════════════════════════════════════════════════════════════════
-- Правило 11 на новій таблиці: знати `record_id` чужого періоду НЕ досить.
-- Кожна відмова має пару-позитив — без неї «нуль» означав би й «відмовили
-- всім» (той клас уже коштував раунду на storage, 054).
INSERT INTO auth.users (id,email,email_confirmed_at,raw_app_meta_data)
    SELECT v.id::uuid, v.email, now(), jsonb_build_object('tg_id', split_part(v.email,'@',1))
      FROM (VALUES
  ('e7100000-0000-0000-0000-000000000001','971001@telegram.propspace.app'),
  ('e7100000-0000-0000-0000-000000000002','971002@telegram.propspace.app'),
  ('e7100000-0000-0000-0000-000000000003','971003@telegram.propspace.app'),
  ('e7100000-0000-0000-0000-000000000004','971004@telegram.propspace.app')) v(id,email);
INSERT INTO users (id,tg_id,first_name,role) VALUES
  ('a7100000-0000-0000-0000-000000000001',971001,'Власник71','owner'),
  ('a7100000-0000-0000-0000-000000000002',971002,'Чужий71','owner'),
  ('a7100000-0000-0000-0000-000000000003',971003,'Редактор71','realtor'),
  ('a7100000-0000-0000-0000-000000000004',971004,'Гість71','guest');
INSERT INTO databases (id,owner_id,name,type,share_token) VALUES
  ('d7100000-0000-0000-0000-000000000001','a7100000-0000-0000-0000-000000000001','База71','business_center','tok71_db');
INSERT INTO properties (id,db_id,owner_id,name,status,tenant_name,share_token) VALUES
  ('f7100000-0000-0000-0000-000000000001','d7100000-0000-0000-0000-000000000001','a7100000-0000-0000-0000-000000000001','Офіс71','occupied','ТОВ71','tok71_p1');
INSERT INTO db_members (db_id,user_id,role,status) VALUES
  ('d7100000-0000-0000-0000-000000000001','a7100000-0000-0000-0000-000000000003','editor','active');
INSERT INTO guest_links (owner_id,property_id,invite_token,label,status,guest_user_id) VALUES
  ('a7100000-0000-0000-0000-000000000001','f7100000-0000-0000-0000-000000000001','gtok71','Орендар','active','a7100000-0000-0000-0000-000000000004');

DO $$
DECLARE v JSONB; n INT; rid UUID; amt FLOAT;
  pid CONSTANT UUID := 'f7100000-0000-0000-0000-000000000001';
BEGIN
  -- ── Власник: повний цикл під RLS ────────────────────────────────────────
  PERFORM pg_temp.login('971001@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  v := record_rent_payment(pid, DATE '2026-09-05', 1000, now(), 'Готівка', 1800);
  IF v->>'error' IS NOT NULL OR v->>'status' IS DISTINCT FROM 'partial' THEN
    RAISE EXCEPTION '071: власник НЕ МОЖЕ вписати надходження у свій обʼєкт (%)', v;
  END IF;
  rid := (v->>'record_id')::UUID;
  SELECT count(*) INTO n FROM rent_payment_parts WHERE record_id = rid;
  IF n <> 1 THEN RAISE EXCEPTION '071: власник не бачить власного надходження (%)', n; END IF;
  RESET ROLE;

  -- ── Чужий власник: не бачить, не вписує, не править, не видаляє ─────────
  PERFORM pg_temp.login('971002@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  SELECT count(*) INTO n FROM rent_payment_parts;
  IF n <> 0 THEN RAISE EXCEPTION '071: чужий власник бачить % надходжень', n; END IF;
  BEGIN
    INSERT INTO rent_payment_parts (record_id, amount, paid_at) VALUES (rid, 999, now());
    RAISE EXCEPTION '071: чужий власник ВПИСАВ надходження в чужий період — сума жертви зміниться';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  UPDATE rent_payment_parts SET amount = 1 WHERE record_id = rid;
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 0 THEN RAISE EXCEPTION '071: чужий власник змінив % надходжень', n; END IF;
  DELETE FROM rent_payment_parts WHERE record_id = rid;
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 0 THEN RAISE EXCEPTION '071: чужий власник видалив % надходжень', n; END IF;
  -- RPC іде під RLS: обʼєкт невидимий → «не знайдено», а не запис.
  v := record_rent_payment(pid, DATE '2026-09-05', 999, now(), NULL, NULL);
  IF v->>'error' IS DISTINCT FROM 'not_found' THEN
    RAISE EXCEPTION '071: RPC пустив чужого власника (%)', v;
  END IF;
  RESET ROLE;
  SELECT amount INTO amt FROM rent_payment_records WHERE id = rid;
  IF amt <> 1000 THEN RAISE EXCEPTION '071: сума жертви змінилась на % після спроб чужого', amt; END IF;

  -- ── Редактор команди: працює з базою, яку редагує (позитив) ─────────────
  PERFORM pg_temp.login('971003@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  v := record_rent_payment(pid, DATE '2026-09-05', 800, now(), NULL, NULL);
  IF v->>'error' IS NOT NULL OR v->>'status' IS DISTINCT FROM 'paid' THEN
    RAISE EXCEPTION '071: редактор НЕ МОЖЕ вписати надходження в базу команди (%)', v;
  END IF;
  SELECT count(*) INTO n FROM rent_payment_parts WHERE record_id = rid;
  IF n <> 2 THEN RAISE EXCEPTION '071: редактор не бачить надходжень своєї бази (%)', n; END IF;
  RESET ROLE;

  -- ── Гість (орендар): період бачить (027), надходжень — ні, писати — ні ──
  PERFORM pg_temp.login('971004@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  SELECT count(*) INTO n FROM rent_payment_records WHERE id = rid;
  IF n <> 1 THEN RAISE EXCEPTION '071: гість перестав бачити свій період — фікстура не та, «нуль» нижче нічого не доведе'; END IF;
  SELECT count(*) INTO n FROM rent_payment_parts;
  IF n <> 0 THEN RAISE EXCEPTION '071: гість бачить % надходжень', n; END IF;
  BEGIN
    v := record_rent_payment(pid, DATE '2026-10-05', 5000, now(), NULL, NULL);
    RAISE EXCEPTION '071: гість ВПИСАВ платіж собі сам (%)', v;
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RESET ROLE;

  -- ── anon: ні таблиці, ні функції ──────────────────────────────────────────
  IF has_function_privilege('anon', 'public.record_rent_payment(uuid,date,numeric,timestamptz,text,numeric)', 'EXECUTE') THEN
    RAISE EXCEPTION '071: anon має EXECUTE на record_rent_payment — дефолтний PUBLIC не знято';
  END IF;
  IF NOT has_function_privilege('authenticated', 'public.record_rent_payment(uuid,date,numeric,timestamptz,text,numeric)', 'EXECUTE') THEN
    RAISE EXCEPTION '071: authenticated не може викликати record_rent_payment — фіча мертва';
  END IF;
  IF has_table_privilege('anon', 'public.rent_payment_parts', 'INSERT') THEN
    RAISE EXCEPTION '071: anon має INSERT на rent_payment_parts';
  END IF;

  PERFORM set_config('request.jwt.claims', '', false);
  RAISE NOTICE '  ✓ 071: надходження пишуть власник і редактор; чужий, гість і anon — ні';
END $$;

-- ════════════════════════════════════════════════════════════════════════════
-- 072: ІСТОРІЯ УМОВ — бачать власник і редактор, ПИСАТИ не може ніхто з
-- клієнтів; суму періоду міняє той, хто веде платежі
-- ════════════════════════════════════════════════════════════════════════════
-- Позитив на кожну відмову: «історію не змінити» нічого не варте, якщо тригер
-- теж перестав її писати (той клас 068 перевіряв окремо — тут так само).
INSERT INTO auth.users (id,email,email_confirmed_at,raw_app_meta_data)
    SELECT v.id::uuid, v.email, now(), jsonb_build_object('tg_id', split_part(v.email,'@',1))
      FROM (VALUES
  ('e7200000-0000-0000-0000-000000000001','972001@telegram.propspace.app'),
  ('e7200000-0000-0000-0000-000000000002','972002@telegram.propspace.app'),
  ('e7200000-0000-0000-0000-000000000003','972003@telegram.propspace.app'),
  ('e7200000-0000-0000-0000-000000000004','972004@telegram.propspace.app')) v(id,email);
INSERT INTO users (id,tg_id,first_name,role) VALUES
  ('a7200000-0000-0000-0000-000000000001',972001,'Власник72','owner'),
  ('a7200000-0000-0000-0000-000000000002',972002,'Чужий72','owner'),
  ('a7200000-0000-0000-0000-000000000003',972003,'Редактор72','realtor'),
  ('a7200000-0000-0000-0000-000000000004',972004,'Гість72','guest');
INSERT INTO databases (id,owner_id,name,type,share_token) VALUES
  ('d7200000-0000-0000-0000-000000000001','a7200000-0000-0000-0000-000000000001','База72','business_center','tok72_db');
INSERT INTO properties (id,db_id,owner_id,name,status,tenant_name,rent_type,rent_rate,share_token) VALUES
  ('f7200000-0000-0000-0000-000000000001','d7200000-0000-0000-0000-000000000001','a7200000-0000-0000-0000-000000000001','Офіс72','occupied','ТОВ72','fixed',1800,'tok72_p1');
INSERT INTO db_members (db_id,user_id,role,status) VALUES
  ('d7200000-0000-0000-0000-000000000001','a7200000-0000-0000-0000-000000000003','editor','active');
INSERT INTO guest_links (owner_id,property_id,invite_token,label,status,guest_user_id) VALUES
  ('a7200000-0000-0000-0000-000000000001','f7200000-0000-0000-0000-000000000001','gtok72','Орендар','active','a7200000-0000-0000-0000-000000000004');

DO $$
DECLARE v JSONB; n INT;
  pid CONSTANT UUID := 'f7200000-0000-0000-0000-000000000001';
BEGIN
  -- ── Власник міняє ставку під RLS → тригер пише (позитив) ────────────────
  PERFORM pg_temp.login('972001@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  UPDATE properties SET rent_rate = 2000 WHERE id = pid;
  SELECT count(*) INTO n FROM property_rent_terms WHERE property_id = pid;
  IF n <> 1 THEN RAISE EXCEPTION '072: власник змінив ставку, а історії не видно (%)', n; END IF;
  -- …але сам історію не пише й не править: інакше «ставка тоді» — це те, що
  -- власник захотів заднім числом.
  BEGIN
    INSERT INTO property_rent_terms (property_id, rent_rate, valid_until) VALUES (pid, 1, now());
    RAISE EXCEPTION '072: власник ВПИСАВ рядок в історію умов';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    UPDATE property_rent_terms SET rent_rate = 1 WHERE property_id = pid;
    RAISE EXCEPTION '072: власник ПЕРЕПИСАВ історію умов';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    DELETE FROM property_rent_terms WHERE property_id = pid;
    RAISE EXCEPTION '072: власник СТЕР історію умов';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  v := set_rent_amount_due(pid, DATE '2026-09-05', 900);
  IF v->>'error' IS NOT NULL THEN RAISE EXCEPTION '072: власник НЕ МОЖЕ змінити суму свого періоду (%)', v; END IF;
  RESET ROLE;

  -- ── Редактор: бачить історію, його зміна теж пишеться, суму міняє ───────
  PERFORM pg_temp.login('972003@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  UPDATE properties SET rent_rate = 2100 WHERE id = pid;
  SELECT count(*) INTO n FROM property_rent_terms WHERE property_id = pid;
  IF n <> 2 THEN RAISE EXCEPTION '072: редактор не бачить історію своєї бази або його зміна не записалась (%)', n; END IF;
  v := set_rent_amount_due(pid, DATE '2026-09-05', 950);
  IF v->>'error' IS NOT NULL THEN RAISE EXCEPTION '072: редактор НЕ МОЖЕ змінити суму періоду бази команди (%)', v; END IF;
  RESET ROLE;

  -- ── Чужий власник: не бачить і не міняє ──────────────────────────────────
  PERFORM pg_temp.login('972002@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  SELECT count(*) INTO n FROM property_rent_terms;
  IF n <> 0 THEN RAISE EXCEPTION '072: чужий власник бачить % рядків історії умов', n; END IF;
  v := set_rent_amount_due(pid, DATE '2026-09-05', 1);
  IF v->>'error' IS DISTINCT FROM 'not_found' THEN RAISE EXCEPTION '072: чужий власник змінив суму періоду (%)', v; END IF;
  RESET ROLE;

  -- ── Гість (орендар): ні історії, ні зміни суми собі ─────────────────────
  PERFORM pg_temp.login('972004@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  SELECT count(*) INTO n FROM property_rent_terms;
  IF n <> 0 THEN RAISE EXCEPTION '072: гість бачить % рядків історії умов', n; END IF;
  BEGIN
    v := set_rent_amount_due(pid, DATE '2026-10-05', 1);
    IF v->>'error' IS NULL THEN RAISE EXCEPTION '072: гість ЗМЕНШИВ собі суму до сплати (%)', v; END IF;
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RESET ROLE;

  -- Сума періоду після всіх спроб — та, яку поставив редактор.
  SELECT count(*) INTO n FROM rent_payment_records
   WHERE property_id = pid AND due_date = DATE '2026-09-05' AND amount_due = 950;
  IF n <> 1 THEN RAISE EXCEPTION '072: сума періоду змінилась після спроб чужого/гостя'; END IF;
  SELECT count(*) INTO n FROM rent_payment_records WHERE property_id = pid AND due_date = DATE '2026-10-05';
  IF n <> 0 THEN RAISE EXCEPTION '072: спроба гостя лишила період'; END IF;

  -- ── anon ──────────────────────────────────────────────────────────────────
  IF has_function_privilege('anon', 'public.set_rent_amount_due(uuid,date,numeric)', 'EXECUTE') THEN
    RAISE EXCEPTION '072: anon має EXECUTE на set_rent_amount_due — дефолтний PUBLIC не знято';
  END IF;
  IF NOT has_function_privilege('authenticated', 'public.set_rent_amount_due(uuid,date,numeric)', 'EXECUTE') THEN
    RAISE EXCEPTION '072: authenticated не може викликати set_rent_amount_due — фіча мертва';
  END IF;
  IF has_table_privilege('anon', 'public.property_rent_terms', 'SELECT') THEN
    RAISE EXCEPTION '072: anon має SELECT на property_rent_terms';
  END IF;

  PERFORM set_config('request.jwt.claims', '', false);
  RAISE NOTICE '  ✓ 072: історію умов пише лише тригер; бачать власник і редактор; суму періоду міняють вони ж';
END $$;

-- ════════════════════════════════════════════════════════════════════════════
-- 073: ЖУРНАЛ ЗМІН — бачать власник і редактор; ПИСАТИ не може ніхто з
-- клієнтів; дії редактора під RLS записуються з його іменем
-- ════════════════════════════════════════════════════════════════════════════
INSERT INTO auth.users (id,email,email_confirmed_at,raw_app_meta_data)
    SELECT v.id::uuid, v.email, now(), jsonb_build_object('tg_id', split_part(v.email,'@',1))
      FROM (VALUES
  ('e7300000-0000-0000-0000-000000000001','973001@telegram.propspace.app'),
  ('e7300000-0000-0000-0000-000000000002','973002@telegram.propspace.app'),
  ('e7300000-0000-0000-0000-000000000003','973003@telegram.propspace.app'),
  ('e7300000-0000-0000-0000-000000000004','973004@telegram.propspace.app')) v(id,email);
INSERT INTO users (id,tg_id,first_name,role) VALUES
  ('a7300000-0000-0000-0000-000000000001',973001,'Власник73','owner'),
  ('a7300000-0000-0000-0000-000000000002',973002,'Чужий73','owner'),
  ('a7300000-0000-0000-0000-000000000003',973003,'Редактор73','realtor'),
  ('a7300000-0000-0000-0000-000000000004',973004,'Гість73','guest');
INSERT INTO databases (id,owner_id,name,type,share_token) VALUES
  ('d7300000-0000-0000-0000-000000000001','a7300000-0000-0000-0000-000000000001','База73','business_center','tok73_db');
INSERT INTO properties (id,db_id,owner_id,name,status,tenant_name,rent_type,rent_rate,share_token) VALUES
  ('f7300000-0000-0000-0000-000000000001','d7300000-0000-0000-0000-000000000001','a7300000-0000-0000-0000-000000000001','Офіс73','occupied','ТОВ73','fixed',1800,'tok73_p1');
INSERT INTO db_members (db_id,user_id,role,status) VALUES
  ('d7300000-0000-0000-0000-000000000001','a7300000-0000-0000-0000-000000000003','editor','active');
INSERT INTO guest_links (owner_id,property_id,invite_token,label,status,guest_user_id) VALUES
  ('a7300000-0000-0000-0000-000000000001','f7300000-0000-0000-0000-000000000001','gtok73','Орендар','active','a7300000-0000-0000-0000-000000000004');

DO $$
DECLARE v JSONB; n INT; who TEXT;
  pid CONSTANT UUID := 'f7300000-0000-0000-0000-000000000001';
  did CONSTANT UUID := 'd7300000-0000-0000-0000-000000000001';
BEGIN
  -- ── Редактор під RLS: дія записується, ім'я — його (позитив) ────────────
  PERFORM pg_temp.login('973003@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  UPDATE properties SET rent_rate = 1900 WHERE id = pid;
  v := record_rent_payment(pid, DATE '2026-09-05', 500, now(), NULL, 1900);
  IF v->>'error' IS NOT NULL THEN RAISE EXCEPTION '073: фікстура: %', v; END IF;
  SELECT count(*) INTO n FROM db_activity WHERE db_id = did AND actor_name = 'Редактор73';
  IF n <> 2 THEN RAISE EXCEPTION '073: редактор не бачить своїх дій у журналі бази або вони не записались (%)', n; END IF;
  SELECT created_by_name INTO who FROM rent_payment_parts WHERE id = (v->>'part_id')::UUID;
  IF who IS DISTINCT FROM 'Редактор73' THEN RAISE EXCEPTION '073: автор надходження під RLS — %', who; END IF;
  -- Журнал не переписати ні йому…
  BEGIN
    INSERT INTO db_activity (db_id, kind, actor_name) VALUES (did, 'property_created', 'Власник73');
    RAISE EXCEPTION '073: редактор ВПИСАВ подію від імені власника';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    DELETE FROM db_activity WHERE db_id = did;
    RAISE EXCEPTION '073: редактор СТЕР журнал змін';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RESET ROLE;

  -- ── …ні власнику, хоча той бачить усе ────────────────────────────────────
  PERFORM pg_temp.login('973001@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  SELECT count(*) INTO n FROM db_activity WHERE db_id = did;
  IF n < 2 THEN RAISE EXCEPTION '073: власник не бачить дій редактора у своїй базі (%)', n; END IF;
  BEGIN
    UPDATE db_activity SET actor_name = 'Хтось' WHERE db_id = did;
    RAISE EXCEPTION '073: власник ПЕРЕПИСАВ журнал змін';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    PERFORM log_db_activity(did, pid, 'x', 'property_created', '{}'::jsonb);
    RAISE EXCEPTION '073: клієнт викликав log_db_activity напряму — журнал можна наповнити вигадкою';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RESET ROLE;

  -- ── Чужий власник і гість — нуль ─────────────────────────────────────────
  PERFORM pg_temp.login('973002@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  SELECT count(*) INTO n FROM db_activity;
  IF n <> 0 THEN RAISE EXCEPTION '073: чужий власник бачить % подій чужої бази', n; END IF;
  RESET ROLE;
  PERFORM pg_temp.login('973004@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  SELECT count(*) INTO n FROM db_activity;
  IF n <> 0 THEN RAISE EXCEPTION '073: гість бачить % подій бази власника', n; END IF;
  RESET ROLE;

  IF has_table_privilege('anon', 'public.db_activity', 'SELECT') THEN
    RAISE EXCEPTION '073: anon має SELECT на db_activity';
  END IF;
  IF has_function_privilege('authenticated', 'public.log_db_activity(uuid,uuid,text,text,jsonb)', 'EXECUTE') THEN
    RAISE EXCEPTION '073: authenticated має EXECUTE на log_db_activity';
  END IF;

  PERFORM set_config('request.jwt.claims', '', false);
  RAISE NOTICE '  ✓ 073: журнал пишуть лише тригери з іменем того, хто діяв; бачать власник і редактор';
END $$;

DO $$
DECLARE
  n   INT;
  da  UUID := 'd0000000-0000-0000-0000-00000000077a';
  pa  UUID := 'f0000000-0000-0000-0000-00000000077a';
  pb  UUID := 'f0000000-0000-0000-0000-00000000077b';
BEGIN
  -- ── 077: файли видаленого обʼєкта — під тими самими правами, що й рядок ──
  -- Тригер прибирання — SECURITY DEFINER, тобто обходить RLS сховища. Безпечно
  -- це рівно тому, що він бачить ЛИШЕ рядки, які RLS дала видалити. Тут —
  -- обидві половини: чужий DELETE не видаляє ні рядка, ні файлів; свій під
  -- `authenticated` прибирає файли, хоча політика сховища після каскаду вже
  -- не впізнала б обʼєкт.
  INSERT INTO databases (id,owner_id,name,type) VALUES
    (da,'a0000000-0000-0000-0000-00000000000a','База 077','business_center');
  INSERT INTO properties (id,db_id,owner_id,name) VALUES
    (pa, da,'a0000000-0000-0000-0000-00000000000a','Офіс 077'),
    (pb,'d0000000-0000-0000-0000-00000000000b','a0000000-0000-0000-0000-00000000000b','Офіс 077 Богдана');
  INSERT INTO storage.objects (bucket_id,name) VALUES
    ('photos', pa || '/a.jpg'), ('property-files', pa || '/d.pdf'), ('photos', pb || '/b.jpg');

  -- Богдан намагається видалити обʼєкт Аліси.
  PERFORM pg_temp.login('900002@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  DELETE FROM properties WHERE id = pa;
  GET DIAGNOSTICS n = ROW_COUNT;
  RESET ROLE;
  IF n <> 0 THEN RAISE EXCEPTION '077: Богдан видалив обʼєкт Аліси'; END IF;
  SELECT count(*) INTO n FROM storage.objects WHERE name LIKE pa || '/%';
  IF n <> 2 THEN RAISE EXCEPTION '077: заблоковане видалення стерло % файлів Аліси', 2 - n; END IF;

  -- Аліса видаляє свій — файли йдуть разом із ним; файл Богдана цілий.
  PERFORM pg_temp.login('900001@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  DELETE FROM properties WHERE id = pa;
  GET DIAGNOSTICS n = ROW_COUNT;
  RESET ROLE;
  IF n <> 1 THEN RAISE EXCEPTION '077: Аліса не видалила власний обʼєкт (% рядків)', n; END IF;
  SELECT count(*) INTO n FROM storage.objects WHERE name LIKE pa || '/%';
  IF n <> 0 THEN RAISE EXCEPTION '077: файли видаленого обʼєкта лишились у сховищі (%)', n; END IF;
  SELECT count(*) INTO n FROM storage.objects WHERE name LIKE pb || '/%';
  IF n <> 1 THEN RAISE EXCEPTION '077: видалення Аліси зачепило файл Богдана'; END IF;

  DELETE FROM properties WHERE id = pb;
  DELETE FROM databases WHERE id = da;
  PERFORM set_config('request.jwt.claims', '', false);
  RAISE NOTICE '  ✓ 077: файли прибирає лише видалення, яке RLS пропустила; чужі цілі';
END $$;

-- ── 080: валюта власника бази — бачить лише той, хто бачить базу ────────────
-- Кожна роль ПАРНА: позитив (валюта власника, а не своя) і негатив (чужа
-- база → NULL). Без позитивів «NULL» означав би й «відмовили всім».
DO $$
DECLARE
  o  UUID := 'a0000000-0000-0000-0000-000000000801';
  ed UUID := 'a0000000-0000-0000-0000-000000000802';
  rl UUID := 'a0000000-0000-0000-0000-000000000803';
  gs UUID := 'a0000000-0000-0000-0000-000000000804';
  st UUID := 'a0000000-0000-0000-0000-000000000805';
  db UUID := 'd0000000-0000-0000-0000-000000000801';
  pr UUID := 'f0000000-0000-0000-0000-000000000801';
  c  TEXT;
BEGIN
  INSERT INTO users (id,tg_id,first_name,role,currency) VALUES
    (o, 908001,'Власник080','owner','UAH'),
    (ed,908002,'Редактор080','owner','USD'),
    (rl,908003,'Рієлтор080','realtor','USD'),
    (gs,908004,'Гість080','guest','EUR'),
    (st,908005,'Сторонній080','owner','USD');
  INSERT INTO databases (id,owner_id,name,type) VALUES (db,o,'База 080','business_center');
  INSERT INTO properties (id,db_id,owner_id,name,status) VALUES (pr,db,o,'Офіс 080','occupied');
  INSERT INTO db_members (db_id,user_id,role,status,invite_token) VALUES (db,ed,'editor','active','tok_080_team');
  INSERT INTO realtor_subscriptions (db_id,realtor_id) VALUES (db,rl);
  INSERT INTO guest_links (owner_id,property_id,invite_token,status,guest_user_id,claimed_at)
    VALUES (o,pr,'tok_080_guest','active',gs,now());

  FOR i IN 1..4 LOOP
    PERFORM pg_temp.login((ARRAY['908001','908002','908003','908004'])[i] || '@telegram.propspace.app');
    SET LOCAL ROLE authenticated;
    c := get_db_currency(db);
    RESET ROLE;
    IF c IS DISTINCT FROM 'UAH' THEN
      RAISE EXCEPTION '080: роль % отримала валюту «%» замість валюти власника UAH',
        (ARRAY['власник','редактор','рієлтор','гість'])[i], c;
    END IF;
  END LOOP;

  -- Сторонній знає UUID (він не секрет) — і не отримує нічого.
  PERFORM pg_temp.login('908005@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  c := get_db_currency(db);
  RESET ROLE;
  IF c IS NOT NULL THEN RAISE EXCEPTION '080: сторонній отримав валюту чужої бази (%)', c; END IF;

  -- Відкликаний гість — теж ні: доступ іде від лінка, а не від колишнього клейму.
  UPDATE guest_links SET status = 'revoked' WHERE invite_token = 'tok_080_guest';
  PERFORM pg_temp.login('908004@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  c := get_db_currency(db);
  RESET ROLE;
  IF c IS NOT NULL THEN RAISE EXCEPTION '080: відкликаний гість і далі отримує валюту (%)', c; END IF;

  IF has_function_privilege('anon', 'get_db_currency(uuid)', 'EXECUTE') THEN
    RAISE EXCEPTION '080: get_db_currency викликається з anon-ключа';
  END IF;

  DELETE FROM guest_links WHERE invite_token = 'tok_080_guest';
  DELETE FROM realtor_subscriptions WHERE db_id = db;
  DELETE FROM db_members WHERE db_id = db;
  DELETE FROM properties WHERE id = pr;
  DELETE FROM databases WHERE id = db;
  PERFORM set_config('request.jwt.claims', '', false);
  RAISE NOTICE '  ✓ 080: валюту власника бази бачать власник, редактор, рієлтор, гість обʼєкта; сторонній і відкликаний — ні';
END $$;

-- ── 081: комунікації на публічній сторінці ──────────────────────────────────
-- Позитив: відмічені власником комунікації доходять до /v у тому самому
-- порядку. Негатив: обʼєкт без комунікацій дає порожній масив, а не NULL
-- (клієнт інакше мусив би розрізняти два «немає»). Приватне не протікає.
DO $$
DECLARE u UUID := 'a0000000-0000-0000-0000-000000000811';
        d UUID := 'd0000000-0000-0000-0000-000000000811';
        v TEXT[]; n INT;
BEGIN
  INSERT INTO users (id,tg_id,first_name,role) VALUES (u,908111,'Власник081','owner');
  INSERT INTO databases (id,owner_id,name,type) VALUES (d,u,'База 081','business_center');
  INSERT INTO properties (db_id,owner_id,name,status,utilities,tenant_name,share_token) VALUES
    (d,u,'З комунікаціями','occupied',ARRAY['electricity','water'],'Таємний Орендар','tok_081_with'),
    (d,u,'Без комунікацій','free',NULL,NULL,'tok_081_none');

  SET LOCAL ROLE anon;
  SELECT property_utilities INTO v FROM get_public_property_preview('tok_081_with');
  IF v IS DISTINCT FROM ARRAY['electricity','water'] THEN
    RAISE EXCEPTION '081: /v не отримала комунікацій обʼєкта (%)', v;
  END IF;
  SELECT property_utilities INTO v FROM get_public_property_preview('tok_081_none');
  IF v IS DISTINCT FROM '{}'::TEXT[] THEN
    RAISE EXCEPTION '081: обʼєкт без комунікацій дав % замість порожнього масиву', v;
  END IF;
  SELECT count(*) INTO n FROM get_public_property_preview('tok_081_wrong');
  IF n <> 0 THEN RAISE EXCEPTION '081: чужий токен віддав рядок'; END IF;
  RESET ROLE;

  DELETE FROM properties WHERE db_id = d;
  DELETE FROM databases WHERE id = d;
  DELETE FROM users WHERE id = u;
  RAISE NOTICE '  ✓ 081: комунікації доходять до /v; без них — порожній масив; чужий токен — нічого';
END $$;

-- ── 082: рієлтор не бачить орендаря НА СЕРВЕРІ ───────────────────────────────
-- Прямий `properties` рієлтору більше не віддає нічого; `properties_realtor`
-- віддає ті самі рядки його баз, але з NULL в `tenant_name` і `share_token`.
-- Власник, редактор і гість читають `properties` як раніше (з орендарем).
-- І найважливіше: представлення обходить RLS, тож писати в нього не можна
-- нікому, а читати — лише рядки підписаних баз.
DO $$
DECLARE o  UUID := 'a0000000-0000-0000-0000-000000000821';
        ed UUID := 'a0000000-0000-0000-0000-000000000822';
        rl UUID := 'a0000000-0000-0000-0000-000000000823';
        gs UUID := 'a0000000-0000-0000-0000-000000000824';
        st UUID := 'a0000000-0000-0000-0000-000000000825';
        db UUID := 'd0000000-0000-0000-0000-000000000821';
        db2 UUID := 'd0000000-0000-0000-0000-000000000822';
        pr UUID := 'f0000000-0000-0000-0000-000000000821';
        n INT; t TEXT; s TEXT;
BEGIN
  INSERT INTO users (id,tg_id,first_name,role) VALUES
    (o, 908201,'Власник082','owner'), (ed,908202,'Редактор082','owner'),
    (rl,908203,'Рієлтор082','realtor'), (gs,908204,'Гість082','guest'),
    (st,908205,'Сторонній082','realtor');
  INSERT INTO databases (id,owner_id,name,type) VALUES
    (db,o,'База 082','business_center'), (db2,o,'Непідписана 082','business_center');
  INSERT INTO properties (id,db_id,owner_id,name,status,tenant_name,share_token) VALUES
    (pr,db,o,'Офіс 082','occupied','ТОВ «Таємниця»','tok_082_prop');
  INSERT INTO properties (db_id,owner_id,name,status,tenant_name) VALUES
    (db2,o,'Чужий 082','occupied','ТОВ «Інша»');
  INSERT INTO db_members (db_id,user_id,role,status,invite_token) VALUES (db,ed,'editor','active','tok_082_team');
  INSERT INTO realtor_subscriptions (db_id,realtor_id) VALUES (db,rl);
  INSERT INTO guest_links (owner_id,property_id,invite_token,status,guest_user_id,claimed_at)
    VALUES (o,pr,'tok_082_guest','active',gs,now());
  INSERT INTO property_files (property_id,owner_id,file_name,storage_path,mime_type,file_size)
    VALUES (pr,o,'Договір.pdf',pr::text || '/1_a.pdf','application/pdf',10);

  -- Рієлтор: прямо — нічого, через представлення — рядок без приватного.
  PERFORM pg_temp.login('908203@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  SELECT count(*) INTO n FROM properties WHERE db_id IN (db, db2);
  IF n <> 0 THEN RAISE EXCEPTION '082: рієлтор і далі читає properties напряму (% рядків)', n; END IF;
  SELECT count(*), max(tenant_name), max(share_token) INTO n, t, s FROM properties_realtor;
  IF n <> 1 THEN RAISE EXCEPTION '082: рієлтор бачить % рядків замість 1 (лише підписана база)', n; END IF;
  IF t IS NOT NULL OR s IS NOT NULL THEN
    RAISE EXCEPTION '082: представлення віддало рієлтору орендаря/токен (%, %)', t, s;
  END IF;
  SELECT count(*) INTO n FROM properties_realtor WHERE name = 'Офіс 082' AND status = 'occupied';
  IF n <> 1 THEN RAISE EXCEPTION '082: рієлтор не бачить самого обʼєкта'; END IF;
  -- Файли лишились доступні (політика тепер через SECURITY DEFINER-хелпер).
  SELECT count(*) INTO n FROM property_files WHERE property_id = pr;
  IF n <> 1 THEN RAISE EXCEPTION '082: рієлтор втратив доступ до файлів обʼєкта'; END IF;
  -- Писати в представлення не можна: воно обходить RLS.
  BEGIN
    UPDATE properties_realtor SET name = 'Зламано' WHERE id = pr;
    RAISE EXCEPTION '082: UPDATE через представлення пройшов';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RESET ROLE;

  -- Сторонній рієлтор (без підписки) — нічого.
  PERFORM pg_temp.login('908205@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  SELECT count(*) INTO n FROM properties_realtor;
  IF n <> 0 THEN RAISE EXCEPTION '082: непідписаний рієлтор бачить % рядків', n; END IF;
  RESET ROLE;

  -- Власник, редактор, гість — з орендарем, як і було.
  FOR i IN 1..3 LOOP
    PERFORM pg_temp.login((ARRAY['908201','908202','908204'])[i] || '@telegram.propspace.app');
    SET LOCAL ROLE authenticated;
    SELECT tenant_name INTO t FROM properties WHERE id = pr;
    RESET ROLE;
    IF t IS DISTINCT FROM 'ТОВ «Таємниця»' THEN
      RAISE EXCEPTION '082: % втратив орендаря (%)', (ARRAY['власник','редактор','гість'])[i], t;
    END IF;
  END LOOP;

  IF has_table_privilege('anon', 'properties_realtor', 'SELECT') THEN
    RAISE EXCEPTION '082: представлення читається з anon-ключа';
  END IF;
  IF has_table_privilege('authenticated', 'properties_realtor', 'UPDATE')
     OR has_table_privilege('authenticated', 'properties_realtor', 'INSERT')
     OR has_table_privilege('authenticated', 'properties_realtor', 'DELETE') THEN
    RAISE EXCEPTION '082: у представлення можна писати';
  END IF;

  DELETE FROM property_files WHERE property_id = pr;
  DELETE FROM guest_links WHERE invite_token = 'tok_082_guest';
  DELETE FROM realtor_subscriptions WHERE db_id = db;
  DELETE FROM db_members WHERE db_id = db;
  DELETE FROM properties WHERE db_id IN (db, db2);
  DELETE FROM databases WHERE id IN (db, db2);
  PERFORM set_config('request.jwt.claims', '', false);
  RAISE NOTICE '  ✓ 082: рієлтор читає обʼєкти без орендаря й токена, прямо — нічого; файли лишились; писати в представлення не можна';
END $$;

-- ── 083: події застосунку (збої, зворотний звʼязок, відкриття) ───────────────
-- Пише лише залогінений і лише через RPC; читати таблицю не може ніхто з
-- клієнта; ліміти тримаються; «відкриття» — раз на добу.
DO $$
DECLARE u UUID := 'a0000000-0000-0000-0000-000000000831';
        ok BOOLEAN; n INT;
BEGIN
  INSERT INTO users (id,tg_id,first_name,role) VALUES (u,908301,'Користувач083','owner');

  SET LOCAL ROLE anon;
  BEGIN
    PERFORM log_app_event('error','x','y',NULL,NULL);
    RAISE EXCEPTION '083: log_app_event викликається з anon-ключа';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RESET ROLE;

  PERFORM pg_temp.login('908301@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  ok := log_app_event('feedback', 'profile', 'Не працює пошук', '{"screen":"profile"}'::jsonb, 'abc1234');
  IF NOT ok THEN RAISE EXCEPTION '083: зворотний звʼязок не прийнято'; END IF;
  ok := log_app_event('feedback', 'profile', '   ', NULL, NULL);
  IF ok THEN RAISE EXCEPTION '083: порожній відгук прийнято'; END IF;
  ok := log_app_event('hack', NULL, 'x', NULL, NULL);
  IF ok THEN RAISE EXCEPTION '083: невідомий вид події прийнято'; END IF;
  PERFORM log_app_event('open'); PERFORM log_app_event('open');
  FOR i IN 1..35 LOOP PERFORM log_app_event('error', 'db-list', 'boom ' || i, NULL, NULL); END LOOP;
  -- Таблицю клієнт не читає взагалі — навіть власні рядки.
  BEGIN
    SELECT count(*) INTO n FROM app_events;
    RAISE EXCEPTION '083: клієнт читає app_events';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  RESET ROLE;

  SELECT count(*) INTO n FROM app_events WHERE user_id = u AND kind = 'open';
  IF n <> 1 THEN RAISE EXCEPTION '083: відкриттів за добу % замість 1', n; END IF;
  SELECT count(*) INTO n FROM app_events WHERE user_id = u AND kind = 'error';
  IF n <> 30 THEN RAISE EXCEPTION '083: ліміт збоїв не тримається (% замість 30)', n; END IF;
  SELECT count(*) INTO n FROM app_events WHERE user_id = u AND kind = 'feedback' AND message = 'Не працює пошук' AND app_version = 'abc1234';
  IF n <> 1 THEN RAISE EXCEPTION '083: відгук записано не так'; END IF;

  -- Видалення акаунта забирає і його події.
  DELETE FROM users WHERE id = u;
  SELECT count(*) INTO n FROM app_events WHERE user_id = u;
  IF n <> 0 THEN RAISE EXCEPTION '083: події пережили видалення акаунта'; END IF;
  PERFORM set_config('request.jwt.claims', '', false);
  RAISE NOTICE '  ✓ 083: події пише лише залогінений через RPC, з лімітами; таблиця клієнту не читається; видалення акаунта їх прибирає';
END $$;

-- ── 085: роль перемикається в обидва боки, тариф — ні ─────────────────────────
-- Рієлтор і гість могли піти «вниз», але не назад: тригер 031 блокував
-- realtor→owner і guest→*, тож людина назавжди лишалась без «Моїх баз».
-- Права від ролі не залежать, тож перемикання доступу не дає — перевіряємо й це:
-- рієлтор, що став власником, чужу базу як не бачив, так і не бачить.
DO $$
DECLARE u  UUID := 'a0000000-0000-0000-0000-000000000851';
        o  UUID := 'a0000000-0000-0000-0000-000000000852';
        db UUID := 'd0000000-0000-0000-0000-000000000851';
        r  TEXT; pl TEXT; n INT;
BEGIN
  INSERT INTO users (id,tg_id,first_name,role) VALUES (u,908501,'Перемикач085','realtor'), (o,908502,'Власник085','owner');
  INSERT INTO databases (id,owner_id,name,type,color) VALUES (db,o,'Чужа085','business_center','blue');
  INSERT INTO properties (db_id,owner_id,name) VALUES (db,o,'Обʼєкт085');

  PERFORM pg_temp.login('908501@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  UPDATE users SET role = 'owner', plan = 'pro' WHERE id = u;
  SELECT role, plan INTO r, pl FROM users WHERE id = u;
  IF r <> 'owner' THEN RAISE EXCEPTION '085: рієлтор не зміг стати власником (роль %)', r; END IF;
  IF pl <> 'free' THEN RAISE EXCEPTION '085: тариф змінено з клієнта (%)', pl; END IF;
  SELECT count(*) INTO n FROM properties WHERE db_id = db;
  IF n <> 0 THEN RAISE EXCEPTION '085: зміна ролі відкрила чужі обʼєкти'; END IF;
  UPDATE users SET role = 'guest' WHERE id = u;
  UPDATE users SET role = 'realtor' WHERE id = u;
  SELECT role INTO r FROM users WHERE id = u;
  IF r <> 'realtor' THEN RAISE EXCEPTION '085: гість не зміг стати рієлтором (роль %)', r; END IF;
  BEGIN
    UPDATE users SET role = 'admin' WHERE id = u;
    RAISE EXCEPTION '085: прийнято роль поза списком';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  -- Чужий рядок як був недоступний, так і лишився.
  UPDATE users SET role = 'guest' WHERE id = o;
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 0 THEN RAISE EXCEPTION '085: змінено роль ЧУЖОГО користувача'; END IF;
  RESET ROLE;
  PERFORM set_config('request.jwt.claims', '', false);
  RAISE NOTICE '  ✓ 085: роль owner/realtor/guest перемикається в обидва боки; тариф і чужі рядки — ні; доступу зміна ролі не дає';
END $$;

-- ── 086: перегляди — гість лишає слід, рієлтор чужих глядачів не бачить ───────
-- І сховане людиною сповіщення повертається лише нею самою.
DO $$
DECLARE o  UUID := 'a0000000-0000-0000-0000-000000000861';
        g  UUID := 'a0000000-0000-0000-0000-000000000862';
        rl UUID := 'a0000000-0000-0000-0000-000000000863';
        db UUID := 'd0000000-0000-0000-0000-000000000861';
        d2 UUID := 'd0000000-0000-0000-0000-000000000862';
        p  UUID := 'f0000000-0000-0000-0000-000000000861';
        p2 UUID := 'f0000000-0000-0000-0000-000000000862';
        n  INT;
BEGIN
  INSERT INTO users (id,tg_id,first_name,role) VALUES
    (o,908601,'Власник086','owner'), (g,908602,'Гість086','guest'), (rl,908603,'Рієлтор086','realtor');
  INSERT INTO databases (id,owner_id,name,type,color) VALUES
    (db,o,'База086','business_center','blue'), (d2,o,'Закрита086','business_center','blue');
  INSERT INTO properties (id,db_id,owner_id,name) VALUES (p,db,o,'Обʼєкт086'), (p2,d2,o,'Чужий086');
  INSERT INTO guest_links (owner_id,db_id,guest_user_id,status) VALUES (o,db,g,'active');
  INSERT INTO realtor_subscriptions (realtor_id,db_id) VALUES (rl,db);
  INSERT INTO notifications (user_id,type,title) VALUES (o,'rent_reminder','Своє086');

  PERFORM pg_temp.login('908602@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  INSERT INTO property_views (property_id,viewer_id,viewer_name,action) VALUES (p,g,'Гість086','view');
  INSERT INTO property_views (db_id,viewer_id,viewer_name,action) VALUES (db,g,'Гість086','view');
  BEGIN
    INSERT INTO property_views (property_id,viewer_id,viewer_name,action) VALUES (p2,g,'Гість086','view');
    RAISE EXCEPTION '086: гість залишив слід на обʼєкті, до якого не має доступу';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  BEGIN
    INSERT INTO property_views (db_id,viewer_id,viewer_name,action) VALUES (d2,g,'Гість086','view');
    RAISE EXCEPTION '086: гість залишив слід на базі, до якої не має доступу';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
  UPDATE notifications SET hidden_at = now() WHERE user_id = o;
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 0 THEN RAISE EXCEPTION '086: сховано ЧУЖЕ сповіщення'; END IF;
  RESET ROLE;

  PERFORM pg_temp.login('908603@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  SELECT count(*) INTO n FROM property_views WHERE property_id = p OR db_id = db;
  IF n <> 0 THEN RAISE EXCEPTION '086: рієлтор бачить, хто ще дивиться базу власника (% рядків)', n; END IF;
  RESET ROLE;

  PERFORM pg_temp.login('908601@telegram.propspace.app');
  SET LOCAL ROLE authenticated;
  SELECT count(*) INTO n FROM property_views WHERE property_id = p OR db_id = db;
  IF n <> 2 THEN RAISE EXCEPTION '086: власник бачить % переглядів гостя замість двох', n; END IF;
  UPDATE notifications SET hidden_at = now() WHERE user_id = o;
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 1 THEN RAISE EXCEPTION '086: власне сповіщення не ховається'; END IF;
  UPDATE notifications SET hidden_at = NULL WHERE user_id = o;
  GET DIAGNOSTICS n = ROW_COUNT;
  IF n <> 1 THEN RAISE EXCEPTION '086: сховане сповіщення не повернути — «Скасувати» не працює'; END IF;
  RESET ROLE;
  PERFORM set_config('request.jwt.claims', '', false);
  RAISE NOTICE '  ✓ 086: слід гостя пишеться лише там, де він має доступ; рієлтор чужих глядачів не бачить; сховати й повернути можна лише своє';
END $$;
