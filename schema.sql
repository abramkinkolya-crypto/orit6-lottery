-- ОРИТ 6: схема базы данных для Supabase.
-- Запустите целиком в Supabase -> SQL Editor. ПЕРЕД запуском замените ЗАМЕНИТЕ_ПАРОЛЬ на пароль организатора (в репозиторий пароль не загружайте).

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.config (
  id int primary key default 1 check (id = 1),
  open_at timestamptz not null default '2026-12-24 15:00:00+03',
  close_at timestamptz not null default '2026-12-29 18:00:00+03',
  draw_at timestamptz not null default '2026-12-30 14:00:00+03',
  admin_hash text,
  secret text, commit text, phrase text, fseed text,
  started boolean not null default false,
  drawn int not null default 0,
  test_mode boolean not null default true
);
insert into public.config (id) values (1) on conflict (id) do nothing;

create table if not exists public.participants (
  name text primary key,
  sort_idx int not null,
  pw_hash text,
  fails int not null default 0,
  locked_until timestamptz,
  ticket int[],
  reg_n int,
  reg_at text
);
insert into public.participants (name, sort_idx) values
  ('Исаев И.В.', 1),
  ('Гришутина А.М.', 2),
  ('Магомедов О.С.', 3),
  ('Нагаущева Д.А.', 4),
  ('Скворцова Н.А.', 5),
  ('Тимошенко Л.В.', 6),
  ('Чернышева Е.С.', 7),
  ('Катамадзе Л.', 8),
  ('Тенов М.А.', 9),
  ('Даль И.А.', 10),
  ('Клягин Б.М.', 11),
  ('Велиметов Д.Р.', 12),
  ('Дадаева М.А.', 13),
  ('Бикмухаметова Г.Р.', 14),
  ('Ельтищева И.И.', 15),
  ('Ельтищев И.И.', 16),
  ('Карлова С.Р.', 17),
  ('Конова Т.А.', 18),
  ('Розенкевич С.Ю.', 19),
  ('Кустова С.А.', 20),
  ('Клевцова Н.Г.', 21),
  ('Зимина О.В.', 22),
  ('Евтягин С.М.', 23),
  ('Ерисов И.П.', 24),
  ('Белалов А.Р.', 25),
  ('Полунина П.О.', 26),
  ('Насырова А.А.', 27),
  ('Абасова Л.Е.', 28)
on conflict (name) do nothing;

create table if not exists public.sessions (
  token text primary key,
  name text,
  role text not null,
  created_at timestamptz not null default now()
);

alter table public.config enable row level security;
alter table public.participants enable row level security;
alter table public.sessions enable row level security;
revoke all on public.config, public.participants, public.sessions from anon, authenticated;

-- Пароль организатора (ЗАМЕНИТЕ перед запуском)
update public.config set admin_hash = extensions.crypt('ЗАМЕНИТЕ_ПАРОЛЬ', extensions.gen_salt('bf')) where id = 1;

-- ===== служебные функции =====
create or replace function public._sha(t text) returns text language sql immutable
as $$ select encode(extensions.digest(t, 'sha256'), 'hex') $$;

create or replace function public._seq(p_seed text) returns int[] language plpgsql immutable
as $$
declare a int[]; i int; j int; t int;
begin
  a := array(select g from generate_series(1, 90) g order by g);
  for i in reverse 89..1 loop
    j := ((('x' || lpad(substr(public._sha(p_seed || ':balls:' || i::text), 1, 8), 16, '0'))::bit(64))::bigint % (i + 1))::int;
    t := a[i + 1]; a[i + 1] := a[j + 1]; a[j + 1] := t;
  end loop;
  return a;
end $$;

create or replace function public._snap() returns text language sql stable
as $$
  select coalesce(string_agg(
    p.name || '=' || (select string_agg(x::text, ',' order by x) from unnest(p.ticket) x) || '@' || p.reg_n::text || '/' || p.reg_at,
    ';' order by p.name collate "C"), '')
  from public.participants p where p.ticket is not null
$$;

create or replace function public._who(p_tok text) returns text language sql stable security definer set search_path = public
as $$ select s.name from public.sessions s where s.token = p_tok and s.role = 'user' and s.created_at > now() - interval '12 hours' $$;

create or replace function public._is_admin(p_tok text) returns boolean language sql stable security definer set search_path = public
as $$ select exists (select 1 from public.sessions s where s.token = p_tok and s.role = 'admin' and s.created_at > now() - interval '12 hours') $$;

create or replace function public._finished() returns boolean language plpgsql stable security definer set search_path = public, extensions
as $$
declare c public.config; s int[]; cnt int;
begin
  select * into c from public.config where id = 1;
  if not c.started then return false; end if;
  s := public._seq(c.fseed);
  select count(*) into cnt from public.participants p
   where p.ticket is not null
     and (select max(array_position(s, x)) from unnest(p.ticket) x) <= c.drawn;
  return cnt >= 5 or c.drawn >= 90;
end $$;

-- ===== публичные функции =====
create or replace function public.public_state(p_tok text default null, p_atok text default null)
returns json language plpgsql stable security definer set search_path = public, extensions
as $$
declare c public.config; fin boolean; me text; s int[]; dr json;
begin
  select * into c from public.config where id = 1;
  fin := public._finished();
  me := public._who(p_tok);
  if c.started then s := public._seq(c.fseed); dr := to_json(s[1:c.drawn]); else dr := '[]'::json; end if;
  return json_build_object(
    'now', now(), 'open_at', c.open_at, 'close_at', c.close_at, 'draw_at', c.draw_at, 'test', c.test_mode,
    'commit', c.commit, 'started', c.started, 'drawn', c.drawn, 'fin', fin, 'dr', dr,
    'secret', case when fin then c.secret end,
    'phrase', case when fin then c.phrase end,
    'admin', public._is_admin(p_atok),
    'participants', (select coalesce(json_agg(json_build_object('name', p.name, 'acct', p.pw_hash is not null, 'has', p.ticket is not null, 'n', p.reg_n, 't', p.reg_at) order by p.sort_idx), '[]'::json) from public.participants p),
    'tickets', case when c.started then (select coalesce(json_agg(json_build_object('name', p.name, 'nums', p.ticket, 'n', p.reg_n, 't', p.reg_at)), '[]'::json) from public.participants p where p.ticket is not null) else null end,
    'me', (select json_build_object('name', p.name, 'ticket', p.ticket, 'n', p.reg_n, 't', p.reg_at) from public.participants p where p.name = me)
  );
end $$;

create or replace function public.signup(p_name text, p_pw text) returns text language plpgsql security definer set search_path = public, extensions
as $$
declare tok text; n int;
begin
  if p_pw is null or length(p_pw) < 4 then raise exception 'Пароль — минимум 4 символа'; end if;
  if not exists (select 1 from public.participants where name = p_name) then raise exception 'Участник не найден'; end if;
  update public.participants set pw_hash = extensions.crypt(p_pw, extensions.gen_salt('bf')), fails = 0 where name = p_name and pw_hash is null;
  get diagnostics n = row_count;
  if n = 0 then raise exception 'Аккаунт уже создан. Если забыли пароль — обратитесь к организатору'; end if;
  tok := encode(extensions.gen_random_bytes(24), 'hex');
  insert into public.sessions (token, name, role) values (tok, p_name, 'user');
  return tok;
end $$;

create or replace function public.login(p_name text, p_pw text) returns text language plpgsql security definer set search_path = public, extensions
as $$
declare r public.participants; tok text;
begin
  select * into r from public.participants where name = p_name;
  if not found then raise exception 'Участник не найден'; end if;
  if r.pw_hash is null then raise exception 'Аккаунт не создан — нажмите «Создать аккаунт»'; end if;
  if r.locked_until is not null and r.locked_until > now() then raise exception 'Слишком много попыток, подождите 5 минут'; end if;
  if r.pw_hash <> extensions.crypt(p_pw, r.pw_hash) then
    update public.participants set fails = fails + 1, locked_until = case when fails + 1 >= 5 then now() + interval '5 minutes' else null end where name = p_name;
    perform pg_sleep(0.5);
    return null;
  end if;
  update public.participants set fails = 0, locked_until = null where name = p_name;
  tok := encode(extensions.gen_random_bytes(24), 'hex');
  insert into public.sessions (token, name, role) values (tok, p_name, 'user');
  return tok;
end $$;

create or replace function public.register_ticket(p_tok text, p_nums int[]) returns void language plpgsql security definer set search_path = public, extensions
as $$
declare me text; c public.config; srt int[];
begin
  me := public._who(p_tok);
  if me is null then raise exception 'Войдите в аккаунт'; end if;
  select * into c from public.config where id = 1;
  if c.started then raise exception 'Розыгрыш уже начался'; end if;
  if not c.test_mode then
    if now() < c.open_at then raise exception 'Регистрация ещё не открыта'; end if;
    if now() >= c.close_at then raise exception 'Регистрация закрыта'; end if;
  end if;
  if p_nums is null or array_length(p_nums, 1) <> 15 or (select count(distinct x) from unnest(p_nums) x) <> 15
     or exists (select 1 from unnest(p_nums) x where x < 1 or x > 90) then
    raise exception 'Нужно ровно 15 разных чисел от 1 до 90';
  end if;
  perform pg_advisory_xact_lock(777);
  srt := array(select x from unnest(p_nums) x order by x);
  if exists (select 1 from public.participants where name = me and ticket is not null) then raise exception 'Билет уже запечатан'; end if;
  if exists (select 1 from public.participants where ticket = srt) then raise exception 'Такой билет уже есть'; end if;
  update public.participants
     set ticket = srt,
         reg_n = (select coalesce(max(reg_n), 0) + 1 from public.participants),
         reg_at = to_char(now() at time zone 'utc', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
   where name = me;
end $$;

-- ===== функции организатора =====
create or replace function public.admin_login(p_pw text) returns text language plpgsql security definer set search_path = public, extensions
as $$
declare h text; tok text;
begin
  select admin_hash into h from public.config where id = 1;
  if h is null then raise exception 'Пароль организатора не задан в базе'; end if;
  if extensions.crypt(p_pw, h) = h then
    tok := encode(extensions.gen_random_bytes(24), 'hex');
    insert into public.sessions (token, name, role) values (tok, 'admin', 'admin');
    return tok;
  end if;
  perform pg_sleep(1);
  return null;
end $$;

create or replace function public.admin_commit(p_tok text) returns void language plpgsql security definer set search_path = public, extensions
as $$
declare c public.config; sec text;
begin
  if not public._is_admin(p_tok) then raise exception 'Нет доступа'; end if;
  select * into c from public.config where id = 1;
  if c.commit is not null then raise exception 'Отпечаток уже зафиксирован'; end if;
  sec := encode(extensions.gen_random_bytes(32), 'hex');
  update public.config set secret = sec, commit = public._sha(sec) where id = 1;
end $$;

create or replace function public.admin_start(p_tok text, p_phrase text) returns void language plpgsql security definer set search_path = public, extensions
as $$
declare c public.config; cnt int;
begin
  if not public._is_admin(p_tok) then raise exception 'Нет доступа'; end if;
  select * into c from public.config where id = 1;
  if c.commit is null then raise exception 'Сначала зафиксируйте отпечаток'; end if;
  if c.started then raise exception 'Розыгрыш уже начался'; end if;
  if not c.test_mode and now() < c.draw_at then raise exception 'Розыгрыш ещё не начался по расписанию'; end if;
  if p_phrase is null or length(trim(p_phrase)) < 3 then raise exception 'Введите фразу команды'; end if;
  select count(*) into cnt from public.participants where ticket is not null;
  if cnt < 5 then raise exception 'Нужно минимум 5 билетов'; end if;
  perform pg_advisory_xact_lock(777);
  update public.config set phrase = trim(p_phrase), fseed = public._sha(c.secret || '|' || trim(p_phrase) || '|' || public._snap()), started = true, drawn = 0 where id = 1;
end $$;

create or replace function public.admin_next(p_tok text) returns int language plpgsql security definer set search_path = public, extensions
as $$
declare c public.config; d int;
begin
  if not public._is_admin(p_tok) then raise exception 'Нет доступа'; end if;
  select * into c from public.config where id = 1;
  if not c.started then raise exception 'Розыгрыш не начат'; end if;
  if public._finished() then raise exception 'Розыгрыш завершён'; end if;
  update public.config set drawn = drawn + 1 where id = 1 returning drawn into d;
  return d;
end $$;

create or replace function public.admin_reset_pw(p_tok text, p_name text) returns void language plpgsql security definer set search_path = public, extensions
as $$
begin
  if not public._is_admin(p_tok) then raise exception 'Нет доступа'; end if;
  update public.participants set pw_hash = null, fails = 0, locked_until = null where name = p_name;
  delete from public.sessions where name = p_name and role = 'user';
end $$;

create or replace function public.admin_set_times(p_tok text, p_open timestamptz, p_close timestamptz, p_draw timestamptz) returns void language plpgsql security definer set search_path = public, extensions
as $$
begin
  if not public._is_admin(p_tok) then raise exception 'Нет доступа'; end if;
  if (select started from public.config where id = 1) then raise exception 'Розыгрыш уже начался'; end if;
  update public.config set open_at = p_open, close_at = p_close, draw_at = p_draw where id = 1;
end $$;

-- Сброс данных розыгрыша: работает ТОЛЬКО пока test_mode = true
create or replace function public.admin_reset_test(p_tok text) returns void language plpgsql security definer set search_path = public, extensions
as $$
begin
  if not public._is_admin(p_tok) then raise exception 'Нет доступа'; end if;
  if not (select test_mode from public.config where id = 1) then raise exception 'Сброс недоступен: тестовый режим выключен'; end if;
  update public.participants set ticket = null, reg_n = null, reg_at = null;
  update public.config set secret = null, commit = null, phrase = null, fseed = null, started = false, drawn = 0 where id = 1;
end $$;

-- закрываем служебные функции от прямых вызовов
revoke execute on function public._sha(text), public._seq(text), public._snap(), public._who(text), public._is_admin(text), public._finished() from public, anon, authenticated;

-- ПЕРЕД БОЕВЫМ РОЗЫГРЫШЕМ выполните: update public.config set test_mode = false where id = 1;
