-- Votes for the Noorwegen 2027 page: one row per browser (anonymous Supabase user).
create table if not exists public.votes (
  user_id    uuid primary key references auth.users(id) on delete cascade,
  up         text[] not null default '{}',
  week       text   not null default '',
  updated_at timestamptz not null default now(),
  constraint votes_up_size  check (cardinality(up) <= 60),
  constraint votes_week_ok  check (week in ('', 'A', 'B', 'C'))
);

alter table public.votes enable row level security;

-- everybody (signed in anonymously or not) may read all votes, so the totals can be shown
create policy "votes are readable by everyone" on public.votes
  for select to anon, authenticated using (true);

-- a person may only create and change their own row; nobody can delete
create policy "insert own vote" on public.votes
  for insert to authenticated with check (auth.uid() = user_id);
create policy "update own vote" on public.votes
  for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);

grant select on public.votes to anon, authenticated;
grant insert, update on public.votes to authenticated;

-- Names: private. Each person can only see and write their own name.
create table if not exists public.voters (
  user_id    uuid primary key references auth.users(id) on delete cascade,
  name       text not null check (char_length(name) between 1 and 40),
  updated_at timestamptz not null default now()
);
alter table public.voters enable row level security;
create policy "insert own name" on public.voters for insert to authenticated with check (auth.uid() = user_id);
create policy "update own name" on public.voters for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "read own name"   on public.voters for select to authenticated using (auth.uid() = user_id);
grant select, insert, update on public.voters to authenticated;

-- Creator overview: only works with the secret admin code (its sha256 hash is stored in admin_secret, not in this repo).
create table if not exists public.admin_secret (id int primary key default 1 check (id = 1), code_hash text not null);
alter table public.admin_secret enable row level security;
revoke all on public.admin_secret from anon, authenticated;
-- insert into public.admin_secret (id, code_hash) values (1, '<sha256 of your admin code>');
drop function if exists public.voter_overview(text);
create or replace function public.voter_overview(p_code text)
returns table(user_id uuid, name text, week text, up text[], updated_at timestamptz)
language plpgsql security definer set search_path = public as $$
begin
  if not exists (select 1 from public.admin_secret a where a.code_hash = encode(sha256(convert_to(coalesce(p_code, ''), 'utf8')), 'hex')) then
    raise exception 'denied' using errcode = '42501';
  end if;
  return query select v.user_id, coalesce(w.name, '(geen naam)'), v.week, v.up, v.updated_at from public.votes v left join public.voters w on w.user_id = v.user_id order by v.updated_at desc;
end;
$$;
revoke all on function public.voter_overview(text) from public;
grant execute on function public.voter_overview(text) to authenticated;

-- Ideeënbus: everybody reads, each person adds/deletes only their own ideas and hearts (max 10 ideas per person).
create table if not exists public.ideas (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  text text not null check (char_length(text) between 3 and 280),
  created_at timestamptz not null default now()
);
alter table public.ideas enable row level security;
create policy "ideas are readable by everyone" on public.ideas for select to anon, authenticated using (true);
create policy "insert own idea" on public.ideas for insert to authenticated with check (auth.uid() = user_id);
create policy "delete own idea" on public.ideas for delete to authenticated using (auth.uid() = user_id);
grant select on public.ideas to anon, authenticated;
grant insert, delete on public.ideas to authenticated;
create table if not exists public.idea_votes (
  idea_id uuid not null references public.ideas(id) on delete cascade,
  user_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  primary key (idea_id, user_id)
);
alter table public.idea_votes enable row level security;
create policy "idea votes are readable by everyone" on public.idea_votes for select to anon, authenticated using (true);
create policy "insert own idea vote" on public.idea_votes for insert to authenticated with check (auth.uid() = user_id);
create policy "delete own idea vote" on public.idea_votes for delete to authenticated using (auth.uid() = user_id);
grant select on public.idea_votes to anon, authenticated;
grant insert, delete on public.idea_votes to authenticated;
create or replace function public.ideas_limit() returns trigger language plpgsql as $$
begin
  if (select count(*) from public.ideas where user_id = new.user_id) >= 10 then
    raise exception 'maximaal 10 ideeen per persoon' using errcode = 'P0001';
  end if;
  return new;
end;
$$;
drop trigger if exists ideas_limit_trg on public.ideas;
create trigger ideas_limit_trg before insert on public.ideas for each row execute function public.ideas_limit();
-- Creator overview of ideas with names (same admin code as voter_overview)
create or replace function public.ideas_overview(p_code text)
returns table(text text, name text, hearts bigint, created_at timestamptz)
language plpgsql security definer set search_path = public as $$
begin
  if not exists (select 1 from public.admin_secret a where a.code_hash = encode(sha256(convert_to(coalesce(p_code, ''), 'utf8')), 'hex')) then
    raise exception 'denied' using errcode = '42501';
  end if;
  return query select i.text, coalesce(w.name, '(geen naam)'), (select count(*) from public.idea_votes iv where iv.idea_id = i.id), i.created_at from public.ideas i left join public.voters w on w.user_id = i.user_id order by i.created_at desc;
end;
$$;
revoke all on function public.ideas_overview(text) from public;
grant execute on function public.ideas_overview(text) to authenticated;

-- Creator tool: delete one voter (their name, votes, ideas and hearts disappear via cascade). Needs the admin code.
create or replace function public.delete_voter(p_code text, p_user uuid)
returns void
language plpgsql security definer set search_path = public as $$
begin
  if not exists (select 1 from public.admin_secret a where a.code_hash = encode(sha256(convert_to(coalesce(p_code, ''), 'utf8')), 'hex')) then
    raise exception 'denied' using errcode = '42501';
  end if;
  delete from auth.users where id = p_user;
end;
$$;
revoke all on function public.delete_voter(text, uuid) from public;
grant execute on function public.delete_voter(text, uuid) to authenticated;
