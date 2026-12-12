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
create or replace function public.voter_overview(p_code text)
returns table(name text, week text, up text[], updated_at timestamptz)
language plpgsql security definer set search_path = public as $$
begin
  if not exists (select 1 from public.admin_secret a where a.code_hash = encode(sha256(convert_to(coalesce(p_code, ''), 'utf8')), 'hex')) then
    raise exception 'denied' using errcode = '42501';
  end if;
  return query select coalesce(w.name, '(geen naam)'), v.week, v.up, v.updated_at from public.votes v left join public.voters w on w.user_id = v.user_id order by v.updated_at desc;
end;
$$;
revoke all on function public.voter_overview(text) from public;
grant execute on function public.voter_overview(text) to authenticated;
