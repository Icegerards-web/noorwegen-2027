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
