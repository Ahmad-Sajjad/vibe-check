create table public.profiles (
  id uuid primary key references auth.users on delete cascade,
  full_name text
);
alter table public.profiles enable row level security;
create policy "Users read own profile" on public.profiles
  for select using (auth.uid() = id);

create table public.orders (
  id bigint generated always as identity primary key,
  user_id uuid references auth.users,
  total numeric not null,
  created_at timestamptz default now()
);

create table public.notes (
  id bigint generated always as identity primary key,
  user_id uuid references auth.users,
  body text
);
alter table public.notes enable row level security;
create policy "Anyone can edit notes" on public.notes
  for update using (true);
