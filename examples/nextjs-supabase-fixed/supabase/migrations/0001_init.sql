create table public.profiles (
  id uuid primary key references auth.users on delete cascade,
  full_name text
);
alter table public.profiles enable row level security;
create policy "Users read own profile" on public.profiles
  for select using (auth.uid() = id);

create table public.orders (
  id bigint generated always as identity primary key,
  user_id uuid references auth.users not null,
  total numeric not null,
  created_at timestamptz default now()
);
alter table public.orders enable row level security;
create policy "Users read own orders" on public.orders
  for select using (auth.uid() = user_id);
create policy "Users create own orders" on public.orders
  for insert with check (auth.uid() = user_id);

create table public.notes (
  id bigint generated always as identity primary key,
  user_id uuid references auth.users not null,
  body text
);
alter table public.notes enable row level security;
create policy "Users edit own notes" on public.notes
  for update using (auth.uid() = user_id) with check (auth.uid() = user_id);
