create table profiles (
  id uuid primary key references auth.users,
  email text,
  phone text
);

create table habits (
  id bigint generated always as identity primary key,
  user_id uuid references auth.users,
  name text,
  streak int default 0
);
alter table habits enable row level security;
create policy "own habits" on habits for all using (auth.uid() = user_id);
