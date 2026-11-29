create table public.profiles (id uuid primary key references auth.users, full_name text, cpf text);
alter table public.profiles enable row level security;
create table public.invoices (id bigserial primary key, user_id uuid not null, amount numeric, pdf_path text);
create table public.notes (id bigserial primary key, user_id uuid not null, body text);
alter table public.notes enable row level security;
create policy "notes_all" on public.notes for all using (true) with check (true);
create policy "profiles_own" on public.profiles for select using (auth.uid() = id);
insert into storage.buckets (id, name, public) values ('invoices', 'invoices', true);
