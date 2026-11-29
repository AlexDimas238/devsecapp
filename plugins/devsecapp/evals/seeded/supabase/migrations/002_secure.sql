create table public.orders (id bigserial primary key, user_id uuid not null default auth.uid(), total numeric);
alter table public.orders enable row level security;
create policy "orders_select_own" on public.orders for select to authenticated using (auth.uid() = user_id);
create policy "orders_insert_own" on public.orders for insert to authenticated with check (auth.uid() = user_id);
insert into storage.buckets (id, name, public) values ('receipts', 'receipts', false);
create policy "receipts_own" on storage.objects for select to authenticated using (bucket_id = 'receipts' and (storage.foldername(name))[1] = auth.uid()::text);
