
-- GESTOR DE CREACIÓN DE CLIENTES · ESQUEMA INICIAL SUPABASE
-- Ejecutar en Supabase > SQL Editor, después de revisar este archivo.
-- Seguridad: únicamente el ADMINISTRADOR PRINCIPAL aprueba/rechaza solicitudes.
-- Los supervisores NO pueden autorizar ni rechazar usuarios.

create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null,
  role text not null default 'applicant'
    check (role in ('admin','supervisor','seller','applicant')),
  status text not null default 'pending'
    check (status in ('pending','active','rejected')),
  created_at timestamptz not null default now(),
  approved_at timestamptz,
  approved_by uuid references public.profiles(id)
);

create table if not exists public.registration_requests (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null unique references auth.users(id) on delete cascade,
  full_name text not null,
  requested_at timestamptz not null default now(),
  status text not null default 'pending'
    check (status in ('pending','approved','rejected')),
  assigned_role text check (assigned_role in ('seller','supervisor')),
  decided_at timestamptz,
  decided_by uuid references public.profiles(id)
);

create table if not exists public.expedientes (
  id uuid primary key default gen_random_uuid(),
  client_name text not null,
  client_code text,
  seller_id uuid not null references public.profiles(id),
  seller_name text not null,
  pdf_path text not null,
  pdf_name text not null,
  created_at timestamptz not null default now(),
  printed boolean not null default false,
  printed_at timestamptz,
  printed_by uuid references public.profiles(id)
);

create table if not exists public.activity_logs (
  id bigint generated always as identity primary key,
  actor_id uuid references public.profiles(id),
  actor_name text not null,
  action text not null,
  detail text,
  created_at timestamptz not null default now()
);

create index if not exists expedientes_seller_id_idx on public.expedientes(seller_id);
create index if not exists expedientes_created_at_idx on public.expedientes(created_at desc);
create index if not exists registration_requests_status_idx on public.registration_requests(status);

-- Crear perfil y solicitud al registrarse un usuario en Supabase Auth.
create or replace function public.handle_new_auth_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  nm text;
begin
  nm := coalesce(nullif(trim(new.raw_user_meta_data->>'full_name'), ''), split_part(new.email, '@', 1));
  insert into public.profiles(id, full_name, role, status)
  values(new.id, nm, 'applicant', 'pending')
  on conflict (id) do nothing;

  insert into public.registration_requests(user_id, full_name)
  values(new.id, nm)
  on conflict (user_id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created_gestor on auth.users;
create trigger on_auth_user_created_gestor
after insert on auth.users
for each row execute procedure public.handle_new_auth_user();

-- El primer usuario autenticado puede convertirse en el único administrador inicial.
-- Una vez exista un administrador, esta función no vuelve a conceder ese rol.
create or replace function public.bootstrap_first_admin()
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  caller uuid := auth.uid();
begin
  if caller is null then
    raise exception 'Debes iniciar sesión.';
  end if;
  if exists (select 1 from public.profiles where role = 'admin') then
    raise exception 'El administrador principal ya fue configurado.';
  end if;
  update public.profiles
     set role = 'admin', status = 'active', approved_at = now(), approved_by = caller
   where id = caller;
  if not found then
    raise exception 'No existe el perfil del usuario.';
  end if;
  delete from public.registration_requests where user_id = caller;
end;
$$;

create or replace function public.admin_decide_registration(
  request_id uuid,
  decision text,
  assigned_role text default 'seller'
)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  caller uuid := auth.uid();
  target_user uuid;
begin
  if not exists (
    select 1 from public.profiles
    where id = caller and role = 'admin' and status = 'active'
  ) then
    raise exception 'Solo el administrador principal puede decidir solicitudes.';
  end if;
  if decision not in ('approve','reject') then
    raise exception 'Decisión no válida.';
  end if;
  if decision = 'approve' and assigned_role not in ('seller','supervisor') then
    raise exception 'Rol no válido.';
  end if;

  select user_id into target_user
  from public.registration_requests
  where id = request_id and status = 'pending'
  for update;

  if target_user is null then
    raise exception 'La solicitud no existe o ya fue procesada.';
  end if;

  if decision = 'approve' then
    update public.profiles
      set role = assigned_role, status = 'active', approved_at = now(), approved_by = caller
      where id = target_user;
    update public.registration_requests
      set status = 'approved', assigned_role = admin_decide_registration.assigned_role,
          decided_at = now(), decided_by = caller
      where id = request_id;
  else
    update public.profiles set status = 'rejected' where id = target_user;
    update public.registration_requests
      set status = 'rejected', decided_at = now(), decided_by = caller
      where id = request_id;
  end if;
end;
$$;

-- Solo el administrador puede crear supervisores directamente.
create or replace function public.admin_create_supervisor(target_user_id uuid)
returns void
language plpgsql
security definer
set search_path = ''
as $$
begin
  if not exists (
    select 1 from public.profiles
    where id = auth.uid() and role = 'admin' and status = 'active'
  ) then
    raise exception 'Solo el administrador principal puede crear supervisores.';
  end if;
  update public.profiles
    set role = 'supervisor', status = 'active', approved_at = now(), approved_by = auth.uid()
    where id = target_user_id;
  if not found then raise exception 'Usuario no encontrado.'; end if;
end;
$$;

-- Función segura para consultar el rol sin provocar recursión en las políticas RLS.
create or replace function public.current_user_role()
returns text
language sql
stable
security definer
set search_path = ''
as $$
  select role from public.profiles where id = auth.uid() and status = 'active' limit 1;
$$;

alter table public.profiles enable row level security;
alter table public.registration_requests enable row level security;
alter table public.expedientes enable row level security;
alter table public.activity_logs enable row level security;

-- Perfiles: cada usuario ve el suyo; el administrador ve todos.
drop policy if exists "profile read own or admin" on public.profiles;
create policy "profile read own or admin" on public.profiles
for select to authenticated
using (id = auth.uid() or public.current_user_role() = 'admin');

-- Solicitudes: el solicitante puede ver la suya; solo administrador ve todas.
drop policy if exists "request read own or admin" on public.registration_requests;
create policy "request read own or admin" on public.registration_requests
for select to authenticated
using (user_id = auth.uid() or public.current_user_role() = 'admin');

-- Expedientes: vendedores solo ven los suyos; supervisor y administrador ven todos.
drop policy if exists "expediente read by role" on public.expedientes;
create policy "expediente read by role" on public.expedientes
for select to authenticated
using (
  seller_id = auth.uid()
  or public.current_user_role() in ('admin','supervisor')
);

drop policy if exists "seller creates own expediente" on public.expedientes;
create policy "seller creates own expediente" on public.expedientes
for insert to authenticated
with check (
  seller_id = auth.uid()
  and public.current_user_role() = 'seller'
);

drop policy if exists "admin supervisor updates expediente" on public.expedientes;
create policy "admin supervisor updates expediente" on public.expedientes
for update to authenticated
using (public.current_user_role() in ('admin','supervisor'))
with check (exists (select 1 from public.profiles me where me.id = auth.uid()
                    and me.role in ('admin','supervisor') and me.status = 'active'));

drop policy if exists "admin deletes expediente" on public.expedientes;
create policy "admin deletes expediente" on public.expedientes
for delete to authenticated
using (public.current_user_role() = 'admin');

-- Historial: cada usuario ve sus acciones; administrador y supervisor ven todo.
drop policy if exists "activity read by role" on public.activity_logs;
create policy "activity read by role" on public.activity_logs
for select to authenticated
using (actor_id = auth.uid() or public.current_user_role() in ('admin','supervisor'));
drop policy if exists "authenticated insert own activity" on public.activity_logs;
create policy "authenticated insert own activity" on public.activity_logs
for insert to authenticated
with check (actor_id = auth.uid());

-- Almacenamiento privado de PDF.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('expedientes-pdf', 'expedientes-pdf', false, 26214400, array['application/pdf'])
on conflict (id) do update set public = false, file_size_limit = 26214400,
  allowed_mime_types = array['application/pdf'];

drop policy if exists "pdf upload by active seller" on storage.objects;
create policy "pdf upload by active seller" on storage.objects
for insert to authenticated
with check (
  bucket_id = 'expedientes-pdf'
  and public.current_user_role() = 'seller'
);

drop policy if exists "pdf read by owner or supervisor" on storage.objects;
create policy "pdf read by owner or supervisor" on storage.objects
for select to authenticated
using (
  bucket_id = 'expedientes-pdf'
  and (
    (storage.foldername(name))[1] = auth.uid()::text
    or public.current_user_role() in ('admin','supervisor')
  )
);

drop policy if exists "pdf delete by admin" on storage.objects;
create policy "pdf delete by admin" on storage.objects
for delete to authenticated
using (
  bucket_id = 'expedientes-pdf'
  and public.current_user_role() = 'admin'
);

-- Importante: no se concede a anon/authenticated acceso directo de escritura
-- a perfiles/solicitudes. Las decisiones se realizan mediante las funciones
-- protegidas anteriores.
