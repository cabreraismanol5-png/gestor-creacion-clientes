-- GESTOR DE CREACIÓN DE CLIENTES V2.5 · SUPABASE
-- V2.5: corrige el orden de creación de registration_requests para instalaciones nuevas.
-- Ejecutar completo en Supabase > SQL Editor.
-- Antes de usar el alta inicial: Authentication > Providers > Email.
-- Para que el primer administrador pueda ejecutar bootstrap_first_admin desde el navegador,
-- desactiva temporalmente/para este proyecto la confirmación obligatoria de correo.
-- La clave service_role NUNCA se coloca en el HTML. Solo Publishable/anon.

create schema if not exists extensions;
create extension if not exists pgcrypto with schema extensions;
alter extension pgcrypto set schema extensions;

create table if not exists public.profiles (
 id uuid primary key references auth.users(id) on delete cascade,
 full_name text not null,
 username text not null,
 email text not null,
 role text not null default 'applicant' check(role in ('admin','supervisor','seller','applicant')),
 status text not null default 'pending' check(status in ('pending','active','rejected')),
 created_at timestamptz not null default now(), approved_at timestamptz,
 approved_by uuid references public.profiles(id),
 constraint profiles_username_format check(username ~ '^[a-z0-9._-]{3,30}$')
);

-- Crear solicitudes antes de ejecutar las migraciones que las modifican.
create table if not exists public.registration_requests (
 id uuid primary key default gen_random_uuid(),
 user_id uuid not null unique references auth.users(id) on delete cascade,
 full_name text not null, username text not null, email text not null,
 requested_at timestamptz not null default now(),
 status text not null default 'pending' check(status in ('pending','approved','rejected')),
 assigned_role text check(assigned_role in ('seller','supervisor')),
 decided_at timestamptz, decided_by uuid references public.profiles(id)
);

-- Compatibilidad si ya se ejecutó el esquema de preparación V2.3.
alter table public.profiles add column if not exists username text;
alter table public.profiles add column if not exists email text;
update public.profiles p set email=lower(u.email), username=lower(coalesce(nullif(u.raw_user_meta_data->>'username',''),'usuario_'||left(replace(u.id::text,'-',''),10))) from auth.users u where u.id=p.id and (p.email is null or p.username is null);
alter table public.profiles alter column username set not null;
alter table public.profiles alter column email set not null;
alter table public.registration_requests add column if not exists username text;
alter table public.registration_requests add column if not exists email text;
update public.registration_requests r set username=p.username,email=p.email from public.profiles p where p.id=r.user_id and (r.username is null or r.email is null);
create unique index if not exists profiles_username_lower_uq on public.profiles(lower(username));
create unique index if not exists profiles_email_lower_uq on public.profiles(lower(email));


create table if not exists public.expedientes (
 id uuid primary key default gen_random_uuid(), client_name text not null, client_code text,
 seller_id uuid not null references public.profiles(id), seller_name text not null,
 pdf_path text not null, pdf_name text not null, created_at timestamptz not null default now(),
 printed boolean not null default false, printed_at timestamptz,
 printed_by uuid references public.profiles(id)
);
create table if not exists public.activity_logs (
 id bigint generated always as identity primary key, actor_id uuid references public.profiles(id),
 actor_name text not null, action text not null, detail text, created_at timestamptz not null default now()
);
create index if not exists expedientes_seller_id_idx on public.expedientes(seller_id);
create index if not exists expedientes_created_at_idx on public.expedientes(created_at desc);
create index if not exists registration_requests_status_idx on public.registration_requests(status);

create or replace function public.handle_new_auth_user()
returns trigger language plpgsql security definer set search_path = '' as $$
declare nm text; un text; em text;
begin
 nm := coalesce(nullif(trim(new.raw_user_meta_data->>'full_name'),''), split_part(new.email,'@',1));
 un := lower(coalesce(nullif(trim(new.raw_user_meta_data->>'username'),''), split_part(new.email,'@',1)));
 em := lower(new.email);
 insert into public.profiles(id,full_name,username,email,role,status)
 values(new.id,nm,un,em,'applicant','pending');
 insert into public.registration_requests(user_id,full_name,username,email)
 values(new.id,nm,un,em);
 return new;
exception when unique_violation then
 raise exception 'El correo o nombre de usuario ya está registrado.';
end; $$;
drop trigger if exists on_auth_user_created_gestor on auth.users;
create trigger on_auth_user_created_gestor after insert on auth.users
for each row execute procedure public.handle_new_auth_user();

-- Puerta de configuración inicial: crea un secreto privado antes de publicar la app.
create schema if not exists private;
revoke all on schema private from public, anon, authenticated;
create table if not exists private.bootstrap_guard(
 id boolean primary key default true check(id), secret_hash text not null
);
revoke all on private.bootstrap_guard from public, anon, authenticated;
-- IMPORTANTE: sustituye el valor entre comillas por una clave aleatoria larga creada por ti,
-- ejecuta esta inserción en SQL Editor y copia esa misma clave al formulario inicial de la app.
-- Ejemplo de formato: insert into private.bootstrap_guard(id,secret_hash)
-- values(true, encode(digest('TU_SECRETO_ALEATORIO_LARGO','sha256'),'hex'));

create or replace function public.bootstrap_first_admin(p_setup_secret text)
returns void language plpgsql security definer set search_path = '' as $$
declare caller uuid := auth.uid(); expected_hash text;
begin
 if caller is null then raise exception 'Debes iniciar sesión.'; end if;
 perform pg_advisory_xact_lock(918273645);
 if exists(select 1 from public.profiles where role='admin') then raise exception 'El administrador principal ya fue configurado.'; end if;
 select secret_hash into expected_hash from private.bootstrap_guard where id=true;
 if expected_hash is null or encode(extensions.digest(coalesce(p_setup_secret,''),'sha256'),'hex') <> expected_hash then
   raise exception 'Código de configuración inicial incorrecto o no configurado.';
 end if;
 update public.profiles set role='admin',status='active',approved_at=now(),approved_by=caller where id=caller;
 if not found then raise exception 'No existe el perfil del usuario.'; end if;
 delete from public.registration_requests where user_id=caller;
 delete from private.bootstrap_guard where id=true;
end; $$;

create or replace function public.admin_decide_registration(request_id uuid, decision text, assigned_role text default 'seller')
returns void language plpgsql security definer set search_path = '' as $$
declare caller uuid := auth.uid(); target_user uuid;
begin
 if not exists(select 1 from public.profiles where id=caller and role='admin' and status='active') then raise exception 'Solo el administrador principal puede decidir solicitudes.'; end if;
 if decision not in ('approve','reject') then raise exception 'Decisión no válida.'; end if;
 if decision='approve' and assigned_role not in ('seller','supervisor') then raise exception 'Rol no válido.'; end if;
 select user_id into target_user from public.registration_requests where id=request_id and status='pending' for update;
 if target_user is null then raise exception 'La solicitud no existe o ya fue procesada.'; end if;
 if decision='approve' then
  update public.profiles set role=assigned_role,status='active',approved_at=now(),approved_by=caller where id=target_user;
  update public.registration_requests set status='approved',assigned_role=admin_decide_registration.assigned_role,decided_at=now(),decided_by=caller where id=request_id;
 else
  update public.profiles set status='rejected' where id=target_user;
  update public.registration_requests set status='rejected',decided_at=now(),decided_by=caller where id=request_id;
 end if;
end; $$;

create or replace function public.current_user_role()
returns text language sql stable security definer set search_path = '' as $$
 select role from public.profiles where id=auth.uid() and status='active' limit 1;
$$;

alter table public.profiles enable row level security;
alter table public.registration_requests enable row level security;
alter table public.expedientes enable row level security;
alter table public.activity_logs enable row level security;
drop policy if exists "profile read own or admin" on public.profiles;
create policy "profile read own or admin" on public.profiles for select to authenticated
using(id=auth.uid() or public.current_user_role()='admin');
drop policy if exists "request read own or admin" on public.registration_requests;
create policy "request read own or admin" on public.registration_requests for select to authenticated
using(user_id=auth.uid() or public.current_user_role()='admin');
drop policy if exists "expediente read by role" on public.expedientes;
create policy "expediente read by role" on public.expedientes for select to authenticated
using(seller_id=auth.uid() or public.current_user_role() in ('admin','supervisor'));
drop policy if exists "seller creates own expediente" on public.expedientes;
create policy "seller creates own expediente" on public.expedientes for insert to authenticated
with check(seller_id=auth.uid() and public.current_user_role()='seller');
drop policy if exists "admin supervisor updates expediente" on public.expedientes;
create policy "admin supervisor updates expediente" on public.expedientes for update to authenticated
using(public.current_user_role() in ('admin','supervisor')) with check(public.current_user_role() in ('admin','supervisor'));
drop policy if exists "admin deletes expediente" on public.expedientes;
create policy "admin deletes expediente" on public.expedientes for delete to authenticated
using(public.current_user_role()='admin');
drop policy if exists "activity read by role" on public.activity_logs;
create policy "activity read by role" on public.activity_logs for select to authenticated
using(actor_id=auth.uid() or public.current_user_role() in ('admin','supervisor'));
drop policy if exists "authenticated insert own activity" on public.activity_logs;
create policy "authenticated insert own activity" on public.activity_logs for insert to authenticated
with check(actor_id=auth.uid());

insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values('expedientes-pdf','expedientes-pdf',false,26214400,array['application/pdf'])
on conflict(id) do update set public=false,file_size_limit=26214400,allowed_mime_types=array['application/pdf'];
drop policy if exists "pdf upload by active seller" on storage.objects;
create policy "pdf upload by active seller" on storage.objects for insert to authenticated
with check(bucket_id='expedientes-pdf' and (storage.foldername(name))[1]=auth.uid()::text and public.current_user_role()='seller');
drop policy if exists "pdf read by owner or supervisor" on storage.objects;
create policy "pdf read by owner or supervisor" on storage.objects for select to authenticated
using(bucket_id='expedientes-pdf' and ((storage.foldername(name))[1]=auth.uid()::text or public.current_user_role() in ('admin','supervisor')));
drop policy if exists "pdf delete by admin" on storage.objects;
create policy "pdf delete by admin" on storage.objects for delete to authenticated
using(bucket_id='expedientes-pdf' and public.current_user_role()='admin');

grant execute on function public.bootstrap_first_admin(text) to authenticated;
grant execute on function public.admin_decide_registration(uuid,text,text) to authenticated;
grant execute on function public.current_user_role() to authenticated;
revoke all on function public.bootstrap_first_admin(text) from public, anon;
revoke all on function public.admin_decide_registration(uuid,text,text) from public, anon;
revoke all on function public.current_user_role() from public, anon;
grant execute on function public.bootstrap_first_admin(text) to authenticated;
grant execute on function public.admin_decide_registration(uuid,text,text) to authenticated;
grant execute on function public.current_user_role() to authenticated;
