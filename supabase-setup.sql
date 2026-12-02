-- Run this once in the Supabase project's SQL Editor.
-- Set up the shared space while signed in as the first project user, then add
-- invited accounts. Disable public sign-ups so only invited users are added.

create table if not exists public.launcher_workspaces (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(name) between 1 and 60),
  invite_code text not null unique default upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 12)),
  created_by uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  is_default boolean not null default false
);

alter table public.launcher_workspaces
  add column if not exists is_default boolean not null default false;

create unique index if not exists launcher_workspaces_one_default_idx
  on public.launcher_workspaces (is_default)
  where is_default;

create table if not exists public.launcher_members (
  workspace_id uuid not null references public.launcher_workspaces(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  joined_at timestamptz not null default now(),
  primary key (workspace_id, user_id)
);

create table if not exists public.username_accounts (
  user_id uuid primary key references auth.users(id) on delete cascade,
  username text not null unique check (username ~ '^[a-z0-9][a-z0-9._-]{2,31}$'),
  created_at timestamptz not null default now()
);

alter table public.username_accounts enable row level security;
revoke all on public.username_accounts from public, anon, authenticated;
grant all on public.username_accounts to service_role;

create or replace function public.register_username_account()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  normalized_username text := lower(trim(new.raw_user_meta_data ->> 'username'));
begin
  if normalized_username is null or normalized_username = '' then
    return new;
  end if;
  if normalized_username !~ '^[a-z0-9][a-z0-9._-]{2,31}$' then
    raise exception 'Invalid username.';
  end if;

  insert into public.username_accounts (user_id, username)
  values (new.id, normalized_username);
  return new;
end;
$$;

drop trigger if exists register_username_account on auth.users;
create trigger register_username_account
  after insert on auth.users
  for each row execute function public.register_username_account();

revoke all on function public.register_username_account() from public, anon, authenticated;

update public.launcher_workspaces
set is_default = true
where id = (
  select id
  from public.launcher_workspaces
  order by created_at, id
  limit 1
)
and not exists (
  select 1 from public.launcher_workspaces where is_default
);

insert into public.launcher_members (workspace_id, user_id)
select workspace.id, workspace.created_by
from public.launcher_workspaces as workspace
where workspace.is_default
on conflict (workspace_id, user_id) do nothing;

create table if not exists public.launcher_apps (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.launcher_workspaces(id) on delete cascade,
  name text not null check (char_length(name) between 1 and 40),
  url text not null check (
    url ~* '^https?://' and url !~* '^[a-z]+://[^/]*@'
  ),
  created_by uuid not null default auth.uid() references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

create index if not exists launcher_apps_workspace_created_idx
  on public.launcher_apps (workspace_id, created_at);

create or replace function public.is_launcher_member(target_workspace_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.launcher_members as member
    where member.workspace_id = target_workspace_id
      and member.user_id = (select auth.uid())
  );
$$;

create or replace function public.create_launcher_workspace(workspace_name text default 'My shared apps')
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  new_workspace public.launcher_workspaces%rowtype;
  clean_name text := left(trim(workspace_name), 60);
begin
  if auth.uid() is null then
    raise exception 'Sign in before creating a shared space.';
  end if;
  if clean_name = '' then
    raise exception 'Enter a name for the shared space.';
  end if;
  if auth.uid() is distinct from (
    select account.user_id
    from public.username_accounts as account
    order by account.created_at, account.user_id
    limit 1
  ) then
    raise exception 'Only the first username account can set up the shared apps.';
  end if;
  if exists (select 1 from public.launcher_workspaces where is_default) then
    raise exception 'The shared space is already set up. Ask its administrator to add your account.';
  end if;

  insert into public.launcher_workspaces (name, created_by, is_default)
  values (clean_name, auth.uid(), true)
  returning * into new_workspace;

  insert into public.launcher_members (workspace_id, user_id)
  values (new_workspace.id, auth.uid())
  on conflict (workspace_id, user_id) do nothing;

  return jsonb_build_object(
    'id', new_workspace.id,
    'name', new_workspace.name,
    'invite_code', new_workspace.invite_code
  );
end;
$$;

create or replace function public.add_user_to_default_launcher_workspace()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.launcher_members (workspace_id, user_id)
  select workspace.id, new.id
  from public.launcher_workspaces as workspace
  where workspace.is_default
  on conflict (workspace_id, user_id) do nothing;
  return new;
end;
$$;

drop trigger if exists add_user_to_default_launcher_workspace on auth.users;
create trigger add_user_to_default_launcher_workspace
  after insert on auth.users
  for each row execute function public.add_user_to_default_launcher_workspace();

create or replace function public.join_launcher_workspace(invite_code_input text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  target_workspace public.launcher_workspaces%rowtype;
begin
  if auth.uid() is null then
    raise exception 'Sign in before joining a shared space.';
  end if;

  select *
  into target_workspace
  from public.launcher_workspaces
  where invite_code = upper(trim(invite_code_input));

  if target_workspace.id is null then
    raise exception 'That invite code is not valid.';
  end if;

  insert into public.launcher_members (workspace_id, user_id)
  values (target_workspace.id, auth.uid())
  on conflict (workspace_id, user_id) do nothing;

  return jsonb_build_object('id', target_workspace.id, 'name', target_workspace.name);
end;
$$;

create or replace function public.list_launcher_workspaces()
returns table (id uuid, name text)
language sql
stable
security definer
set search_path = ''
as $$
  select workspace.id, workspace.name
  from public.launcher_workspaces as workspace
  join public.launcher_members as member on member.workspace_id = workspace.id
  where member.user_id = (select auth.uid())
  order by workspace.created_at;
$$;

create or replace function public.get_launcher_invite_code(target_workspace_id uuid)
returns text
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  code text;
begin
  if not public.is_launcher_member(target_workspace_id) then
    raise exception 'You are not a member of this shared space.';
  end if;

  select invite_code into code
  from public.launcher_workspaces
  where id = target_workspace_id;

  return code;
end;
$$;

alter table public.launcher_workspaces enable row level security;
alter table public.launcher_members enable row level security;
alter table public.launcher_apps enable row level security;

drop policy if exists "Members can view their launcher workspaces" on public.launcher_workspaces;
create policy "Members can view their launcher workspaces"
  on public.launcher_workspaces for select to authenticated
  using (public.is_launcher_member(id));

drop policy if exists "Members can view workspace membership" on public.launcher_members;
create policy "Members can view workspace membership"
  on public.launcher_members for select to authenticated
  using (user_id = (select auth.uid()) or public.is_launcher_member(workspace_id));

drop policy if exists "Members can view shared apps" on public.launcher_apps;
create policy "Members can view shared apps"
  on public.launcher_apps for select to authenticated
  using (public.is_launcher_member(workspace_id));

drop policy if exists "Members can add shared apps" on public.launcher_apps;
create policy "Members can add shared apps"
  on public.launcher_apps for insert to authenticated
  with check (
    public.is_launcher_member(workspace_id)
    and created_by = (select auth.uid())
  );

drop policy if exists "Members can delete shared apps" on public.launcher_apps;
create policy "Members can delete shared apps"
  on public.launcher_apps for delete to authenticated
  using (public.is_launcher_member(workspace_id));

revoke all on public.launcher_workspaces, public.launcher_members, public.launcher_apps from public, anon;
grant select on public.launcher_workspaces, public.launcher_members to authenticated;
grant select, insert, delete on public.launcher_apps to authenticated;
revoke all on function public.is_launcher_member(uuid) from public, anon;
revoke all on function public.create_launcher_workspace(text) from public, anon;
revoke all on function public.join_launcher_workspace(text) from public, anon;
revoke all on function public.list_launcher_workspaces() from public, anon;
revoke all on function public.get_launcher_invite_code(uuid) from public, anon;
revoke all on function public.add_user_to_default_launcher_workspace() from public, anon, authenticated;
grant execute on function public.is_launcher_member(uuid) to authenticated;
grant execute on function public.create_launcher_workspace(text) to authenticated;
grant execute on function public.join_launcher_workspace(text) to authenticated;
grant execute on function public.list_launcher_workspaces() to authenticated;
grant execute on function public.get_launcher_invite_code(uuid) to authenticated;

do $$
begin
  if not exists (
    select 1
    from pg_publication_tables
    where pubname = 'supabase_realtime'
      and schemaname = 'public'
      and tablename = 'launcher_apps'
  ) then
    alter publication supabase_realtime add table public.launcher_apps;
  end if;
end;
$$;
