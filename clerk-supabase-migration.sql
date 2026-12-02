-- Run once in the Supabase project's SQL Editor.
-- Configure Clerk as a Supabase Third-Party Auth provider first:
-- https://supabase.com/dashboard/project/qyhrqvmmkpxopyuornom/auth/providers

create table if not exists public.clerk_launcher_workspaces (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(name) between 1 and 60),
  invite_code text not null unique default upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 12)),
  created_by text not null,
  created_at timestamptz not null default now(),
  is_default boolean not null default false
);

create unique index if not exists clerk_launcher_workspaces_one_default_idx
  on public.clerk_launcher_workspaces (is_default)
  where is_default;

create table if not exists public.clerk_launcher_members (
  workspace_id uuid not null references public.clerk_launcher_workspaces(id) on delete cascade,
  clerk_user_id text not null,
  joined_at timestamptz not null default now(),
  primary key (workspace_id, clerk_user_id)
);

create table if not exists public.clerk_launcher_apps (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.clerk_launcher_workspaces(id) on delete cascade,
  name text not null check (char_length(name) between 1 and 40),
  url text not null check (
    url ~* '^https?://' and url !~* '^[a-z]+://[^/]*@'
  ),
  created_by text not null default (auth.jwt()->>'sub'),
  created_at timestamptz not null default now()
);

insert into public.clerk_launcher_workspaces (
  id, name, invite_code, created_by, created_at, is_default
)
select
  id, name, invite_code, created_by::text, created_at, is_default
from public.launcher_workspaces
on conflict (id) do nothing;

insert into public.clerk_launcher_apps (
  id, workspace_id, name, url, created_by, created_at
)
select
  app.id, app.workspace_id, app.name, app.url, app.created_by::text, app.created_at
from public.launcher_apps as app
join public.launcher_workspaces as workspace
  on workspace.id = app.workspace_id
on conflict (id) do nothing;

create or replace function public.current_clerk_user_id()
returns text
language sql
stable
security definer
set search_path = ''
as $$
  select nullif(auth.jwt()->>'sub', '');
$$;

create or replace function public.is_clerk_launcher_member(target_workspace_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.clerk_launcher_members as member
    where member.workspace_id = target_workspace_id
      and member.clerk_user_id = public.current_clerk_user_id()
  );
$$;

create or replace function public.create_clerk_launcher_workspace(workspace_name text default 'Shared apps')
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  clerk_user text := public.current_clerk_user_id();
  clean_name text := left(trim(workspace_name), 60);
  new_workspace public.clerk_launcher_workspaces%rowtype;
begin
  if clerk_user is null then
    raise exception 'Sign in with Clerk before creating a shared space.';
  end if;
  if clean_name = '' then
    raise exception 'Enter a name for the shared space.';
  end if;
  if exists (select 1 from public.clerk_launcher_workspaces where is_default) then
    raise exception 'The shared space is already set up. Ask its administrator for the invite code.';
  end if;

  insert into public.clerk_launcher_workspaces (name, created_by, is_default)
  values (clean_name, clerk_user, true)
  returning * into new_workspace;

  insert into public.clerk_launcher_members (workspace_id, clerk_user_id)
  values (new_workspace.id, clerk_user)
  on conflict (workspace_id, clerk_user_id) do nothing;

  return jsonb_build_object(
    'id', new_workspace.id,
    'name', new_workspace.name,
    'invite_code', new_workspace.invite_code
  );
end;
$$;

create or replace function public.join_clerk_launcher_workspace(invite_code_input text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  clerk_user text := public.current_clerk_user_id();
  target_workspace public.clerk_launcher_workspaces%rowtype;
begin
  if clerk_user is null then
    raise exception 'Sign in with Clerk before joining a shared space.';
  end if;

  select *
  into target_workspace
  from public.clerk_launcher_workspaces
  where invite_code = upper(trim(invite_code_input));

  if target_workspace.id is null then
    raise exception 'That invite code is not valid.';
  end if;

  insert into public.clerk_launcher_members (workspace_id, clerk_user_id)
  values (target_workspace.id, clerk_user)
  on conflict (workspace_id, clerk_user_id) do nothing;

  return jsonb_build_object('id', target_workspace.id, 'name', target_workspace.name);
end;
$$;

create or replace function public.list_clerk_launcher_workspaces()
returns table (id uuid, name text)
language sql
stable
security definer
set search_path = ''
as $$
  select workspace.id, workspace.name
  from public.clerk_launcher_workspaces as workspace
  join public.clerk_launcher_members as member
    on member.workspace_id = workspace.id
  where member.clerk_user_id = public.current_clerk_user_id()
  order by workspace.created_at;
$$;

create or replace function public.get_clerk_launcher_invite_code(target_workspace_id uuid)
returns text
language plpgsql
stable
security definer
set search_path = ''
as $$
declare
  code text;
begin
  if not public.is_clerk_launcher_member(target_workspace_id) then
    raise exception 'You are not a member of this shared space.';
  end if;

  select invite_code
  into code
  from public.clerk_launcher_workspaces
  where id = target_workspace_id;

  return code;
end;
$$;

alter table public.clerk_launcher_workspaces enable row level security;
alter table public.clerk_launcher_members enable row level security;
alter table public.clerk_launcher_apps enable row level security;

drop policy if exists "Clerk members can view their workspaces" on public.clerk_launcher_workspaces;
create policy "Clerk members can view their workspaces"
  on public.clerk_launcher_workspaces for select to authenticated
  using (public.is_clerk_launcher_member(id));

drop policy if exists "Clerk members can view workspace membership" on public.clerk_launcher_members;
create policy "Clerk members can view workspace membership"
  on public.clerk_launcher_members for select to authenticated
  using (
    clerk_user_id = public.current_clerk_user_id()
    or public.is_clerk_launcher_member(workspace_id)
  );

drop policy if exists "Clerk members can view shared apps" on public.clerk_launcher_apps;
create policy "Clerk members can view shared apps"
  on public.clerk_launcher_apps for select to authenticated
  using (public.is_clerk_launcher_member(workspace_id));

drop policy if exists "Clerk members can add shared apps" on public.clerk_launcher_apps;
create policy "Clerk members can add shared apps"
  on public.clerk_launcher_apps for insert to authenticated
  with check (
    public.is_clerk_launcher_member(workspace_id)
    and created_by = public.current_clerk_user_id()
  );

drop policy if exists "Clerk members can delete shared apps" on public.clerk_launcher_apps;
create policy "Clerk members can delete shared apps"
  on public.clerk_launcher_apps for delete to authenticated
  using (public.is_clerk_launcher_member(workspace_id));

revoke all on public.clerk_launcher_workspaces, public.clerk_launcher_members, public.clerk_launcher_apps
  from public, anon;
grant select on public.clerk_launcher_workspaces, public.clerk_launcher_members to authenticated;
grant select, insert, delete on public.clerk_launcher_apps to authenticated;

revoke all on function public.current_clerk_user_id() from public, anon;
revoke all on function public.is_clerk_launcher_member(uuid) from public, anon;
revoke all on function public.create_clerk_launcher_workspace(text) from public, anon;
revoke all on function public.join_clerk_launcher_workspace(text) from public, anon;
revoke all on function public.list_clerk_launcher_workspaces() from public, anon;
revoke all on function public.get_clerk_launcher_invite_code(uuid) from public, anon;

grant execute on function public.current_clerk_user_id() to authenticated;
grant execute on function public.is_clerk_launcher_member(uuid) to authenticated;
grant execute on function public.create_clerk_launcher_workspace(text) to authenticated;
grant execute on function public.join_clerk_launcher_workspace(text) to authenticated;
grant execute on function public.list_clerk_launcher_workspaces() to authenticated;
grant execute on function public.get_clerk_launcher_invite_code(uuid) to authenticated;

do $$
begin
  if not exists (
    select 1
    from pg_publication_tables
    where pubname = 'supabase_realtime'
      and schemaname = 'public'
      and tablename = 'clerk_launcher_apps'
  ) then
    alter publication supabase_realtime add table public.clerk_launcher_apps;
  end if;
end;
$$;

select id, name, invite_code
from public.clerk_launcher_workspaces
order by created_at;
