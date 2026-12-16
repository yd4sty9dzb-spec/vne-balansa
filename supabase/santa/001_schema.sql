begin;
create table public.santa_operators (
 user_id uuid primary key references auth.users(id),
 can_manage boolean not null default false
);
create table public.santa_groups (
 code text primary key, label text not null, color text not null,
 closed_at timestamptz
);
insert into public.santa_groups(code,label,color) values
('red','Каждый','#C52B39'),('orange','Охотник','#E97E20'),('yellow','Желает','#E7BD24'),('green','Знать','#32854C'),('sky','Где','#60B9DF'),('purple','Фазан','#8845AA');
create table public.santa_tasks (
 id bigint generated always as identity primary key,
 adjectives text[] not null check(cardinality(adjectives)=3),
 unique(adjectives)
);
create table public.santa_kits (
 id uuid primary key default gen_random_uuid(),
 group_code text not null references public.santa_groups(code),
 task_id bigint not null unique references public.santa_tasks(id),
 gift_token uuid not null unique default gen_random_uuid(),
 tag_token uuid not null unique default gen_random_uuid(),
 participant_name text,
 recipient_kit_id uuid unique references public.santa_kits(id),
 registered_at timestamptz,
 received_at timestamptz,
 delivered_at timestamptz,
 check(recipient_kit_id is distinct from id),
 check(delivered_at is null or received_at is not null),
 check((participant_name is null)=(registered_at is null))
);
create table public.santa_audit_log (
 id bigint generated always as identity primary key,
 actor uuid references auth.users(id),
 action text not null, details jsonb not null default '{}',
 created_at timestamptz not null default now()
);
alter table public.santa_operators enable row level security;
alter table public.santa_groups enable row level security;
alter table public.santa_tasks enable row level security;
alter table public.santa_kits enable row level security;
alter table public.santa_audit_log enable row level security;
revoke all on public.santa_operators,public.santa_groups,public.santa_tasks,public.santa_kits,public.santa_audit_log from public,anon,authenticated;
create function public.santa_is_operator() returns boolean
language sql stable security definer set search_path='' as $$
 select exists(select 1 from public.santa_operators where user_id=auth.uid())
$$;
revoke all on function public.santa_is_operator() from public,anon;
grant execute on function public.santa_is_operator() to authenticated;
grant select on public.santa_groups,public.santa_tasks,public.santa_kits,public.santa_audit_log to authenticated;
create policy santa_read_groups on public.santa_groups for select to authenticated using(public.santa_is_operator());
create policy santa_read_tasks on public.santa_tasks for select to authenticated using(public.santa_is_operator());
create policy santa_read_kits on public.santa_kits for select to authenticated using(public.santa_is_operator());
create policy santa_read_audit on public.santa_audit_log for select to authenticated using(public.santa_is_operator());
create function public.santa_close_group(p_group text) returns integer
language plpgsql security definer set search_path='' as $$
declare ids uuid[]; n integer; i integer; closed timestamptz;
begin
 if not public.santa_is_operator() then raise exception 'Access denied'; end if;
 select closed_at into closed from public.santa_groups where code=p_group for update;
 if not found then raise exception 'Unknown group'; end if;
 if closed is not null then raise exception 'Group already closed'; end if;
 select array_agg(id order by random()) into ids from public.santa_kits where group_code=p_group and registered_at is not null;
 n:=coalesce(cardinality(ids),0);
 if n<2 then raise exception 'At least two participants required'; end if;
 for i in 1..n loop
 update public.santa_kits set recipient_kit_id=ids[(i % n)+1] where id=ids[i];
 end loop;
 update public.santa_groups set closed_at=now() where code=p_group;
 insert into public.santa_audit_log(actor,action,details) values(auth.uid(),'close_group',jsonb_build_object('group',p_group,'count',n));
 return n;
end $$;
revoke all on function public.santa_close_group(text) from public,anon;
grant execute on function public.santa_close_group(text) to authenticated;
commit;
-- Phase 1 only. Do not deploy until existing HQ server authorization is audited.
-- Provision operator accounts separately; insert approved auth.users UUIDs via SQL Editor.
-- Registration and kit generation RPCs must lock the group row and reject closed groups.
