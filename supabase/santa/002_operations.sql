begin;
create function public.santa_register(p_tag uuid,p_name text) returns uuid
language plpgsql security definer set search_path='' as $$
declare k public.santa_kits%rowtype; c timestamptz;
begin
 if not public.santa_is_operator() then raise exception 'Access denied'; end if;
 if nullif(btrim(p_name),'') is null or length(p_name)>200 then raise exception 'Invalid name'; end if;
 select * into k from public.santa_kits where tag_token=p_tag;
 if not found then raise exception 'Unknown tag'; end if;
 select closed_at into c from public.santa_groups where code=k.group_code for update;
 if c is not null then raise exception 'Group closed'; end if;
 select * into k from public.santa_kits where id=k.id for update;
 if k.registered_at is not null then raise exception 'Already registered'; end if;
 if exists(select 1 from public.santa_kits where group_code=k.group_code and lower(btrim(participant_name))=lower(btrim(p_name))) then raise exception 'Duplicate participant name; use full name'; end if;
 update public.santa_kits set participant_name=btrim(p_name),registered_at=now() where id=k.id;
 insert into public.santa_audit_log(actor,action,details) values(auth.uid(),'register',jsonb_build_object('kit',k.id));
 return k.id;
end $$;
create function public.santa_generate(p_group text,p_count integer) returns setof public.santa_kits
language plpgsql security definer set search_path='' as $$
declare c timestamptz; ids bigint[];
begin
 if not public.santa_is_operator() then raise exception 'Access denied'; end if;
 if p_count is null or p_count not between 1 and 102 then raise exception 'Invalid count'; end if;
 lock table public.santa_tasks in share row exclusive mode;
 select closed_at into c from public.santa_groups where code=p_group for update;
 if not found or c is not null then raise exception 'Unknown or closed group'; end if;
 select array_agg(id) into ids from (select t.id from public.santa_tasks t where not exists(select 1 from public.santa_kits k where k.task_id=t.id) order by random() limit p_count) s;
 if coalesce(cardinality(ids),0)<>p_count then raise exception 'Not enough unused tasks'; end if;
 insert into public.santa_audit_log(actor,action,details) values(auth.uid(),'generate',jsonb_build_object('group',p_group,'count',p_count));
 return query insert into public.santa_kits(group_code,task_id) select p_group,unnest(ids) returning *;
end $$;
create function public.santa_receive(p_gift uuid) returns text
language plpgsql security definer set search_path='' as $$
declare k public.santa_kits%rowtype; recipient text;
begin
 if not public.santa_is_operator() then raise exception 'Access denied'; end if;
 select * into k from public.santa_kits where gift_token=p_gift for update;
 if not found or k.recipient_kit_id is null then raise exception 'Unknown or unassigned gift'; end if;
 if k.received_at is not null then raise exception 'Already received'; end if;
 select participant_name into recipient from public.santa_kits where id=k.recipient_kit_id;
 update public.santa_kits set received_at=now() where id=k.id;
 insert into public.santa_audit_log(actor,action,details) values(auth.uid(),'receive',jsonb_build_object('kit',k.id));
 return recipient;
end $$;
create function public.santa_deliver(p_tag uuid) returns text
language plpgsql security definer set search_path='' as $$
declare k public.santa_kits%rowtype; recipient text;
begin
 if not public.santa_is_operator() then raise exception 'Access denied'; end if;
 select participant_name into recipient from public.santa_kits where tag_token=p_tag;
 select g.* into k from public.santa_kits g join public.santa_kits r on r.id=g.recipient_kit_id where r.tag_token=p_tag for update of g;
 if not found or k.received_at is null then raise exception 'Gift not received'; end if;
 if k.delivered_at is not null then raise exception 'Already delivered'; end if;
 update public.santa_kits set delivered_at=now() where id=k.id;
 insert into public.santa_audit_log(actor,action,details) values(auth.uid(),'deliver',jsonb_build_object('kit',k.id));
 return recipient;
end $$;
revoke all on function public.santa_register(uuid,text),public.santa_generate(text,integer),public.santa_receive(uuid),public.santa_deliver(uuid) from public,anon;
grant execute on function public.santa_register(uuid,text),public.santa_generate(text,integer),public.santa_receive(uuid),public.santa_deliver(uuid) to authenticated;
commit;
