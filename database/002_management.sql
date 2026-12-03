begin;
create table public.course_notes (
 course_id text primary key check(course_id ~ '^[A-Z0-9-]{3,45}$'),
 body text not null check(length(body)<=6000),
 status text not null check(status in ('draft','published','archived')),
 revision bigint not null default 1, updated_by uuid references profiles(id),
 updated_at timestamptz not null default now()
);
alter table course_notes enable row level security;
revoke all on course_notes from public,anon,authenticated;
grant select on course_notes to authenticated;
create policy notes_read on course_notes for select to authenticated using
 (public.account_active() and (status='published' or public.staff_role() in ('owner','admin')));

create function public.management_summary() returns jsonb language plpgsql stable security definer set search_path=public,pg_temp as $$
begin
 if public.staff_role() not in ('owner','admin','finance') then raise exception 'role_denied' using errcode='42501';end if;
 return jsonb_build_object(
 'accounts',(select count(*) from profiles),
 'active',(select count(*) from profiles where status='active'),
 'commercials',(select count(*) from account_roles where role='commercial'),
 'campaigns',(select count(*) from campaigns where active),
 'pending_privacy',(select count(*) from privacy_requests where status in ('pending','processing')),
 'published_notes',(select count(*) from course_notes where status='published'),
 'active_access',(select count(*) from entitlements where valid_until>now()),
 'paid_orders',(select count(*) from orders where status='paid'),
 'paid_amount_cents',(select coalesce(sum(amount_cents),0) from orders where status='paid'));
end $$;

create function public.list_accounts(p_search text default '',p_role text default '',p_status text default '',p_page integer default 1) returns jsonb language plpgsql stable security definer set search_path=public,pg_temp as $$
declare result jsonb; total bigint;
begin
 if public.staff_role() not in ('owner','admin') then raise exception 'role_denied' using errcode='42501';end if;
 if p_page is null or p_page<1 or p_page>100000 or length(p_search)>100 then raise exception 'invalid_filter';end if;
 select count(*) into total from profiles p join account_roles r on r.user_id=p.id
 where (p_search='' or position(lower(p_search) in lower(p.email||' '||p.display_name))>0)
 and (p_role='' or r.role=p_role) and (p_status='' or p.status=p_status);
 select coalesce(jsonb_agg(x),'[]'::jsonb) into result from (
 select p.id,p.email,p.display_name,p.status,p.created_at,r.role,e.valid_until,e.source
 from profiles p join account_roles r on r.user_id=p.id left join entitlements e on e.user_id=p.id
 where (p_search='' or position(lower(p_search) in lower(p.email||' '||p.display_name))>0)
 and (p_role='' or r.role=p_role) and (p_status='' or p.status=p_status)
 order by p.created_at desc,p.id limit 25 offset (p_page-1)*25) x;
 return jsonb_build_object('items',result,'total',total,'page',p_page,'page_size',25);
end $$;

create function public.set_manual_access(p_user uuid,p_until timestamptz,p_reason text) returns void language plpgsql security definer set search_path=public,pg_temp as $$
begin
 if public.staff_role() not in ('owner','admin') then raise exception 'role_denied' using errcode='42501';end if;
 if not exists(select 1 from profiles p join account_roles r on r.user_id=p.id where p.id=p_user and p.status='active' and r.role='student') then raise exception 'invalid_student';end if;
 if length(trim(coalesce(p_reason,''))) not between 5 and 300 or p_until is null or p_until>now()+interval '370 days' then raise exception 'invalid_access';end if;
 insert into entitlements(user_id,valid_until,source) values(p_user,p_until,'manual_pilot')
 on conflict(user_id) do update set valid_until=excluded.valid_until,source='manual_pilot',updated_at=now();
 insert into audit_events(actor,action,target,detail) values(auth.uid(),'manual_access',p_user,jsonb_build_object('until',p_until,'reason',p_reason));
end $$;

create function public.save_course_note(p_course text,p_body text,p_status text,p_expected bigint) returns bigint language plpgsql security definer set search_path=public,pg_temp as $$
declare old_revision bigint;
begin
 if public.staff_role() not in ('owner','admin') then raise exception 'role_denied' using errcode='42501';end if;
 if p_course is null or p_course !~ '^[A-Z0-9-]{3,45}$' or p_body is null or length(p_body)>6000 or p_status not in ('draft','published','archived') or p_expected is null or p_expected<0 then raise exception 'invalid_note';end if;
 if p_status='published' and length(trim(p_body))<10 then raise exception 'empty_note';end if;
 perform pg_advisory_xact_lock(hashtextextended('course:'||p_course,0));
 select revision into old_revision from course_notes where course_id=p_course for update;
 old_revision:=coalesce(old_revision,0);
 if old_revision<>p_expected then raise exception 'revision_conflict' using errcode='40001';end if;
 insert into course_notes(course_id,body,status,revision,updated_by) values(p_course,p_body,p_status,old_revision+1,auth.uid())
 on conflict(course_id) do update set body=excluded.body,status=excluded.status,revision=excluded.revision,updated_by=auth.uid(),updated_at=now();
 insert into audit_events(actor,action,detail) values(auth.uid(),'course_note_saved',jsonb_build_object('course',p_course,'status',p_status,'revision',old_revision+1));
 return old_revision+1;
end $$;

create function public.review_privacy(p_request uuid,p_status text,p_reason text) returns void language plpgsql security definer set search_path=public,pg_temp as $$
begin
 if public.staff_role() not in ('owner','admin') then raise exception 'role_denied' using errcode='42501';end if;
 -- Completion requires the actual export/erasure procedure, not a cosmetic checkbox.
 if p_status not in ('processing','rejected') or length(trim(coalesce(p_reason,''))) not between 5 and 500 then raise exception 'invalid_review';end if;
 update privacy_requests set status=p_status where id=p_request and status in ('pending','processing');
 if not found then raise exception 'request_not_found';end if;
 insert into audit_events(actor,action,detail) values(auth.uid(),'privacy_review',jsonb_build_object('request',p_request,'status',p_status,'reason',p_reason));
end $$;

create function public.my_account_export() returns jsonb language plpgsql stable security definer set search_path=public,pg_temp as $$
begin
 if not public.account_active() then raise exception 'account_denied' using errcode='42501';end if;
 return jsonb_build_object('exported_at',now(),
 'profile',(select to_jsonb(p) from profiles p where id=auth.uid()),
 'progress',(select coalesce(jsonb_agg(to_jsonb(d)-'user_id'),'[]'::jsonb) from progress_documents d where user_id=auth.uid()),
 'consents',(select coalesce(jsonb_agg(to_jsonb(c)-'user_id'),'[]'::jsonb) from consent_events c where user_id=auth.uid()),
 'access',(select to_jsonb(e)-'user_id' from entitlements e where user_id=auth.uid()),
 'orders',(select coalesce(jsonb_agg(to_jsonb(o)-'provider_reference'-'user_id'),'[]'::jsonb) from orders o where user_id=auth.uid()),
 'requests',(select coalesce(jsonb_agg(to_jsonb(r)-'user_id'),'[]'::jsonb) from privacy_requests r where user_id=auth.uid()));
end $$;

revoke execute on function management_summary(),list_accounts(text,text,text,integer),set_manual_access(uuid,timestamptz,text),save_course_note(text,text,text,bigint),review_privacy(uuid,text,text),my_account_export() from public,anon;
grant execute on function management_summary(),list_accounts(text,text,text,integer),set_manual_access(uuid,timestamptz,text),save_course_note(text,text,text,bigint),review_privacy(uuid,text,text),my_account_export() to authenticated;
commit;
