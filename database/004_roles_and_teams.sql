begin;
alter table profiles add column first_name text not null default '';
alter table profiles add column last_name text not null default '';
alter table profiles add column deleted_at timestamptz;
alter table profiles drop constraint profiles_status_check;
alter table profiles add constraint profiles_status_check check(status in ('active','suspended','deleted'));
update account_roles set role='admin' where role='finance';
alter table account_roles drop constraint account_roles_role_check;
alter table account_roles add constraint account_roles_role_check check(role in ('owner','admin','commercial','student'));

create table commercial_admin_assignments (
 commercial_id uuid primary key references profiles(id) on delete cascade,
 admin_id uuid not null references profiles(id), assigned_at timestamptz not null default now()
);
create table student_commercial_assignments (
 student_id uuid primary key references profiles(id) on delete cascade,
 commercial_id uuid not null references profiles(id), assigned_at timestamptz not null default now()
);
alter table commercial_admin_assignments enable row level security;
alter table student_commercial_assignments enable row level security;
revoke all on commercial_admin_assignments,student_commercial_assignments from public,anon,authenticated;
grant select on commercial_admin_assignments,student_commercial_assignments to authenticated;

create or replace function public.new_account() returns trigger language plpgsql security definer set search_path=public,pg_temp as $$
begin
 insert into profiles(id,email,display_name,first_name,last_name) values(new.id,coalesce(new.email,''),left(coalesce(new.raw_user_meta_data->>'display_name',''),80),left(coalesce(new.raw_user_meta_data->>'first_name',''),80),left(coalesce(new.raw_user_meta_data->>'last_name',''),80));
 insert into account_roles(user_id,role) values(new.id,'student');return new;
end $$;

create function public.admin_has_commercial(p_commercial uuid) returns boolean language sql stable security definer set search_path=public,pg_temp as $$
 select public.staff_role()='admin' and exists(select 1 from commercial_admin_assignments a join account_roles r on r.user_id=a.commercial_id where a.admin_id=auth.uid() and a.commercial_id=p_commercial and r.role='commercial')
$$;
create function public.admin_has_student(p_student uuid) returns boolean language sql stable security definer set search_path=public,pg_temp as $$
 select public.staff_role()='admin' and exists(select 1 from student_commercial_assignments s where s.student_id=p_student and public.admin_has_commercial(s.commercial_id))
$$;
create policy team_assignments_read on commercial_admin_assignments for select to authenticated using(public.staff_role()='owner' or (public.staff_role()='admin' and admin_id=auth.uid()) or (public.staff_role()='commercial' and commercial_id=auth.uid()));
create policy learner_assignments_read on student_commercial_assignments for select to authenticated using(public.staff_role()='owner' or public.admin_has_commercial(commercial_id) or (public.staff_role()='commercial' and commercial_id=auth.uid()));

drop policy profile_read on profiles;
create policy profile_read on profiles for select to authenticated using(id=auth.uid() or public.staff_role()='owner' or public.admin_has_commercial(id));
drop policy role_read on account_roles;
create policy role_read on account_roles for select to authenticated using(user_id=auth.uid() or public.staff_role()='owner' or public.admin_has_commercial(user_id));
drop policy campaign_read on campaigns;
create policy campaign_read on campaigns for select to authenticated using(public.admin_has_commercial(commercial_id) or (public.staff_role()='commercial' and commercial_id=auth.uid()));
drop policy campaign_insert on campaigns;
create policy campaign_insert on campaigns for insert to authenticated with check(public.admin_has_commercial(commercial_id));
drop policy campaign_update on campaigns;
create policy campaign_update on campaigns for update to authenticated using(public.admin_has_commercial(commercial_id)) with check(public.admin_has_commercial(commercial_id));
drop policy order_read on orders;
create policy order_read on orders for select to authenticated using(exists(select 1 from campaigns c where c.id=campaign_id and (public.admin_has_commercial(c.commercial_id) or (public.staff_role()='commercial' and c.commercial_id=auth.uid()))));
drop policy commission_read on commissions;
create policy commission_read on commissions for select to authenticated using(public.admin_has_commercial(commercial_id) or (public.staff_role()='commercial' and commercial_id=auth.uid()));
drop policy privacy_read on privacy_requests;
create policy privacy_read on privacy_requests for select to authenticated using(user_id=auth.uid() or public.admin_has_student(user_id));
drop policy audit_read on audit_events;
create policy audit_read on audit_events for select to authenticated using(public.staff_role()='owner' and action in ('account_updated','account_deleted','role_changed','status_changed','account_assignment','account_created'));
drop policy notes_read on course_notes;
create policy notes_read on course_notes for select to authenticated using(public.account_active() and (status='published' or public.staff_role()='admin'));

create function public.owner_set_assignment(p_user uuid,p_admin uuid,p_commercial uuid) returns void language plpgsql security definer set search_path=public,pg_temp as $$
declare target_role text;
begin
 if public.staff_role()<>'owner' then raise exception 'role_denied' using errcode='42501';end if;
 select role into target_role from account_roles where user_id=p_user;if not found then raise exception 'user_not_found';end if;
 if target_role<>'commercial' then delete from commercial_admin_assignments where commercial_id=p_user;end if;
 if target_role<>'admin' then delete from commercial_admin_assignments where admin_id=p_user;end if;
 if target_role<>'student' then delete from student_commercial_assignments where student_id=p_user;end if;
 if target_role<>'commercial' then delete from student_commercial_assignments where commercial_id=p_user;end if;
 if target_role='commercial' then
  if p_commercial is not null then raise exception 'invalid_assignment';end if;
  if p_admin is null then delete from commercial_admin_assignments where commercial_id=p_user;
  else
   if not exists(select 1 from profiles p join account_roles r on r.user_id=p.id where p.id=p_admin and r.role='admin' and p.status='active') then raise exception 'invalid_admin';end if;
   insert into commercial_admin_assignments(commercial_id,admin_id) values(p_user,p_admin) on conflict(commercial_id) do update set admin_id=excluded.admin_id,assigned_at=now();
  end if;
 elsif target_role='student' then
  if p_admin is not null then raise exception 'invalid_assignment';end if;
  if p_commercial is null then delete from student_commercial_assignments where student_id=p_user;
  else
   if not exists(select 1 from profiles p join account_roles r on r.user_id=p.id where p.id=p_commercial and r.role='commercial' and p.status='active') then raise exception 'invalid_commercial';end if;
   insert into student_commercial_assignments(student_id,commercial_id) values(p_user,p_commercial) on conflict(student_id) do update set commercial_id=excluded.commercial_id,assigned_at=now();
  end if;
 else if p_admin is not null or p_commercial is not null then raise exception 'invalid_assignment';end if;
 end if;
 insert into audit_events(actor,action,target,detail) values(auth.uid(),'account_assignment',p_user,jsonb_build_object('admin',p_admin,'commercial',p_commercial));
end $$;

create function public.owner_edit_account(p_user uuid,p_first text,p_last text,p_phone text,p_role text,p_status text,p_admin uuid,p_commercial uuid) returns void language plpgsql security definer set search_path=public,pg_temp as $$
declare old_role text;old_status text;
begin
 if public.staff_role()<>'owner' then raise exception 'role_denied' using errcode='42501';end if;
 if p_role is null or p_role not in ('owner','admin','commercial','student') or p_status is null or p_status not in ('active','suspended','deleted') or p_first is null or p_last is null or length(p_first)>80 or length(p_last)>80 or (p_phone is not null and p_phone !~ '^\+[1-9][0-9]{7,14}$') then raise exception 'invalid_account';end if;
 perform pg_advisory_xact_lock(728001);
 select r.role,p.status into old_role,old_status from account_roles r join profiles p on p.id=r.user_id where r.user_id=p_user for update;
 if not found then raise exception 'user_not_found';end if;
 if p_user=auth.uid() and (p_role<>old_role or p_status<>'active') then raise exception 'self_protected';end if;
 if old_role='owner' and old_status='active' and (p_role<>'owner' or p_status<>'active') and (select count(*) from account_roles r join profiles p on p.id=r.user_id where r.role='owner' and p.status='active')<=1 then raise exception 'last_owner';end if;
 update account_roles set role=p_role where user_id=p_user;
 update profiles set first_name=trim(p_first),last_name=trim(p_last),display_name=case when trim(p_first||' '||p_last)<>'' then trim(p_first||' '||p_last) else display_name end,phone=p_phone,status=p_status,deleted_at=case when p_status='deleted' then coalesce(deleted_at,now()) else null end where id=p_user;
 perform public.owner_set_assignment(p_user,p_admin,p_commercial);
 insert into audit_events(actor,action,target,detail) values(auth.uid(),case when p_status='deleted' then 'account_deleted' else 'account_updated' end,p_user,jsonb_build_object('role',p_role,'status',p_status));
end $$;
create or replace function public.manage_role(p_user uuid,p_role text) returns void language plpgsql security definer set search_path=public,pg_temp as $$
declare p profiles;a uuid;c uuid;
begin
 select * into p from profiles where id=p_user;
 if p_role='commercial' then select admin_id into a from commercial_admin_assignments where commercial_id=p_user;end if;
 if p_role='student' then select commercial_id into c from student_commercial_assignments where student_id=p_user;end if;
 perform public.owner_edit_account(p_user,p.first_name,p.last_name,p.phone,p_role,p.status,a,c);
end $$;
create or replace function public.manage_status(p_user uuid,p_status text) returns void language plpgsql security definer set search_path=public,pg_temp as $$
declare p profiles;r text;a uuid;c uuid;
begin
 select * into p from profiles where id=p_user;select role into r from account_roles where user_id=p_user;
 select admin_id into a from commercial_admin_assignments where commercial_id=p_user;select commercial_id into c from student_commercial_assignments where student_id=p_user;
 perform public.owner_edit_account(p_user,p.first_name,p.last_name,p.phone,r,p_status,a,c);
end $$;

create or replace function public.list_accounts(p_search text default '',p_role text default '',p_status text default '',p_page integer default 1) returns jsonb language plpgsql stable security definer set search_path=public,pg_temp as $$
declare result jsonb;total bigint;actor_role text:=public.staff_role();
begin
 if actor_role not in ('owner','admin') then raise exception 'role_denied' using errcode='42501';end if;
 if p_page is null or p_page<1 or p_page>100000 or p_search is null or length(p_search)>100 then raise exception 'invalid_filter';end if;
 select count(*) into total from profiles p join account_roles r on r.user_id=p.id
 where (actor_role='owner' or public.admin_has_commercial(p.id)) and (p_search='' or position(lower(p_search) in lower(p.email||' '||p.display_name||' '||p.first_name||' '||p.last_name))>0)
 and (p_role='' or r.role=p_role) and ((p_status='' and p.status<>'deleted') or p.status=p_status);
 select coalesce(jsonb_agg(x),'[]'::jsonb) into result from (
 select p.id,p.email,p.display_name,p.first_name,p.last_name,p.phone,p.status,p.created_at,r.role,e.valid_until,e.source,ca.admin_id,sa.commercial_id
 from profiles p join account_roles r on r.user_id=p.id left join entitlements e on e.user_id=p.id left join commercial_admin_assignments ca on ca.commercial_id=p.id left join student_commercial_assignments sa on sa.student_id=p.id
 where (actor_role='owner' or public.admin_has_commercial(p.id)) and (p_search='' or position(lower(p_search) in lower(p.email||' '||p.display_name||' '||p.first_name||' '||p.last_name))>0)
 and (p_role='' or r.role=p_role) and ((p_status='' and p.status<>'deleted') or p.status=p_status)
 order by p.created_at desc,p.id limit 25 offset (p_page-1)*25) x;
 return jsonb_build_object('items',result,'total',total,'page',p_page,'page_size',25);
end $$;
create function public.owner_staff_options() returns jsonb language plpgsql stable security definer set search_path=public,pg_temp as $$
begin
 if public.staff_role()<>'owner' then raise exception 'role_denied' using errcode='42501';end if;
 return (select coalesce(jsonb_agg(x),'[]'::jsonb) from (select p.id,p.email,p.display_name,r.role from profiles p join account_roles r on r.user_id=p.id where r.role in ('admin','commercial') and p.status='active' order by p.display_name,p.id limit 1000)x);
end $$;
create function public.list_my_students(p_search text default '',p_page integer default 1) returns jsonb language plpgsql stable security definer set search_path=public,pg_temp as $$
declare result jsonb;total bigint;
begin
 if public.staff_role()<>'commercial' then raise exception 'role_denied' using errcode='42501';end if;
 if p_page is null or p_page<1 or p_page>100000 or p_search is null or length(p_search)>100 then raise exception 'invalid_filter';end if;
 select count(*) into total from student_commercial_assignments a join profiles p on p.id=a.student_id join account_roles r on r.user_id=p.id where a.commercial_id=auth.uid() and r.role='student' and p.status<>'deleted' and (p_search='' or position(lower(p_search) in lower(p.email||' '||p.first_name||' '||p.last_name||' '||p.display_name||' '||coalesce(p.phone,'')))>0);
 select coalesce(jsonb_agg(x),'[]'::jsonb) into result from (select p.id,p.first_name,p.last_name,p.display_name,p.email,p.phone,p.status,a.assigned_at from student_commercial_assignments a join profiles p on p.id=a.student_id join account_roles r on r.user_id=p.id where a.commercial_id=auth.uid() and r.role='student' and p.status<>'deleted' and (p_search='' or position(lower(p_search) in lower(p.email||' '||p.first_name||' '||p.last_name||' '||p.display_name||' '||coalesce(p.phone,'')))>0) order by p.last_name,p.first_name,p.id limit 25 offset (p_page-1)*25)x;
 return jsonb_build_object('items',result,'total',total,'page',p_page,'page_size',25);
end $$;
create function public.commercial_results() returns jsonb language plpgsql stable security definer set search_path=public,pg_temp as $$
begin
 if public.staff_role() not in ('admin','commercial') then raise exception 'role_denied' using errcode='42501';end if;
 return (select coalesce(jsonb_agg(x),'[]'::jsonb) from (
 select p.id,p.first_name,p.last_name,p.display_name,p.email,p.phone,p.status,
 (select count(*) from student_commercial_assignments s join profiles sp on sp.id=s.student_id where s.commercial_id=p.id and sp.status<>'deleted') as students,
 (select count(*) from campaigns c where c.commercial_id=p.id) as campaigns,
 (select count(*) from orders o join campaigns c on c.id=o.campaign_id where c.commercial_id=p.id and o.status='paid') as paid_orders,
 (select coalesce(sum(o.amount_cents),0) from orders o join campaigns c on c.id=o.campaign_id where c.commercial_id=p.id and o.status='paid') as revenue_cents,
 (select coalesce(sum(cm.amount_cents),0) from commissions cm where cm.commercial_id=p.id and cm.status<>'cancelled') as commission_cents
 from profiles p join account_roles r on r.user_id=p.id where r.role='commercial' and (public.admin_has_commercial(p.id) or (public.staff_role()='commercial' and p.id=auth.uid())) order by p.last_name,p.first_name,p.id)x);
end $$;
create or replace function public.management_summary() returns jsonb language plpgsql stable security definer set search_path=public,pg_temp as $$
begin
 if public.staff_role()<>'admin' then raise exception 'role_denied' using errcode='42501';end if;
 return jsonb_build_object('accounts',(select count(*) from profiles where public.admin_has_commercial(id)),
 'active',(select count(*) from profiles where public.admin_has_commercial(id) and status='active'),
 'commercials',(select count(*) from commercial_admin_assignments where admin_id=auth.uid()),
 'campaigns',(select count(*) from campaigns where public.admin_has_commercial(commercial_id) and active),
 'pending_privacy',(select count(*) from privacy_requests where public.admin_has_student(user_id) and status in ('pending','processing')),
 'published_notes',(select count(*) from course_notes where status='published'),
 'active_access',(select count(*) from entitlements where public.admin_has_student(user_id) and valid_until>now()),
 'paid_orders',(select count(*) from orders o join campaigns c on c.id=o.campaign_id where public.admin_has_commercial(c.commercial_id) and o.status='paid'),
 'paid_amount_cents',(select coalesce(sum(o.amount_cents),0) from orders o join campaigns c on c.id=o.campaign_id where public.admin_has_commercial(c.commercial_id) and o.status='paid'));
end $$;
create function public.update_my_identity(p_first text,p_last text,p_name text,p_phone text,p_marketing boolean,p_policy text) returns void language plpgsql security definer set search_path=public,pg_temp as $$
begin
 if p_first is null or p_last is null or length(p_first)>80 or length(p_last)>80 then raise exception 'invalid_identity';end if;
 perform public.update_my_profile(p_name,p_phone,p_marketing,p_policy);
 update profiles set first_name=trim(p_first),last_name=trim(p_last) where id=auth.uid();
end $$;

-- Restrict the existing operational functions to the administrator's remit.
create or replace function public.set_manual_access(p_user uuid,p_until timestamptz,p_reason text) returns void language plpgsql security definer set search_path=public,pg_temp as $$
begin
 if not public.admin_has_student(p_user) then raise exception 'role_denied' using errcode='42501';end if;
 if not exists(select 1 from profiles p join account_roles r on r.user_id=p.id where p.id=p_user and p.status='active' and r.role='student') then raise exception 'invalid_student';end if;
 if length(trim(coalesce(p_reason,''))) not between 5 and 300 or p_until is null or p_until>now()+interval '370 days' then raise exception 'invalid_access';end if;
 insert into entitlements(user_id,valid_until,source) values(p_user,p_until,'manual_pilot') on conflict(user_id) do update set valid_until=excluded.valid_until,source='manual_pilot',updated_at=now();
 insert into audit_events(actor,action,target,detail) values(auth.uid(),'manual_access',p_user,jsonb_build_object('until',p_until,'reason',p_reason));
end $$;
create or replace function public.review_privacy(p_request uuid,p_status text,p_reason text) returns void language plpgsql security definer set search_path=public,pg_temp as $$
begin
 if public.staff_role()<>'admin' or not exists(select 1 from privacy_requests r where r.id=p_request and public.admin_has_student(r.user_id)) then raise exception 'role_denied' using errcode='42501';end if;
 if p_status not in ('processing','rejected') or length(trim(coalesce(p_reason,''))) not between 5 and 500 then raise exception 'invalid_review';end if;
 update privacy_requests set status=p_status where id=p_request and status in ('pending','processing');if not found then raise exception 'request_not_found';end if;
 insert into audit_events(actor,action,detail) values(auth.uid(),'privacy_review',jsonb_build_object('request',p_request,'status',p_status,'reason',p_reason));
end $$;
create or replace function public.save_course_note(p_course text,p_body text,p_status text,p_expected bigint) returns bigint language plpgsql security definer set search_path=public,pg_temp as $$
declare old_revision bigint;
begin
 if public.staff_role()<>'admin' then raise exception 'role_denied' using errcode='42501';end if;
 if p_course is null or p_course !~ '^[A-Z0-9-]{3,45}$' or p_body is null or length(p_body)>6000 or p_status not in ('draft','published','archived') or p_expected is null or p_expected<0 then raise exception 'invalid_note';end if;
 if p_status='published' and length(trim(p_body))<10 then raise exception 'empty_note';end if;
 perform pg_advisory_xact_lock(hashtextextended('course:'||p_course,0));select revision into old_revision from course_notes where course_id=p_course for update;old_revision:=coalesce(old_revision,0);
 if old_revision<>p_expected then raise exception 'revision_conflict' using errcode='40001';end if;
 insert into course_notes(course_id,body,status,revision,updated_by) values(p_course,p_body,p_status,old_revision+1,auth.uid()) on conflict(course_id) do update set body=excluded.body,status=excluded.status,revision=excluded.revision,updated_by=auth.uid(),updated_at=now();
 insert into audit_events(actor,action,detail) values(auth.uid(),'course_note_saved',jsonb_build_object('course',p_course,'status',p_status,'revision',old_revision+1));return old_revision+1;
end $$;
revoke execute on function owner_set_assignment(uuid,uuid,uuid),owner_edit_account(uuid,text,text,text,text,text,uuid,uuid),owner_staff_options(),list_my_students(text,integer),commercial_results(),update_my_identity(text,text,text,text,boolean,text) from public,anon;
grant execute on function owner_set_assignment(uuid,uuid,uuid),owner_edit_account(uuid,text,text,text,text,text,uuid,uuid),owner_staff_options(),list_my_students(text,integer),commercial_results(),update_my_identity(text,text,text,text,boolean,text) to authenticated;
commit;
