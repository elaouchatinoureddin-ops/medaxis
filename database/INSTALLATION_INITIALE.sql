-- INSTALLATION INITIALE MEDAXIS V31
-- Base Supabase neuve uniquement. Ne pas executer sur la base existante.
-- Aucun utilisateur, mot de passe, compte de démonstration ou paiement créé.
-- Quatre rôles finaux : propriétaire, administrateur, commercial, élève.
-- Authentification obligatoire et filtrage des données par compte et équipe.
begin;
do $$begin
 if to_regclass('public.profiles') is not null or to_regclass('public.account_roles') is not null then
 raise exception 'Installation arrêtée : des tables MedAxis existent déjà.';
 end if;
end $$;
-- 001_schema.sql
-- MedAxis V28. Apply to a Supabase-compatible PostgreSQL project selected by the operator.
-- No real student data belongs in development or test fixtures.

revoke create on schema public from public,anon,authenticated;
create table public.profiles (
 id uuid primary key references auth.users(id) on delete cascade,
 email text not null, display_name text not null default '', phone text,
 status text not null default 'active' check(status in ('active','suspended')),
 marketing_consent boolean not null default false,
 policy_version text not null default 'pending', created_at timestamptz not null default now()
);
create table public.account_roles (
 user_id uuid primary key references public.profiles(id) on delete cascade,
 role text not null check(role in ('student','owner','admin','finance','commercial'))
);
create table public.audit_events (
 id bigint generated always as identity primary key, actor uuid,
 action text not null, target uuid, detail jsonb not null default '{}', created_at timestamptz not null default now()
);
create table public.consent_events (
 id bigint generated always as identity primary key,
 user_id uuid not null references public.profiles(id) on delete cascade,
 purpose text not null, granted boolean not null, policy_version text not null,
 created_at timestamptz not null default now()
);
create function public.new_account() returns trigger language plpgsql security definer set search_path=public,pg_temp as $$
begin
 insert into profiles(id,email,display_name) values(new.id,coalesce(new.email,''),left(coalesce(new.raw_user_meta_data->>'display_name',''),80));
 insert into account_roles(user_id,role) values(new.id,'student');
 return new;
end $$;
create trigger medaxis_new_account after insert on auth.users for each row execute function public.new_account();
create function public.sync_account_email() returns trigger language plpgsql security definer set search_path=public,pg_temp as $$
begin update profiles set email=coalesce(new.email,'') where id=new.id;return new;end $$;
create trigger medaxis_account_email after update of email on auth.users for each row execute function public.sync_account_email();
revoke execute on function public.sync_account_email() from public,anon,authenticated;
create function public.account_active() returns boolean language sql stable security definer set search_path=public,pg_temp as $$
 select exists(select 1 from profiles where id=auth.uid() and status='active')
$$;
create function public.staff_role() returns text language sql stable security definer set search_path=public,pg_temp as $$
 select case when (auth.jwt()->>'aal')='aal2' and public.account_active() then (select role from account_roles where user_id=auth.uid()) else 'student' end
$$;
create function public.update_my_profile(p_name text,p_phone text,p_marketing boolean,p_policy text) returns void language plpgsql security definer set search_path=public,pg_temp as $$
begin
 if not public.account_active() then raise exception 'account_denied' using errcode='42501';end if;
 if p_name is null or length(p_name)>80 or (p_phone is not null and p_phone !~ '^\+[1-9][0-9]{7,14}$') or p_policy is null or length(p_policy)>50 then raise exception 'invalid_profile';end if;
 insert into consent_events(user_id,purpose,granted,policy_version) values(auth.uid(),'prospection',p_marketing,p_policy);
 update profiles set display_name=p_name,phone=p_phone,marketing_consent=p_marketing where id=auth.uid();
end $$;
create function public.accept_terms(p_policy text) returns void language plpgsql security definer set search_path=public,pg_temp as $$
begin
 if not public.account_active() then raise exception 'account_denied' using errcode='42501';end if;
 if p_policy is null or p_policy='pending' or length(p_policy)>50 then raise exception 'invalid_policy';end if;
 insert into consent_events(user_id,purpose,granted,policy_version) values(auth.uid(),'conditions_utilisation',true,p_policy);
 update profiles set policy_version=p_policy where id=auth.uid();
end $$;
revoke execute on function public.accept_terms(text) from public,anon;
grant execute on function public.accept_terms(text) to authenticated;
create table public.progress_documents (
 user_id uuid not null references public.profiles(id) on delete cascade,
 key text not null, value jsonb not null, revision bigint not null default 1,
 updated_at timestamptz not null default now(), primary key(user_id,key)
);
create table public.progress_mutations (
 user_id uuid not null references public.profiles(id) on delete cascade,
 mutation_id uuid not null, key text not null, fingerprint text not null, revision bigint not null,
 created_at timestamptz not null default now(),primary key(user_id,mutation_id)
);
create function public.progress_key_valid(k text) returns boolean language sql immutable as $$
 select k in ('medaxis-learning-v4','medaxis-physics-learning-v8','medaxis-sciences-learning-v11',
 'medaxis-animated-v12','medaxis-planner-v25','medaxis-real-exam-v19','medaxis-real-exam-history-v19',
 'medaxis-mock-session-v24','medaxis-mock-history-v24','medaxis-mock-papers-v24','medaxis-sciences-profile',
 'medaxis-labs-v16-physics','medaxis-labs-v16-chemistry','medaxis-labs-v16-math','medaxis-labs-v16-sciences')
$$;
create function public.save_progress(p_key text,p_value jsonb,p_expected bigint,p_mutation uuid) returns bigint language plpgsql security definer set search_path=public,pg_temp as $$
declare current_revision bigint; prior progress_mutations; fp text;
begin
 if not public.account_active() then raise exception 'account_denied' using errcode='42501';end if;
 -- JSON null from PostgREST may arrive as SQL NULL. Keep a revisioned tombstone.
 p_value:=coalesce(p_value,'null'::jsonb);fp:=md5(p_value::text);
 if not public.progress_key_valid(p_key) or p_expected is null or p_expected<0 or p_mutation is null or octet_length(p_value::text)>2097152 then raise exception 'invalid_document';end if;
 perform pg_advisory_xact_lock(hashtextextended(auth.uid()::text,0));
 select * into prior from progress_mutations where user_id=auth.uid() and mutation_id=p_mutation;
 if found then
  if prior.key<>p_key or prior.fingerprint<>fp then raise exception 'mutation_reused';end if;
  return prior.revision;
 end if;
 select revision into current_revision from progress_documents where user_id=auth.uid() and key=p_key for update;
 current_revision:=coalesce(current_revision,0);
 if current_revision<>p_expected then raise exception 'revision_conflict' using errcode='40001';end if;
 insert into progress_documents(user_id,key,value,revision) values(auth.uid(),p_key,p_value,current_revision+1)
 on conflict(user_id,key) do update set value=excluded.value,revision=excluded.revision,updated_at=now();
 insert into progress_mutations(user_id,mutation_id,key,fingerprint,revision) values(auth.uid(),p_mutation,p_key,fp,current_revision+1);
 return current_revision+1;
end $$;
create table public.campaigns (
 id uuid primary key default gen_random_uuid(), commercial_id uuid not null references public.profiles(id),
 name text not null check(length(name) between 1 and 120), code text not null unique check(code ~ '^[A-Z0-9_-]{3,40}$'),
 active boolean not null default true, created_at timestamptz not null default now()
);
create table public.orders (
 id uuid primary key default gen_random_uuid(),user_id uuid not null references public.profiles(id),
 campaign_id uuid references public.campaigns(id),amount_cents integer not null check(amount_cents>0),
 currency text not null default 'MAD' check(currency='MAD'),
 status text not null check(status in ('pending','paid','refunded','cancelled')),
 provider_reference text unique,created_at timestamptz not null default now()
);
create table public.entitlements (
 user_id uuid primary key references public.profiles(id) on delete cascade,
 valid_until timestamptz not null,source text not null,updated_at timestamptz not null default now()
);
create table public.commissions (
 id uuid primary key default gen_random_uuid(),order_id uuid not null unique references public.orders(id),
 commercial_id uuid not null references public.profiles(id),amount_cents integer not null check(amount_cents>=0),
 status text not null default 'pending' check(status in ('pending','approved','paid','cancelled')),created_at timestamptz not null default now()
);
create table public.privacy_requests (
 id uuid primary key default gen_random_uuid(),user_id uuid not null references public.profiles(id),
 kind text not null check(kind in ('export','erasure')),status text not null default 'pending' check(status in ('pending','processing','completed','rejected')),
 created_at timestamptz not null default now()
);
create function public.manage_role(p_user uuid,p_role text) returns void language plpgsql security definer set search_path=public,pg_temp as $$
begin
 if public.staff_role()<>'owner' then raise exception 'role_denied' using errcode='42501';end if;
 if p_role not in ('student','owner','admin','finance','commercial') then raise exception 'invalid_role';end if;
 perform pg_advisory_xact_lock(728001);
 if exists(select 1 from account_roles where user_id=p_user and role='owner') and p_role<>'owner' and
 (select count(*) from account_roles r join profiles p on p.id=r.user_id where r.role='owner' and p.status='active')<=1 then raise exception 'last_owner';end if;
 update account_roles set role=p_role where user_id=p_user;
 if not found then raise exception 'user_not_found';end if;
 insert into audit_events(actor,action,target,detail) values(auth.uid(),'role_changed',p_user,jsonb_build_object('role',p_role));
end $$;
create function public.manage_status(p_user uuid,p_status text) returns void language plpgsql security definer set search_path=public,pg_temp as $$
begin
 if public.staff_role() not in ('owner','admin') then raise exception 'role_denied' using errcode='42501';end if;
 if p_status not in ('active','suspended') or p_user=auth.uid() then raise exception 'invalid_status';end if;
 if exists(select 1 from account_roles where user_id=p_user and role='owner') then raise exception 'owner_protected';end if;
 update profiles set status=p_status where id=p_user;
 insert into audit_events(actor,action,target,detail) values(auth.uid(),'status_changed',p_user,jsonb_build_object('status',p_status));
end $$;
-- No direct user writes to profiles, roles, orders, entitlements, audit or progress documents.
alter table profiles enable row level security;
alter table account_roles enable row level security;
alter table audit_events enable row level security;
alter table consent_events enable row level security;
alter table progress_documents enable row level security;
alter table progress_mutations enable row level security;
alter table campaigns enable row level security;
alter table orders enable row level security;
alter table entitlements enable row level security;
alter table commissions enable row level security;
alter table privacy_requests enable row level security;
revoke all on profiles,account_roles,audit_events,consent_events,progress_documents,progress_mutations,campaigns,orders,entitlements,commissions,privacy_requests from public,anon,authenticated;
grant select on profiles,account_roles,audit_events,consent_events,progress_documents,campaigns,entitlements,commissions,privacy_requests to authenticated;
grant select(id,campaign_id,amount_cents,currency,status,created_at) on orders to authenticated;
grant insert(name,code,commercial_id,active),update(name,active) on campaigns to authenticated;
grant insert(user_id,kind) on privacy_requests to authenticated;
create policy profile_read on profiles for select to authenticated using(id=auth.uid() or public.staff_role() in ('owner','admin'));
create policy role_read on account_roles for select to authenticated using(user_id=auth.uid() or public.staff_role() in ('owner','admin'));
create policy own_progress on progress_documents for select to authenticated using(user_id=auth.uid() and public.account_active());
create policy own_entitlement on entitlements for select to authenticated using(user_id=auth.uid() and public.account_active());
create policy own_consent on consent_events for select to authenticated using(user_id=auth.uid());
create policy audit_read on audit_events for select to authenticated using(public.staff_role()='owner');
create policy campaign_read on campaigns for select to authenticated using(public.staff_role() in ('owner','admin','finance') or (public.staff_role()='commercial' and commercial_id=auth.uid()));
create policy campaign_insert on campaigns for insert to authenticated with check(public.staff_role() in ('owner','admin') and exists(select 1 from account_roles where user_id=commercial_id and role='commercial'));
create policy campaign_update on campaigns for update to authenticated using(public.staff_role() in ('owner','admin')) with check(public.staff_role() in ('owner','admin'));
create policy order_read on orders for select to authenticated using(public.staff_role() in ('owner','finance') or (public.staff_role()='commercial' and exists(select 1 from campaigns c where c.id=campaign_id and c.commercial_id=auth.uid())));
create policy commission_read on commissions for select to authenticated using(public.staff_role() in ('owner','finance') or (public.staff_role()='commercial' and commercial_id=auth.uid()));
create policy privacy_read on privacy_requests for select to authenticated using(user_id=auth.uid() or public.staff_role() in ('owner','admin'));
create policy privacy_insert on privacy_requests for insert to authenticated with check(user_id=auth.uid() and public.account_active());
revoke execute on function public.new_account() from public,anon,authenticated;
revoke execute on function public.update_my_profile(text,text,boolean,text),public.save_progress(text,jsonb,bigint,uuid),public.manage_role(uuid,text),public.manage_status(uuid,text) from public,anon;
grant execute on function public.update_my_profile(text,text,boolean,text),public.save_progress(text,jsonb,bigint,uuid),public.manage_role(uuid,text),public.manage_status(uuid,text) to authenticated;


-- 002_management.sql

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


-- 003_audit_campaigns.sql

create function public.audit_campaign_change() returns trigger language plpgsql security definer set search_path=public,pg_temp as $$
begin
 insert into audit_events(actor,action,target,detail) values(auth.uid(),case when TG_OP='INSERT' then 'campaign_created' else 'campaign_updated' end,new.commercial_id,jsonb_build_object('campaign',new.id,'name',new.name,'code',new.code,'active',new.active));
 return new;
end $$;
create trigger medaxis_campaign_audit after insert or update on public.campaigns for each row execute function public.audit_campaign_change();
revoke execute on function public.audit_campaign_change() from public,anon,authenticated;
create function public.protect_paid_entitlement() returns trigger language plpgsql set search_path=public,pg_temp as $$
begin
 if old.source<>'manual_pilot' and new.source='manual_pilot' then raise exception 'paid_access_protected';end if;
 return new;
end $$;
create trigger medaxis_protect_paid_access before update on public.entitlements for each row execute function public.protect_paid_entitlement();
revoke execute on function public.protect_paid_entitlement() from public,anon,authenticated;


-- 004_roles_and_teams.sql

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


-- 005_managed_accounts.sql

create table public.account_invitations (
 id uuid primary key default gen_random_uuid(),email text not null unique,
 first_name text not null,last_name text not null,phone text,
 role text not null check(role in ('owner','admin','commercial','student')),
 account_status text not null check(account_status in ('active','suspended')),
 admin_id uuid references public.profiles(id),commercial_id uuid references public.profiles(id),
 created_by uuid not null references public.profiles(id),created_at timestamptz not null default now(),
 expires_at timestamptz not null default now()+interval '7 days',consumed_by uuid references public.profiles(id)
);
alter table public.account_invitations enable row level security;
revoke all on public.account_invitations from public,anon,authenticated;
grant select on public.account_invitations to authenticated;
create policy invitation_read on public.account_invitations for select to authenticated using(public.staff_role()='owner');

create function public.owner_prepare_account(p_email text,p_first text,p_last text,p_phone text,p_role text,p_status text,p_admin uuid,p_commercial uuid) returns uuid
language plpgsql security definer set search_path=public,pg_temp as $$
declare invitation uuid;
begin
 if public.staff_role()<>'owner' then raise exception 'role_denied' using errcode='42501';end if;
 perform pg_advisory_xact_lock(728001);
 if p_email is null or length(p_email)>254 or p_email<>lower(trim(p_email)) or p_email !~ '^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$'
 or p_first is null or p_last is null or length(trim(p_first)) not between 1 and 80 or length(trim(p_last)) not between 1 and 80
 or p_role is null or p_role not in ('owner','admin','commercial','student') or p_status is null or p_status not in ('active','suspended')
 or (p_phone is not null and p_phone !~ '^\+[1-9][0-9]{7,14}$') then raise exception 'invalid_account';end if;
 if exists(select 1 from profiles where lower(email)=p_email) then raise exception 'account_exists' using errcode='23505';end if;
 if (p_admin is not null and p_role<>'commercial') or (p_commercial is not null and p_role<>'student') then raise exception 'invalid_assignment';end if;
 if p_admin is not null and not exists(select 1 from profiles p join account_roles r on r.user_id=p.id where p.id=p_admin and r.role='admin' and p.status='active') then raise exception 'invalid_admin';end if;
 if p_commercial is not null and not exists(select 1 from profiles p join account_roles r on r.user_id=p.id where p.id=p_commercial and r.role='commercial' and p.status='active') then raise exception 'invalid_commercial';end if;
 insert into account_invitations(email,first_name,last_name,phone,role,account_status,admin_id,commercial_id,created_by)
 values(p_email,trim(p_first),trim(p_last),p_phone,p_role,p_status,p_admin,p_commercial,auth.uid())
 on conflict(email) do update set first_name=excluded.first_name,last_name=excluded.last_name,phone=excluded.phone,role=excluded.role,account_status=excluded.account_status,admin_id=excluded.admin_id,commercial_id=excluded.commercial_id,created_by=excluded.created_by,created_at=now(),expires_at=now()+interval '7 days'
 where account_invitations.consumed_by is null returning id into invitation;
 if invitation is null then raise exception 'account_exists' using errcode='23505';end if;
 insert into audit_events(actor,action,detail) values(auth.uid(),'account_invitation_prepared',jsonb_build_object('invitation',invitation,'role',p_role));return invitation;
end $$;

create or replace function public.new_account() returns trigger language plpgsql security definer set search_path=public,pg_temp as $$
declare invitation account_invitations;
begin
 perform pg_advisory_xact_lock(728001);
 select * into invitation from account_invitations where email=lower(coalesce(new.email,'')) and consumed_by is null and expires_at>now() for update;
 if found then
  if not exists(select 1 from profiles p join account_roles r on r.user_id=p.id where p.id=invitation.created_by and p.status='active' and r.role='owner') then raise exception 'invitation_revoked';end if;
  if invitation.admin_id is not null and not exists(select 1 from profiles p join account_roles r on r.user_id=p.id where p.id=invitation.admin_id and p.status='active' and r.role='admin') then raise exception 'invalid_admin';end if;
  if invitation.commercial_id is not null and not exists(select 1 from profiles p join account_roles r on r.user_id=p.id where p.id=invitation.commercial_id and p.status='active' and r.role='commercial') then raise exception 'invalid_commercial';end if;
  insert into profiles(id,email,display_name,first_name,last_name,phone,status) values(new.id,coalesce(new.email,''),trim(invitation.first_name||' '||invitation.last_name),invitation.first_name,invitation.last_name,invitation.phone,invitation.account_status);
  insert into account_roles(user_id,role) values(new.id,invitation.role);
  if invitation.admin_id is not null then insert into commercial_admin_assignments(commercial_id,admin_id) values(new.id,invitation.admin_id);end if;
  if invitation.commercial_id is not null then insert into student_commercial_assignments(student_id,commercial_id) values(new.id,invitation.commercial_id);end if;
  update account_invitations set consumed_by=new.id where id=invitation.id;
  insert into audit_events(actor,action,target,detail) values(invitation.created_by,'account_created',new.id,jsonb_build_object('role',invitation.role,'confirmation_required',true));
 else
  insert into profiles(id,email,display_name,first_name,last_name) values(new.id,coalesce(new.email,''),left(coalesce(new.raw_user_meta_data->>'display_name',''),80),left(coalesce(new.raw_user_meta_data->>'first_name',''),80),left(coalesce(new.raw_user_meta_data->>'last_name',''),80));
  insert into account_roles(user_id,role) values(new.id,'student');
 end if;
 return new;
end $$;
drop policy audit_read on audit_events;
create policy audit_read on audit_events for select to authenticated using(public.staff_role()='owner' and action in ('account_updated','account_deleted','role_changed','status_changed','account_assignment','account_created','account_invitation_prepared'));
revoke execute on function public.owner_prepare_account(text,text,text,text,text,text,uuid,uuid) from public,anon;
grant execute on function public.owner_prepare_account(text,text,text,text,text,text,uuid,uuid) to authenticated;
create index medaxis_admin_commercials on commercial_admin_assignments(admin_id);
create index medaxis_commercial_students on student_commercial_assignments(commercial_id);
create function public.deployment_version() returns text language sql immutable as $$select '31.0.0'::text$$;
revoke execute on function public.deployment_version() from public;
grant execute on function public.deployment_version() to anon,authenticated;

commit;
select public.deployment_version() as medaxis_version, 'Installation terminee'::text as resultat;
