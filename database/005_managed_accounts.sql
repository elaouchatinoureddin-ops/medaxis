begin;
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
