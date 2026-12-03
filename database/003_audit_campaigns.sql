begin;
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
commit;
