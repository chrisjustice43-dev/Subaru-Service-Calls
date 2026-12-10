begin;

alter table public.sc_customers
  add column former_owner_vin text;

create table service_private.sc_former_vehicle_owners (
  dealership_id uuid not null references public.sc_dealerships(id),
  customer_name text not null,
  vin text not null,
  primary key (dealership_id, customer_name, vin)
);

alter table service_private.sc_former_vehicle_owners enable row level security;
revoke all on service_private.sc_former_vehicle_owners from public, anon, authenticated;

create function service_private.ownership_name(value text)
returns text language sql immutable strict set search_path = '' as $$
  select lower(regexp_replace(btrim(value), '[[:space:]]+', ' ', 'g'));
$$;

create function public.sc_set_former_vehicle_owner(customer uuid, former_owner boolean)
returns void language plpgsql security definer set search_path = '' as $$
declare
  record_customer public.sc_customers;
  store_role text;
  name_key text;
  vehicle_vin text;
begin
  perform pg_advisory_xact_lock(193810,782);
  select * into record_customer from public.sc_customers where id = customer for update;
  store_role := service_private.store_role(record_customer.dealership_id);

  if auth.uid() is null or record_customer.id is null or store_role is null
     or (store_role <> 'manager' and record_customer.assigned_email is distinct from service_private.staff_email()) then
    raise exception 'You do not have access to this customer.';
  end if;

  name_key := service_private.ownership_name(record_customer.name);
  vehicle_vin := upper(btrim(record_customer.vin));
  if coalesce(vehicle_vin, '') = '' or former_owner is null then
    raise exception 'A VIN and ownership status are required.';
  end if;

  if former_owner then
    insert into service_private.sc_former_vehicle_owners values (record_customer.dealership_id, name_key, vehicle_vin)
    on conflict do nothing;
  else
    delete from service_private.sc_former_vehicle_owners f
    where f.dealership_id = record_customer.dealership_id and f.customer_name = name_key and f.vin = vehicle_vin;
  end if;

  update public.sc_customers c
  set former_owner_vin = case when former_owner then vehicle_vin end
  where c.dealership_id = record_customer.dealership_id
    and service_private.ownership_name(c.name) = name_key and upper(btrim(c.vin)) = vehicle_vin;
end;
$$;

-- Preserve the public RPC used by existing clients and delegate the import itself.
alter function public.sc_import_dealership_list(uuid,text,text,jsonb,boolean)
  rename to import_dealership_list_before_ownership;
alter function public.import_dealership_list_before_ownership(uuid,text,text,jsonb,boolean)
  set schema service_private;
revoke all on function service_private.import_dealership_list_before_ownership(uuid,text,text,jsonb,boolean)
  from public, anon, authenticated;

create function public.sc_import_dealership_list(dealership uuid, list_name text, owner_email text, records jsonb, update_existing boolean default false)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  eligible jsonb;
  excluded_count integer;
  result jsonb;
begin
  if auth.uid() is null or service_private.store_role(dealership) is distinct from 'manager' then
    raise exception 'Only managers can import lists.';
  end if;
  if records is null or jsonb_typeof(records) is distinct from 'array' then
    raise exception 'Import 1–5000 rows.';
  end if;
  if jsonb_array_length(records) not between 1 and 5000 then
    raise exception 'Import 1–5000 rows.';
  end if;

  perform pg_advisory_xact_lock(193810,782);
  select coalesce(jsonb_agg(r.item order by r.position), '[]'::jsonb) into eligible
  from jsonb_array_elements(records) with ordinality as r(item, position)
  where not exists (
    select 1 from service_private.sc_former_vehicle_owners f
    where f.dealership_id = dealership
      and f.customer_name = service_private.ownership_name(r.item->>'name')
      and f.vin = upper(btrim(r.item->>'vin'))
  );
  excluded_count := jsonb_array_length(records) - jsonb_array_length(eligible);

  if jsonb_array_length(eligible) = 0 then
    return jsonb_build_object('added',0,'updated',0,'existing_unchanged',0,'ambiguous_skipped',0,'ownership_skipped',excluded_count);
  end if;

  result := service_private.import_dealership_list_before_ownership(dealership, list_name, owner_email, eligible, update_existing);
  return result || jsonb_build_object('ownership_skipped', excluded_count);
end;
$$;

revoke all on function public.sc_set_former_vehicle_owner(uuid,boolean),
  public.sc_import_dealership_list(uuid,text,text,jsonb,boolean) from public, anon;
grant execute on function public.sc_set_former_vehicle_owner(uuid,boolean),
  public.sc_import_dealership_list(uuid,text,text,jsonb,boolean) to authenticated;

commit;
