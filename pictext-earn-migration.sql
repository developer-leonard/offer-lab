-- Pictext referral rewards and withdrawal requests.
-- Run this migration in Supabase SQL Editor before deploying the matching app code.

begin;

alter table public.profiles
  add column if not exists referral_code text,
  add column if not exists referred_by uuid references public.profiles(id) on delete restrict,
  add column if not exists referred_at timestamptz;

create or replace function public.generate_pictext_referral_code()
returns text
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_code text;
  v_attempt integer := 0;
begin
  perform pg_advisory_xact_lock(hashtext('pictext_referral_code_gen')::bigint);
  loop
    v_attempt := v_attempt + 1;
    if v_attempt > 1000 then
      raise exception 'Could not allocate a unique referral code. Try again.';
    end if;

    v_code := lpad((floor(random() * 100000)::integer)::text, 5, '0');
    if not exists (
      select 1 from public.profiles p where p.referral_code = v_code
    ) then
      return v_code;
    end if;
  end loop;
end;
$$;

do $$
declare
  v_profile_id uuid;
begin
  for v_profile_id in
    select id from public.profiles where referral_code is null
  loop
    update public.profiles
    set referral_code = public.generate_pictext_referral_code()
    where id = v_profile_id and referral_code is null;
  end loop;
end;
$$;

create unique index if not exists profiles_referral_code_unique
  on public.profiles (referral_code);

create index if not exists profiles_referred_by_idx
  on public.profiles (referred_by);

create table if not exists public.pictext_referral_wallet_ledger (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete restrict,
  entry_type text not null check (entry_type = 'referral_reward'),
  amount_ngn bigint not null check (amount_ngn > 0),
  referred_user_id uuid not null references public.profiles(id) on delete restrict,
  subscription_id text not null,
  created_at timestamptz not null default now()
);

create unique index if not exists pictext_referral_reward_once_per_user
  on public.pictext_referral_wallet_ledger (referred_user_id);

create unique index if not exists pictext_referral_reward_once_per_subscription
  on public.pictext_referral_wallet_ledger (subscription_id);

create index if not exists pictext_referral_wallet_user_created_idx
  on public.pictext_referral_wallet_ledger (user_id, created_at desc);

create table if not exists public.pictext_withdrawal_requests (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete restrict,
  amount_ngn bigint not null check (amount_ngn >= 500),
  bank_name text not null,
  account_name text not null,
  account_number text not null,
  status text not null default 'pending'
    check (status in ('pending', 'paid', 'rejected', 'deleted')),
  created_at timestamptz not null default now(),
  reviewed_at timestamptz,
  reviewed_by uuid references public.profiles(id) on delete set null
);

create index if not exists pictext_withdrawals_user_created_idx
  on public.pictext_withdrawal_requests (user_id, created_at desc);

create index if not exists pictext_withdrawals_status_created_idx
  on public.pictext_withdrawal_requests (status, created_at);

alter table public.pictext_referral_wallet_ledger enable row level security;
alter table public.pictext_withdrawal_requests enable row level security;

drop policy if exists pictext_wallet_select_own_or_admin
  on public.pictext_referral_wallet_ledger;
create policy pictext_wallet_select_own_or_admin
  on public.pictext_referral_wallet_ledger
  for select to authenticated
  using (
    auth.uid() = user_id
    or (auth.jwt() ->> 'email') = 'obukohwoleonard@gmail.com'
  );

drop policy if exists pictext_withdrawals_select_own_or_admin
  on public.pictext_withdrawal_requests;
create policy pictext_withdrawals_select_own_or_admin
  on public.pictext_withdrawal_requests
  for select to authenticated
  using (
    auth.uid() = user_id
    or (auth.jwt() ->> 'email') = 'obukohwoleonard@gmail.com'
  );

revoke all on public.pictext_referral_wallet_ledger from anon, authenticated;
revoke all on public.pictext_withdrawal_requests from anon, authenticated;
grant select on public.pictext_referral_wallet_ledger to authenticated;
grant select on public.pictext_withdrawal_requests to authenticated;

create or replace function public.guard_pictext_referral_profile()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
  if tg_op = 'INSERT' then
    new.referral_code := public.generate_pictext_referral_code();
    new.referred_by := null;
    new.referred_at := null;
    return new;
  end if;

  if new.referral_code is distinct from old.referral_code then
    raise exception 'Your referral code cannot be changed.';
  end if;

  if new.referred_by is distinct from old.referred_by then
    if old.referred_by is not null
       or new.referred_by is null
       or current_setting('pictext.allow_referral_attach', true) is distinct from 'yes' then
      raise exception 'A referral code can only be entered once and cannot be changed.';
    end if;
  end if;

  if new.referred_at is distinct from old.referred_at
     and current_setting('pictext.allow_referral_attach', true) is distinct from 'yes' then
    raise exception 'Referral attribution cannot be changed.';
  end if;

  if new.referred_by = new.id then
    raise exception 'You cannot use your own referral code.';
  end if;

  return new;
end;
$$;

drop trigger if exists guard_pictext_referral_profile on public.profiles;
create trigger guard_pictext_referral_profile
before insert or update of referral_code, referred_by, referred_at
on public.profiles
for each row execute function public.guard_pictext_referral_profile();

create or replace function public.apply_pictext_referral_code(p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_user_id uuid := auth.uid();
  v_referrer_id uuid;
  v_already_referred uuid;
  v_has_approved_subscription boolean;
  v_would_cycle boolean;
begin
  if v_user_id is null then
    raise exception 'Please log in before entering a referral code.';
  end if;
  if p_code is null or p_code !~ '^[0-9]{5}$' then
    raise exception 'Enter a valid 5-digit referral code.';
  end if;

  select p.referred_by
  into v_already_referred
  from public.profiles p
  where p.id = v_user_id
  for update;

  if not found then
    raise exception 'Your account profile was not found. Please sign in again.';
  end if;
  if v_already_referred is not null then
    raise exception 'A referral code has already been entered and cannot be changed.';
  end if;

  if exists (
    select 1
    from public.subscriptions s
    where s.user_id = v_user_id and s.status = 'approved'
  ) then
    raise exception 'A referral code must be entered before your first approved Premium subscription.';
  end if;

  select p.id
  into v_referrer_id
  from public.profiles p
  where p.referral_code = p_code;

  if v_referrer_id is null then
    raise exception 'That referral code was not found.';
  end if;
  if v_referrer_id = v_user_id then
    raise exception 'You cannot use your own referral code.';
  end if;

  with recursive referral_chain(user_id, referred_by) as (
    select p.id, p.referred_by
    from public.profiles p
    where p.id = v_referrer_id
    union
    select p.id, p.referred_by
    from public.profiles p
    join referral_chain c on p.id = c.referred_by
  )
  select exists (
    select 1 from referral_chain where user_id = v_user_id
  )
  into v_would_cycle;

  if v_would_cycle then
    raise exception 'This referral would create a referral loop and cannot be used.';
  end if;

  perform 1
  from public.profiles p
  where p.id = v_referrer_id
  for update;

  perform set_config('pictext.allow_referral_attach', 'yes', true);
  update public.profiles
  set referred_by = v_referrer_id,
      referred_at = now()
  where id = v_user_id and referred_by is null;

  if not found then
    raise exception 'A referral code has already been entered and cannot be changed.';
  end if;

  return jsonb_build_object('attached', true);
end;
$$;

create or replace function public.get_pictext_earn_dashboard()
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_user_id uuid := auth.uid();
  v_code text;
  v_has_referrer boolean;
  v_referrals bigint;
  v_rewards bigint;
  v_reserved bigint;
begin
  if v_user_id is null then
    raise exception 'Please log in to view your wallet.';
  end if;

  select p.referral_code, p.referred_by is not null
  into v_code, v_has_referrer
  from public.profiles p
  where p.id = v_user_id;

  if not found then
    raise exception 'Your account profile was not found. Please sign in again.';
  end if;

  select count(*)
  into v_referrals
  from public.profiles p
  where p.referred_by = v_user_id;

  select coalesce(sum(l.amount_ngn), 0)
  into v_rewards
  from public.pictext_referral_wallet_ledger l
  where l.user_id = v_user_id;

  select coalesce(sum(w.amount_ngn), 0)
  into v_reserved
  from public.pictext_withdrawal_requests w
  where w.user_id = v_user_id and w.status in ('pending', 'paid');

  return jsonb_build_object(
    'referral_code', v_code,
    'has_referrer', v_has_referrer,
    'total_referrals', v_referrals,
    'rewarded_referrals', (
      select count(*)
      from public.pictext_referral_wallet_ledger l
      where l.user_id = v_user_id
    ),
    'balance_ngn', greatest(v_rewards - v_reserved, 0)
  );
end;
$$;

create or replace function public.request_pictext_withdrawal(
  p_amount_ngn bigint,
  p_bank_name text,
  p_account_name text,
  p_account_number text
)
returns uuid
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_user_id uuid := auth.uid();
  v_rewards bigint;
  v_reserved bigint;
  v_request_id uuid;
begin
  if v_user_id is null then
    raise exception 'Please log in to request a withdrawal.';
  end if;

  perform 1 from public.profiles p where p.id = v_user_id for update;
  if not found then
    raise exception 'Your account profile was not found. Please sign in again.';
  end if;

  if p_amount_ngn is null or p_amount_ngn < 500 then
    raise exception 'The minimum withdrawal request is ₦500.';
  end if;
  if coalesce(length(trim(p_bank_name)), 0) < 2
     or coalesce(length(trim(p_account_name)), 0) < 2
     or trim(coalesce(p_account_number, '')) !~ '^[0-9]{6,20}$' then
    raise exception 'Enter a bank name, account name, and valid account number.';
  end if;

  select coalesce(sum(l.amount_ngn), 0)
  into v_rewards
  from public.pictext_referral_wallet_ledger l
  where l.user_id = v_user_id;

  select coalesce(sum(w.amount_ngn), 0)
  into v_reserved
  from public.pictext_withdrawal_requests w
  where w.user_id = v_user_id and w.status in ('pending', 'paid');

  if p_amount_ngn > v_rewards - v_reserved then
    raise exception 'The requested amount is greater than your available wallet balance.';
  end if;

  insert into public.pictext_withdrawal_requests (
    user_id, amount_ngn, bank_name, account_name, account_number
  )
  values (
    v_user_id, p_amount_ngn, trim(p_bank_name), trim(p_account_name), trim(p_account_number)
  )
  returning id into v_request_id;

  return v_request_id;
end;
$$;

create or replace function public.review_pictext_withdrawal(
  p_request_id uuid,
  p_action text
)
returns text
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_status text;
  v_new_status text;
begin
  if (auth.jwt() ->> 'email') is distinct from 'obukohwoleonard@gmail.com' then
    raise exception 'Only the Pictext administrator can review withdrawal requests.';
  end if;

  if p_action is null or p_action not in ('approve', 'reject', 'delete') then
    raise exception 'Invalid withdrawal action.';
  end if;

  select w.status
  into v_status
  from public.pictext_withdrawal_requests w
  where w.id = p_request_id
  for update;

  if not found then
    raise exception 'Withdrawal request not found.';
  end if;
  if v_status <> 'pending' then
    raise exception 'Only pending withdrawal requests can be reviewed.';
  end if;

  v_new_status := case p_action
    when 'approve' then 'paid'
    when 'reject' then 'rejected'
    else 'deleted'
  end;

  update public.pictext_withdrawal_requests
  set status = v_new_status,
      reviewed_at = now(),
      reviewed_by = auth.uid()
  where id = p_request_id;

  return v_new_status;
end;
$$;

create or replace function public.reward_pictext_referrer_on_subscription_approval()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_referrer_id uuid;
begin
  if new.status <> 'approved' or old.status = 'approved' then
    return new;
  end if;

  select p.referred_by
  into v_referrer_id
  from public.profiles p
  where p.id = new.user_id;

  if v_referrer_id is null then
    return new;
  end if;

  perform p.id
  from public.profiles p
  where p.id in (new.user_id, v_referrer_id)
  order by p.id
  for update;

  if exists (
    select 1
    from public.subscriptions s
    where s.user_id = new.user_id
      and s.status = 'approved'
      and s.id::text <> new.id::text
  ) then
    return new;
  end if;

  insert into public.pictext_referral_wallet_ledger (
    user_id, entry_type, amount_ngn, referred_user_id, subscription_id
  )
  values (
    v_referrer_id, 'referral_reward', 100, new.user_id, new.id::text
  )
  on conflict do nothing;

  return new;
end;
$$;

drop trigger if exists reward_pictext_referrer_on_subscription_approval
  on public.subscriptions;
create trigger reward_pictext_referrer_on_subscription_approval
after update of status on public.subscriptions
for each row
when (new.status = 'approved')
execute function public.reward_pictext_referrer_on_subscription_approval();

revoke all on function public.generate_pictext_referral_code() from public, anon, authenticated;
revoke all on function public.guard_pictext_referral_profile() from public, anon, authenticated;
revoke all on function public.reward_pictext_referrer_on_subscription_approval() from public, anon, authenticated;
revoke all on function public.apply_pictext_referral_code(text) from public, anon;
revoke all on function public.get_pictext_earn_dashboard() from public, anon;
revoke all on function public.request_pictext_withdrawal(bigint, text, text, text) from public, anon;
revoke all on function public.review_pictext_withdrawal(uuid, text) from public, anon;

grant execute on function public.apply_pictext_referral_code(text) to authenticated;
grant execute on function public.get_pictext_earn_dashboard() to authenticated;
grant execute on function public.request_pictext_withdrawal(bigint, text, text, text) to authenticated;
grant execute on function public.review_pictext_withdrawal(uuid, text) to authenticated;

commit;
