-- Row Level Security tests written by backend_lab.py (OWASP security skill).
-- Runs against the LOCAL Supabase database only:  supabase test db
-- Re-run after the crawl (backend_lab.py run --from tests) so tables hold lab user A's rows; on empty tables the
-- "reads no rows" checks pass trivially. A failing "anon reads no rows" on a table that is meant to be public
-- is expected: confirm it and delete that line.
begin;
create extension if not exists pgtap with schema extensions;

create schema if not exists tests;
create or replace function tests.as_user(p_email text) returns void
language plpgsql as $fn$
declare
  v_uid uuid;
begin
  select id into v_uid from auth.users where email = p_email;
  perform set_config('request.jwt.claims',
                     json_build_object('sub', v_uid, 'role', 'authenticated', 'email', p_email)::text, true);
  execute 'set local role authenticated';
end
$fn$;

select plan(__PLAN__);

__TABLE_TESTS__
select * from finish();
rollback;
