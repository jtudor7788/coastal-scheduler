-- Website quote requests from coastalcleaningpsl.com (quote form -> /api/quote -> edge function coastal-quote).
-- Private coastal schema: not exposed via REST. Only the edge functions (direct DB connection) read/write.
-- Idempotent so this stays in sync with production, where the table may already exist.
create table if not exists coastal.website_quotes (
  id bigint generated always as identity primary key,
  created_at timestamptz not null default now(),
  property_type text not null check (char_length(property_type) between 1 and 40),
  sqft text check (sqft is null or char_length(sqft) <= 40),
  frequency text check (frequency is null or char_length(frequency) <= 40),
  timing text check (timing is null or char_length(timing) <= 40),
  name text not null check (char_length(name) between 1 and 120),
  company text check (company is null or char_length(company) <= 160),
  phone text not null check (char_length(phone) between 7 and 40),
  email text not null check (char_length(email) between 3 and 200),
  city text not null check (char_length(city) between 1 and 80),
  notes text check (notes is null or char_length(notes) <= 2000),
  source text not null default 'website',
  status text not null default 'new' check (status in ('new','contacted','quoted','won','lost','spam')),
  ip_hash text,
  user_agent text check (user_agent is null or char_length(user_agent) <= 300),
  handled_at timestamptz,
  admin_note text
);
create index if not exists website_quotes_created_idx on coastal.website_quotes (created_at desc);
create index if not exists website_quotes_status_idx on coastal.website_quotes (status, created_at desc);
create index if not exists website_quotes_ip_idx on coastal.website_quotes (ip_hash, created_at desc);
alter table coastal.website_quotes enable row level security;
revoke all on coastal.website_quotes from anon, authenticated;
