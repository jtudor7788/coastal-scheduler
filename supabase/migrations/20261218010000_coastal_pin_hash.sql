-- Store cleaner PINs as salted hashes. Existing plaintext `pin` values stay until
-- the cleaner next signs in or Nicole resets the PIN (the API upgrades them then).
alter table coastal.cleaners add column if not exists pin_hash text;
alter table coastal.cleaners alter column pin drop not null;
