-- Cover previously unindexed foreign keys in the coastal schema.
create index if not exists cleans_cleaner_id_idx on coastal.cleans (cleaner_id);
create index if not exists cleans_property_id_idx on coastal.cleans (property_id);
create index if not exists clean_media_uploaded_by_idx on coastal.clean_media (uploaded_by);
create index if not exists recurring_rules_property_id_idx on coastal.recurring_rules (property_id);
create index if not exists supply_requests_clean_id_idx on coastal.supply_requests (clean_id);
create index if not exists supply_requests_cleaner_id_idx on coastal.supply_requests (cleaner_id);
