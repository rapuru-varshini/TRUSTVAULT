-- TrustVault private Supabase Storage bucket configuration.
-- Non-destructive and idempotent: creates or hardens the private
-- `trustvault-documents` bucket without adding permissive RLS policies.
-- All browser/anon/authenticated direct client reads and writes remain
-- blocked by Supabase Storage RLS; only the backend service-role client
-- accesses this bucket after Firebase Auth + Firestore authorization.

insert into storage.buckets (
  id,
  name,
  public,
  file_size_limit,
  allowed_mime_types
)
values (
  'trustvault-documents',
  'trustvault-documents',
  false,
  26214400, -- 25 MB (25 * 1024 * 1024 bytes)
  array[
    'application/pdf',
    'text/plain',
    'text/csv',
    'application/json',
    'application/msword',
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'application/vnd.ms-excel',
    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    'image/png',
    'image/jpeg',
    'image/webp'
  ]
)
on conflict (id) do update
set
  public = false,
  file_size_limit = excluded.file_size_limit,
  allowed_mime_types = excluded.allowed_mime_types;
