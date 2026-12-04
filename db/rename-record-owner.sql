BEGIN;
DO $migration$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = 'public' AND table_name = 'records' AND column_name = 'owner_id'
    ) THEN
        ALTER TABLE public.records RENAME COLUMN owner_id TO customer_id;
    ELSIF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = 'public' AND table_name = 'records' AND column_name = 'customer_id'
    ) THEN
        RAISE EXCEPTION 'Expected the SecureFin records table. Apply db/schema.sql first for a new database.';
    END IF;
END;
$migration$;
COMMIT;
