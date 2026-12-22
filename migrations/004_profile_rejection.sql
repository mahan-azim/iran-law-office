ALTER TABLE users ADD COLUMN profile_name text CHECK (profile_name IS NULL OR length(profile_name)<=150);
ALTER TABLE users ADD COLUMN profile_picture text CHECK (profile_picture IS NULL OR length(profile_picture)<=1024);
ALTER TABLE users ADD COLUMN profile_updated_at timestamptz;
ALTER TABLE users ADD COLUMN rejection_count integer NOT NULL DEFAULT 0 CHECK(rejection_count BETWEEN 0 AND 5);
ALTER TABLE users ADD COLUMN rejection_until timestamptz;
ALTER TABLE users DROP CONSTRAINT users_status_check;
ALTER TABLE users ADD CONSTRAINT users_status_check CHECK (status IN ('unrequested','pending','approved','active','suspended','rejected'));
