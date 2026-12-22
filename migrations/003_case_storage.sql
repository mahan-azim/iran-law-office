ALTER TABLE case_files DROP CONSTRAINT case_files_state_check;
ALTER TABLE case_files ADD CONSTRAINT case_files_state_check CHECK (state IN ('reserved','stored','failed','deleted','canceling'));
CREATE TABLE case_file_chunks (
 file_id uuid NOT NULL REFERENCES case_files(id) ON DELETE CASCADE,
 chunk_index integer NOT NULL CHECK (chunk_index>=0 AND chunk_index<250),
 object_key text NOT NULL UNIQUE,
 plain_size integer NOT NULL CHECK(plain_size>0 AND plain_size<=8388608),
 plain_hash bytea NOT NULL CHECK(octet_length(plain_hash)=32),
 created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(file_id,chunk_index)
);
CREATE INDEX files_case_state ON case_files(case_id,state);

