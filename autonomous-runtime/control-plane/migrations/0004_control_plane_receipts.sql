CREATE TABLE IF NOT EXISTS control_plane_receipt (
    request_id TEXT PRIMARY KEY NOT NULL REFERENCES control_plane_dispatch(request_id),
    status TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
