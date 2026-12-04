-- Additive. No production migration is run by the Control Plane.
CREATE TABLE IF NOT EXISTS control_plane_approval (
    id TEXT PRIMARY KEY NOT NULL,
    actor TEXT NOT NULL,
    commit_sha TEXT NOT NULL,
    expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS control_plane_dispatch (
    request_id TEXT PRIMARY KEY NOT NULL,
    approval_id TEXT UNIQUE NOT NULL REFERENCES control_plane_approval(id),
    actor TEXT NOT NULL,
    commit_sha TEXT NOT NULL,
    expires INTEGER NOT NULL
);
