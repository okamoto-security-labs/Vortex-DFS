// Existing Runtime D1 binding. Approvals originate in the trusted operator
// channel; MCP has no operation that inserts or changes an approval.
export function dispatchWithOutbox(db, now = () => Math.floor(Date.now() / 1000)) {
  return async (actor, { request_id, commit, approval_id }) => {
    const stamp = now();
    const result = await db.prepare(`
      INSERT INTO control_plane_dispatch (request_id, approval_id, actor, commit_sha, expires)
      SELECT ?, id, actor, commit_sha, expires
      FROM control_plane_approval
      WHERE id = ? AND actor = ? AND commit_sha = ? AND expires > ?
      ON CONFLICT DO NOTHING RETURNING request_id
    `).bind(request_id, approval_id, actor.subject, commit, stamp).first();
    if (result) return { mission_id: result.request_id, status: "queued" };
    const existing = await db.prepare(`
      SELECT request_id FROM control_plane_dispatch
      WHERE request_id = ? AND approval_id = ? AND actor = ? AND commit_sha = ? AND expires > ?
    `).bind(request_id, approval_id, actor.subject, commit, stamp).first();
    if (existing) return { mission_id: existing.request_id, status: "duplicate" };
    throw new Error("approval denied");
  };
}
