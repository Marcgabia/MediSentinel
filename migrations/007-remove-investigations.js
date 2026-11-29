// Removes the Investigations feature (cases, case notes and case ↔ audit record links) so
// MediSentinel stays focused on the audit trail of its connected systems. Safe to re-run.
//
// audit_logs is NOT touched: past CASE_* events remain in the append-only trail. Their event
// types are deactivated, not deleted, so those records still resolve to a name. Alerts keep
// their full activity history.

const tableExists = async (sequelize, table) => {
  const [[{ n }]] = await sequelize.query(
    'SELECT COUNT(*) AS n FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?',
    { replacements: [table] }
  );
  return Number(n) > 0;
};

const columnExists = async (sequelize, table, column) => {
  const [[{ n }]] = await sequelize.query(
    'SELECT COUNT(*) AS n FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?',
    { replacements: [table, column] }
  );
  return Number(n) > 0;
};

const REMOVED_PERMISSIONS = ['investigations.view', 'investigations.viewAll', 'investigations.manage'];
const RETIRED_EVENT_TYPES = ['CASE_CREATED', 'CASE_UPDATED', 'CASE_ASSIGNED', 'CASE_STATUS_CHANGED'];

export const up = async ({ sequelize }) => {
  // 1. Case tables. Links and notes reference cases, so cases go last.
  for (const table of ['investigation_case_events', 'investigation_notes', 'investigation_cases']) {
    if (await tableExists(sequelize, table)) await sequelize.query(`DROP TABLE \`${table}\``);
  }

  // 2. Permissions no longer exist.
  const [roles] = await sequelize.query('SELECT id, permissions FROM roles');
  for (const role of roles) {
    const list = typeof role.permissions === 'string' ? JSON.parse(role.permissions) : (role.permissions || []);
    const kept = list.filter((p) => !REMOVED_PERMISSIONS.includes(p));
    if (kept.length !== list.length) {
      await sequelize.query('UPDATE roles SET permissions = ? WHERE id = ?', { replacements: [JSON.stringify(kept), role.id] });
    }
  }

  // 3. The built-in Investigator role now only reviews alerts (code kept for existing accounts).
  await sequelize.query(
    "UPDATE roles SET name = 'Alert Reviewer', description = 'Reviews the audit trail and handles suspicious activity alerts.' WHERE code = 'INVESTIGATOR' AND name = 'Investigator'"
  );

  // 4. Notifications that pointed at cases.
  await sequelize.query("DELETE FROM notifications WHERE type = 'INVESTIGATION_ASSIGNMENT' OR link LIKE '/investigations%'");
  if (await columnExists(sequelize, 'notifications', 'relatedCaseId')) {
    await sequelize.query('ALTER TABLE notifications DROP COLUMN relatedCaseId');
  }

  // 5. Case event types stop being offered, but stay for the history already recorded.
  await sequelize.query('UPDATE audit_event_types SET isActive = 0 WHERE code IN (?)', { replacements: [RETIRED_EVENT_TYPES] });
};
