// Removes the Quality Assurance feature (verification runs, check results, QA findings and the
// QA scheduler) so MediSentinel stays a pure audit trail for the systems it is connected to
// (POS, Inventory, Kiosk). Safe to re-run.
//
// audit_logs is NOT touched: past QA_VERIFICATION_RUN / QA_FINDING_UPDATED events remain in the
// append-only trail. Their event types are deactivated, not deleted, so those records still
// resolve to a name. Tamper checks of the trail live on in the Audit Integrity Verification
// report, which verifies the hash chain directly.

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

const REMOVED_PERMISSIONS = ['qa.view', 'qa.run', 'qa.manage'];
const REMOVED_SETTINGS = ['qa.scheduleIntervalMinutes', 'qa.lookbackDays'];
const RETIRED_EVENT_TYPES = ['QA_VERIFICATION_RUN', 'QA_FINDING_UPDATED'];

export const up = async ({ sequelize }) => {
  // 1. QA tables. Findings and results reference runs, so runs go last.
  for (const table of ['qa_findings', 'qa_verification_results', 'qa_verification_runs']) {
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

  // 3. Scheduler settings.
  await sequelize.query('DELETE FROM system_settings WHERE `key` IN (?)', { replacements: [REMOVED_SETTINGS] });

  // 4. Notifications that pointed at QA pages. QA-finding notices go; integrity notices are kept
  //    and now open the integrity report.
  await sequelize.query("DELETE FROM notifications WHERE type = 'UNRESOLVED_QA_FINDING'");
  await sequelize.query("UPDATE notifications SET link = '/reports/INTEGRITY_VERIFICATION' WHERE link LIKE '/qa%'");
  if (await columnExists(sequelize, 'notifications', 'relatedFindingId')) {
    await sequelize.query('ALTER TABLE notifications DROP COLUMN relatedFindingId');
  }

  // 5. QA event types stop being offered, but stay for the history already recorded.
  await sequelize.query('UPDATE audit_event_types SET isActive = 0 WHERE code IN (?)', { replacements: [RETIRED_EVENT_TYPES] });
};
