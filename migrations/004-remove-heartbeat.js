// Removes the heartbeat feature (POST /api/v1/heartbeat). Connection health is now based only on
// real audit events received from each system. Safe to re-run.
//
// 1. Deletes HEARTBEAT rows from integration_logs (keep-alive pings, not audit evidence; the
//    append-only protection applies to audit_logs only, which is untouched).
// 2. Removes HEARTBEAT from the integration_logs.outcome ENUM.
// 3. Drops source_systems.lastHeartbeatAt and source_systems.lastHeartbeatPayload.
// integration_logs.outcome values without HEARTBEAT (the table itself is dropped by migration 005).
const INTEGRATION_LOG_OUTCOMES = [
  'ACCEPTED', 'DUPLICATE', 'CONFLICT', 'REJECTED_VALIDATION', 'REJECTED_AUTH',
  'REJECTED_FORBIDDEN', 'RATE_LIMITED', 'ERROR', 'CONNECTION_TEST_OK', 'CONNECTION_TEST_FAILED'
];

const columnExists = async (sequelize, table, column) => {
  const [rows] = await sequelize.query(
    'SELECT COUNT(*) AS n FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_NAME = ?',
    { replacements: [table, column] }
  );
  return Number(rows[0].n) > 0;
};

export const up = async ({ sequelize }) => {
  // Fresh installs no longer create integration_logs (see migration 005).
  const [[{ n }]] = await sequelize.query("SELECT COUNT(*) AS n FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'integration_logs'");
  if (Number(n) > 0) {
    await sequelize.query("DELETE FROM integration_logs WHERE outcome = 'HEARTBEAT'");
    const enumList = INTEGRATION_LOG_OUTCOMES.map((o) => `'${o}'`).join(',');
    await sequelize.query(`ALTER TABLE integration_logs MODIFY outcome ENUM(${enumList}) NOT NULL`);
  }

  for (const column of ['lastHeartbeatAt', 'lastHeartbeatPayload']) {
    if (await columnExists(sequelize, 'source_systems', column)) {
      await sequelize.query(`ALTER TABLE source_systems DROP COLUMN \`${column}\``);
    }
  }
};
