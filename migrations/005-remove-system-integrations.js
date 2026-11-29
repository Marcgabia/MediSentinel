// Removes the System Integrations feature: the signed ingestion API, integration credentials,
// API/integration logs, connection health, and the related permissions, settings and alert rule.
// Safe to re-run.
//
// audit_logs is NOT touched: events already received from source systems stay in the
// append-only audit trail, and source_systems is kept because those records reference it.

const tableExists = async (sequelize, table) => {
  const [[{ n }]] = await sequelize.query(
    'SELECT COUNT(*) AS n FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?',
    { replacements: [table] }
  );
  return Number(n) > 0;
};

const REMOVED_PERMISSIONS = ['integrations.view', 'integrations.manage', 'credentials.manage'];
const REMOVED_SETTINGS = [
  'integration.staleAfterMinutes', 'integration.degradedErrorRate', 'integration.timestampToleranceSeconds',
  'integration.maxBatchSize', 'integration.maxEventAgeDays', 'integration.connectionTestTimeoutMs',
  'qa.maxDeliveryDelaySeconds', 'qa.invalidRateWarningPercent'
];

const REMOVED_QA_CHECKS = [
  'EV_SUBMISSIONS', 'EV_AUTHENTICATION', 'EV_UNKNOWN_CALLERS', 'EC_INVALID_ONLY',
  'IQ_AVAILABILITY', 'IQ_DELIVERY_DELAY', 'IQ_API_RESPONSES', 'IQ_DUPLICATES'
];

export const up = async ({ sequelize }) => {
  // 1. Integration logs first (they reference credentials), then credentials.
  for (const table of ['integration_logs', 'integration_credentials']) {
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

  // 3. The machine-only role, unless an account still uses it.
  await sequelize.query(
    "DELETE FROM roles WHERE code = 'INTEGRATION_SERVICE' AND NOT EXISTS (SELECT 1 FROM users WHERE users.roleId = roles.id)"
  );

  // 4. Settings and the API authentication alert rule (alerts keep their history; ruleId becomes NULL).
  await sequelize.query('DELETE FROM system_settings WHERE `key` IN (?)', { replacements: [REMOVED_SETTINGS] });
  await sequelize.query("DELETE FROM audit_alert_rules WHERE code = 'API_AUTH_FAILURE'");

  // 5. QA checks that relied on API traffic no longer run, so their findings can never be
  //    re-verified. Close them with an explanatory note (findings are kept, not deleted).
  //    Skipped on databases created after Quality Assurance was removed (migration 006).
  if (await tableExists(sequelize, 'qa_findings')) await sequelize.query(
    `UPDATE qa_findings SET status = 'VERIFIED', verifiedAt = NOW(), verificationNote = 'Check removed together with System Integrations.'
     WHERE checkCode IN (?) AND status <> 'VERIFIED'`,
    { replacements: [REMOVED_QA_CHECKS] }
  );
};
