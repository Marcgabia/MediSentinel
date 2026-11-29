import app from '../../index.js';
import { AuditLog, Alert, Notification, sequelize } from '../../models/index.js';
import { dashboardSummary, dashboardCharts } from '../../services/dashboardService.js';
import { searchAuditLogs } from '../../services/auditService.js';
import { connectedSystemsActivity } from '../../services/userActivityService.js';
import { verifyChain } from '../../services/auditIntegrityService.js';
import { REPORTS, generateReport } from '../../services/reportService.js';
import { freshDatabase, closeAll, createUser, createSource, makeEvent, submitEvent, loginAgent, csrfFor } from '../helpers/testApp.js';

let pos;
let admin;
const ids = {};
const internal = (action) => AuditLog.findAll({ where: { sourceSystemCode: 'MEDISENTINEL', actionType: action }, order: [['id', 'ASC']], raw: true });
const post = async (agent, url, body, from) => {
  const csrf = await csrfFor(agent, from || url);
  return agent.post(url).type('form').set('Referer', from || url).send({ _csrf: csrf, ...body });
};

beforeAll(async () => {
  await freshDatabase();
  await createUser('INVESTIGATOR', 'inv1');
  pos = await createSource('WF_POS', 'Workflow POS');
  const update = await submitEvent(makeEvent('WF_POS', {
    action: 'TRANSACTION_UPDATED', sourceModule: 'Sales Management', entity: { type: 'SalesTransaction', id: 'SALE-00025' },
    changes: { before: { transactionStatus: 'Pending', paymentStatus: 'Unpaid' }, after: { transactionStatus: 'Completed', paymentStatus: 'Paid' } }
  }), pos);
  ids.update = update.body.auditId;
  for (let i = 0; i < 5; i += 1) {
    await submitEvent(makeEvent('WF_POS', { action: 'LOGIN_FAILED', outcome: 'FAILURE', sourceModule: 'Authentication', entity: undefined, changes: undefined, actor: { userId: 'USR-009', username: 'mallory', role: 'Cashier' }, description: 'Bad password' }), pos);
  }
  admin = await loginAgent(app, 'admin', 'AdminPass123');
});
afterAll(closeAll);

describe('Dashboard & audit trail', () => {
  test('dashboard statistics come from the database', async () => {
    const s = await dashboardSummary();
    expect(s.totalEvents).toBe(await AuditLog.count());
    expect(s.todayEvents).toBeGreaterThanOrEqual(6);
    expect(s.failedToday).toBeGreaterThanOrEqual(5);
    expect(s.activeUsers).toBe(2);
    expect(s.reportingSystems).toBe(1);
    expect(s.registeredSystems).toBe(1);
    expect(s.lastEvent.sourceSystemName).toBe(pos.source.name);
    const charts = await dashboardCharts();
    expect(charts.daily.values.reduce((a, b) => a + b, 0)).toBeGreaterThanOrEqual(6);
    expect(charts.outcomes.values[1]).toBeGreaterThanOrEqual(5);
    const page = await admin.get('/dashboard');
    expect(page.status).toBe(200);
    expect(page.text).toContain('Systems active (24h)');
    expect(page.text).toMatch(/1<span[^>]*> \/ 1<\/span>/);
  });

  test('search and filters', async () => {
    const byUser = await searchAuditLogs({ username: 'mallory' }, { limit: 50, offset: 0 });
    expect(byUser.count).toBe(5);
    const byEntity = await searchAuditLogs({ entityId: 'SALE-00025', actionType: 'TRANSACTION_UPDATED' }, { limit: 50, offset: 0 });
    expect(byEntity.count).toBe(1);
    const failed = await searchAuditLogs({ outcome: 'FAILURE', sourceSystemId: String(pos.source.id) }, { limit: 50, offset: 0 });
    expect(failed.count).toBe(5);
    const oldest = await searchAuditLogs({ sort: 'oldest', sourceSystemId: String(pos.source.id) }, { limit: 1, offset: 0 });
    expect(oldest.rows[0].id).toBe(ids.update);
    const page = await admin.get('/audit?q=mallory');
    expect(page.text).toContain('mallory');
  });

  test('detail view shows before/after comparison and verified integrity', async () => {
    const page = await admin.get(`/audit/${ids.update}`);
    expect(page.status).toBe(200);
    expect(page.text).toContain('Transaction Status');
    expect(page.text).toContain('Completed');
    expect(page.text).toContain('data-diff-row="CHANGED"');
    expect(page.text).toContain('Verified');
  });

  test('CSV export of audit records is itself audited', async () => {
    const res = await admin.get('/audit/export?username=mallory');
    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toContain('text/csv');
    expect(res.text.split('\r\n').length).toBe(6);
    expect((await internal('REPORT_EXPORTED')).length).toBe(1);
  });
});

describe('Suspicious activity & alert management', () => {
  test('rule evaluation raised one de-duplicated alert', async () => {
    const alerts = await Alert.findAll({ where: { alertType: 'FAILED_LOGIN_BURST', actorUsername: 'mallory' } });
    expect(alerts).toHaveLength(1);
    expect(alerts[0].relatedEventIds).toHaveLength(5);
    ids.alert = alerts[0].id;
    expect(await Notification.count({ where: { relatedAlertId: ids.alert } })).toBeGreaterThan(0);
  });

  test('acknowledge → assign → note → resolve, each recorded in the audit trail', async () => {
    const [inv] = await sequelize.query("SELECT id FROM users WHERE username = 'inv1'", { type: sequelize.QueryTypes.SELECT });
    expect((await post(admin, `/alerts/${ids.alert}/action`, { action: 'acknowledge' }, `/alerts/${ids.alert}`)).status).toBe(302);
    await post(admin, `/alerts/${ids.alert}/action`, { action: 'assign', assigneeId: inv.id }, `/alerts/${ids.alert}`);
    await post(admin, `/alerts/${ids.alert}/action`, { action: 'note', note: 'Reviewed CCTV' }, `/alerts/${ids.alert}`);
    await post(admin, `/alerts/${ids.alert}/action`, { action: 'resolve', note: 'User forgot password' }, `/alerts/${ids.alert}`);
    const alert = await Alert.findByPk(ids.alert);
    expect(alert.status).toBe('RESOLVED');
    expect(alert.assignedToUserId).toBe(inv.id);
    expect((await internal('ALERT_UPDATED')).length).toBe(4);
    const page = await admin.get(`/alerts/${ids.alert}`);
    expect(page.text).toContain('Reviewed CCTV');
    expect(await Notification.count({ where: { userId: inv.id, relatedAlertId: ids.alert } })).toBeGreaterThan(0);
  });
});

describe('User activity of connected systems', () => {
  test('users are listed per connected system with their activity', async () => {
    const systems = await connectedSystemsActivity();
    const card = systems.find((s) => s.id === pos.source.id);
    expect(card).toMatchObject({ feed: 'REPORTING' });
    expect(card.users24h).toBeGreaterThan(0);
    expect(card.events24h).toBeGreaterThan(0);

    const page = await admin.get('/user-activity');
    expect(page.status).toBe(200);
    expect(page.text).toContain(pos.source.name);
    const filtered = await admin.get(`/user-activity?sourceSystemId=${pos.source.id}`);
    expect(filtered.text).toContain(`Users of ${pos.source.name}`);
  });

  test('a user profile shows identity, trail and sign-ins as reported by the system', async () => {
    const [actor] = await sequelize.query('SELECT COALESCE(actorUserId, actorUsername) AS k FROM audit_logs WHERE sourceSystemId = ? LIMIT 1', { replacements: [pos.source.id], type: sequelize.QueryTypes.SELECT });
    const res = await admin.get(`/user-activity/profile?sourceSystemId=${pos.source.id}&user=${encodeURIComponent(actor.k)}`);
    expect(res.status).toBe(200);
    expect(res.text).toContain('Activity trail');
    expect(res.text).toContain('Identity');
  });

  test('Investigations no longer exist', async () => {
    for (const url of ['/investigations', '/investigations/new']) {
      expect((await admin.get(url)).status).toBe(404);
    }
  });
});

describe('Reports', () => {
  test.each(Object.keys(REPORTS))('%s renders and is audited', async (code) => {
    const res = await admin.get(`/reports/${code}`);
    expect(res.status).toBe(200);
    expect(res.text).toContain(REPORTS[code].name);
  });

  test('report generation and CSV exports are recorded', async () => {
    const generated = await internal('REPORT_GENERATED');
    expect(generated.length).toBe(Object.keys(REPORTS).length);
    const csv = await admin.get(`/reports/USER_ACTIVITY/export?sourceSystemId=${pos.source.id}`);
    expect(csv.status).toBe(200);
    expect(csv.text).toContain('mallory');
    const exported = await internal('REPORT_EXPORTED');
    expect(exported.at(-1).entityId).toBe('USER_ACTIVITY');
  });
});

describe('Audit integrity verification', () => {
  const integrityReport = async () => {
    const report = await generateReport('INTEGRITY_VERIFICATION');
    return Object.fromEntries(report.rows.map((r) => [r.check, r]));
  };

  test('an untouched trail passes every check', async () => {
    const rows = await integrityReport();
    expect(rows['Integrity signature validity'].result).toBe('PASS');
    expect(rows['Hash-chain continuity'].result).toBe('PASS');
    expect(rows['Append-only database protection'].result).toBe('PASS');
    expect(rows['Duplicate event identifiers'].result).toBe('PASS');
  });

  test('detects modified, deleted and corrupted records even when the database protection is bypassed', async () => {
    await sequelize.query('DROP TRIGGER trg_audit_logs_no_update');
    await sequelize.query('DROP TRIGGER trg_audit_logs_no_delete');
    const [victim, , toDelete] = await AuditLog.findAll({ where: { sourceSystemId: pos.source.id }, order: [['id', 'ASC']], limit: 3, raw: true });
    await sequelize.query('UPDATE audit_logs SET newValues = JSON_OBJECT("paymentStatus", "Refunded") WHERE id = ?', { replacements: [victim.id] });
    await sequelize.query('DELETE FROM audit_logs WHERE id = ?', { replacements: [toDelete.id] });

    const chain = await verifyChain();
    expect(chain.issueCounts.SIGNATURE_MISMATCH).toBe(1);
    expect(chain.issueCounts.CHAIN_BROKEN).toBe(1);

    const rows = await integrityReport();
    expect(rows['Integrity signature validity']).toMatchObject({ result: 'FAIL', failed: 1 });
    expect(rows['Integrity signature validity'].detail).toContain(`#${victim.id}`);
    expect(rows['Hash-chain continuity']).toMatchObject({ result: 'FAIL', failed: 1 });
    expect(rows['Append-only database protection']).toMatchObject({ result: 'FAIL', failed: 2 });
    const page = await admin.get('/reports/INTEGRITY_VERIFICATION');
    expect(page.status).toBe(200);
    expect(page.text).toContain('Hash-chain continuity');

    const detail = await admin.get(`/audit/${victim.id}`);
    expect(detail.text).toContain('SIGNATURE_MISMATCH');

    // Restore protection for the remaining tests
    await sequelize.query("CREATE TRIGGER trg_audit_logs_no_update BEFORE UPDATE ON audit_logs FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit_logs is append-only: UPDATE is not permitted'");
    await sequelize.query("CREATE TRIGGER trg_audit_logs_no_delete BEFORE DELETE ON audit_logs FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'audit_logs is append-only: DELETE is not permitted'");
  });

  test('restored protection passes again, but tampered records stay flagged', async () => {
    const rows = await integrityReport();
    expect(rows['Append-only database protection'].result).toBe('PASS');
    expect(rows['Integrity signature validity'].result).toBe('FAIL');
  });

  test('Quality Assurance pages no longer exist', async () => {
    for (const url of ['/qa', '/qa/runs', '/qa/findings']) {
      expect((await admin.get(url)).status).toBe(404);
    }
  });
});

describe('Notification center', () => {
  test('notifications can be read, unread and bulk-marked', async () => {
    const [n] = await sequelize.query("SELECT n.id FROM notifications n JOIN users u ON u.id = n.userId WHERE u.username = 'admin' ORDER BY n.id LIMIT 1", { type: sequelize.QueryTypes.SELECT });
    const open = await admin.get(`/notifications/${n.id}/open`);
    expect(open.status).toBe(302);
    expect((await Notification.findByPk(n.id)).isRead).toBe(true);
    await post(admin, `/notifications/${n.id}/read`, { state: 'unread' }, '/notifications');
    expect((await Notification.findByPk(n.id)).isRead).toBe(false);
    await post(admin, '/notifications/read-all', {}, '/notifications');
    const feed = await admin.get('/notifications/feed.json').set('Accept', 'application/json');
    expect(feed.body.unread).toBe(0);
  });
});
