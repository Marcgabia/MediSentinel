import app from '../../index.js';
import { AuditLog, AuditEventType, User, Role, AlertRule, SystemSetting } from '../../models/index.js';
import { freshDatabase, closeAll, loginAgent, csrfFor, createSource, makeEvent, submitEvent } from '../helpers/testApp.js';
import { invalidateSettingsCache } from '../../services/settingsService.js';

let admin;
const internal = (action) => AuditLog.findAll({ where: { sourceSystemCode: 'MEDISENTINEL', actionType: action }, order: [['id', 'ASC']], raw: true });
const post = async (agent, url, body, from) => {
  const csrf = await csrfFor(agent, from || url);
  return agent.post(url).type('form').set('Referer', from || url).send({ _csrf: csrf, ...body });
};

beforeAll(async () => {
  await freshDatabase();
  admin = await loginAgent(app, 'admin', 'AdminPass123');
});
afterAll(closeAll);

describe('Internal user & permission management', () => {
  test('create, modify, change role, deactivate, reset password — each audited', async () => {
    const auditor = await Role.findOne({ where: { code: 'AUDITOR' } });
    const investigator = await Role.findOne({ where: { code: 'INVESTIGATOR' } });
    await post(admin, '/users', { fullName: 'Ana Reyes', username: 'areyes', email: 'ana@test.local', roleId: auditor.id, password: 'weak' }, '/users/new');
    expect(await User.count({ where: { username: 'areyes' } })).toBe(0);
    await post(admin, '/users', { fullName: 'Ana Reyes', username: 'areyes', email: 'ana@test.local', roleId: auditor.id, password: 'StrongPass123' }, '/users/new');
    const user = await User.findOne({ where: { username: 'areyes' } });
    expect(user).not.toBeNull();

    await post(admin, `/users/${user.id}`, { fullName: 'Ana R. Reyes', email: 'ana@test.local', roleId: investigator.id }, `/users/${user.id}/edit`);
    const role = (await internal('ROLE_CHANGED')).at(-1);
    expect(role).toMatchObject({ entityId: 'areyes' });
    expect(role.previousValues).toEqual({ role: 'AUDITOR' });
    expect(role.newValues).toEqual({ role: 'INVESTIGATOR' });
    expect((await internal('ACCOUNT_MODIFIED')).at(-1).newValues.fullName).toBe('Ana R. Reyes');

    await post(admin, `/users/${user.id}/active`, { active: 'false' }, '/users');
    expect((await User.findByPk(user.id)).isActive).toBe(false);
    await post(admin, `/users/${user.id}/password`, { password: 'NewStrong456' }, `/users/${user.id}/edit`);
    expect((await internal('ACCOUNT_CREATED')).length).toBe(1);
    expect((await internal('ACCOUNT_DEACTIVATED')).length).toBe(1);
    expect((await internal('PASSWORD_CHANGED')).some((e) => e.entityId === 'areyes')).toBe(true);
  });

  test('the last administrator cannot be demoted or deactivated', async () => {
    const me = await User.findOne({ where: { username: 'admin' } });
    const viewer = await Role.findOne({ where: { code: 'VIEWER' } });
    await post(admin, `/users/${me.id}`, { fullName: me.fullName, email: me.email, roleId: viewer.id }, `/users/${me.id}/edit`);
    await post(admin, `/users/${me.id}/active`, { active: 'false' }, '/users');
    const reloaded = await User.findByPk(me.id, { include: [{ model: Role, as: 'role' }] });
    expect(reloaded.role.code).toBe('SYSTEM_ADMIN');
    expect(reloaded.isActive).toBe(true);
  });

  test('role permissions can be edited (audited) except for the administrator role', async () => {
    const viewer = await Role.findOne({ where: { code: 'VIEWER' } });
    await post(admin, `/users/roles/${viewer.id}`, { permissions: ['dashboard.view', 'audit.view', 'notifications.view', 'reports.view'] }, '/users/roles');
    expect((await Role.findByPk(viewer.id)).permissions).toContain('reports.view');
    const event = (await internal('PERMISSION_CHANGED')).at(-1);
    expect(event.newValues.permissions).toContain('reports.view');
    const adminRole = await Role.findOne({ where: { code: 'SYSTEM_ADMIN' } });
    await post(admin, `/users/roles/${adminRole.id}`, { permissions: ['dashboard.view'] }, '/users/roles');
    expect((await Role.findByPk(adminRole.id)).permissions.length).toBeGreaterThan(10);
  });
});

describe('Settings, rules and event types', () => {
  test('system settings are validated and changes audited', async () => {
    await post(admin, '/settings/system', { 'reports.maxExportRows': '45000', 'pos.observationWindowMinutes': '40' }, '/settings?tab=system');
    invalidateSettingsCache();
    expect((await SystemSetting.findByPk('reports.maxExportRows')).value).toBe(45000);
    const event = (await internal('SETTINGS_MODIFIED')).at(-1);
    expect(event.previousValues['reports.maxExportRows']).toBe(50000);
    expect(event.newValues['reports.maxExportRows']).toBe(45000);
    await post(admin, '/settings/system', { 'pos.observationWindowMinutes': '-5' }, '/settings?tab=system');
    expect((await SystemSetting.findByPk('pos.observationWindowMinutes')).value).toBe(40);
  });

  test('alert rules can be tuned and disabled (audited)', async () => {
    const rule = await AlertRule.findOne({ where: { code: 'FREQUENT_VOIDS' } });
    await post(admin, `/alerts/rules/${rule.id}`, { threshold: '7', windowMinutes: '120', severity: 'CRITICAL' }, '/alerts/rules');
    const updated = await AlertRule.findByPk(rule.id);
    expect(updated).toMatchObject({ threshold: 7, windowMinutes: 120, severity: 'CRITICAL', isEnabled: false });
    expect((await internal('ALERT_RULE_CHANGED')).at(-1).newValues.threshold).toBe(7);
  });

  test('custom event types can be registered and then submitted by sources', async () => {
    await post(admin, '/settings/event-types', { code: 'prescription_verified', name: 'Prescription Verified', category: 'OPERATIONAL', requiresEntity: 'on' }, '/settings?tab=events');
    expect(await AuditEventType.findOne({ where: { code: 'PRESCRIPTION_VERIFIED' } })).not.toBeNull();
    const src = await createSource('RX_SYS', 'Prescription System');
    await new Promise((r) => setTimeout(r, 50));
    const { invalidateEventTypeCache } = await import('../../services/auditIngestionService.js');
    invalidateEventTypeCache();
    const res = await submitEvent(makeEvent('RX_SYS', { action: 'PRESCRIPTION_VERIFIED', changes: undefined }), src);
    expect(res.status).toBe(201);
  });

  test('users can change their own password (audited)', async () => {
    const csrf = await csrfFor(admin, '/settings?tab=password');
    await admin.post('/settings/password').type('form').send({ _csrf: csrf, currentPassword: 'AdminPass123', newPassword: 'EvenBetter789', confirmPassword: 'EvenBetter789' });
    const relogin = await loginAgent(app, 'admin', 'EvenBetter789');
    expect(relogin.loginResponse.headers.location).toBe('/dashboard');
    expect((await internal('PASSWORD_CHANGED')).some((e) => e.actorUsername === 'admin' && e.outcome === 'SUCCESS')).toBe(true);
  });
});
