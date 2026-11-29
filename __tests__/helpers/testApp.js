import crypto from 'crypto';
import bcrypt from 'bcrypt';
import request from 'supertest';
import { resetTestDatabase, runMigrations } from '../../utils/migrator.js';
import { seedReferenceData } from '../../utils/seedReferenceData.js';
import { sequelize, User, Role, SourceSystem } from '../../models/index.js';
import { resetInternalSourceCache } from '../../services/auditService.js';
import { invalidateSettingsCache } from '../../services/settingsService.js';
import { invalidateEventTypeCache, ingestEvent } from '../../services/auditIngestionService.js';
import { invalidateRuleCache } from '../../services/alertService.js';
import { getSessionStore } from '../../middleware/session.js';

export const silent = { log: () => {} };

/** Fresh test database (drop → create → migrate → seed). */
export const freshDatabase = async () => {
  await resetTestDatabase();
  await runMigrations(silent);
  await seedReferenceData(silent);
  resetInternalSourceCache();
  invalidateSettingsCache();
  invalidateEventTypeCache();
  invalidateRuleCache();
};

export const closeAll = async () => {
  getSessionStore().close();
  await sequelize.close();
};

export const createUser = async (roleCode, username, password = 'Password123') => {
  const role = await Role.findOne({ where: { code: roleCode } });
  return User.create({ fullName: `${username} Test`, username, email: `${username}@test.local`, passwordHash: await bcrypt.hash(password, 4), roleId: role.id, isActive: true });
};

export const createSource = async (code = 'TEST_POS', name = 'Test POS') => {
  const source = await SourceSystem.create({ systemCode: code, name, environment: 'TEST', status: 'ACTIVE', registeredAt: new Date() });
  return { source: source.get({ plain: true }) };
};

export const makeEvent = (sourceSystem, overrides = {}) => ({
  eventId: `EVT-${crypto.randomUUID()}`,
  occurredAt: new Date().toISOString(),
  sourceSystem,
  sourceModule: 'Sales',
  actor: { userId: 'USR-001', username: 'cashier01', role: 'Cashier' },
  action: 'TRANSACTION_CREATED',
  entity: { type: 'SalesTransaction', id: 'SALE-00025' },
  description: 'Created a new sales transaction',
  changes: { before: null, after: { transactionStatus: 'Pending' } },
  outcome: 'SUCCESS',
  severity: 'INFO',
  correlationId: 'REQ-12345',
  ...overrides
});

/**
 * Record an event from a source system through the ingestion pipeline
 * (validation → idempotency → normalization → sealing → alert rules).
 * Returns { status, body } with the HTTP-style status and a receipt.
 */
export const submitEvent = async (payload, { source }) => {
  const result = await ingestEvent({ payload, sourceSystem: source, channel: 'API' });
  const eventId = payload?.eventId ?? null;
  let body;
  if (result.status === 'accepted' || result.status === 'duplicate') body = { status: result.status, eventId, auditId: result.auditLog.id };
  else if (result.status === 'conflict') body = { status: 'conflict', eventId, error: { code: 'EVENT_ID_CONFLICT', details: result.errors } };
  else body = { status: 'rejected', eventId, error: { code: 'VALIDATION_FAILED', details: result.errors } };
  return { status: result.httpStatus, body };
};

/** Log in through the real form (CSRF included) and return a supertest agent. */
export const loginAgent = async (app, username, password) => {
  const agent = request.agent(app);
  const page = await agent.get('/login');
  const csrf = page.text.match(/name="_csrf" value="([^"]+)"/)[1];
  const res = await agent.post('/login').type('form').send({ _csrf: csrf, username, password });
  agent.csrf = csrf;
  agent.loginResponse = res;
  return agent;
};

/** Fetch a fresh CSRF token for an authenticated agent. */
export const csrfFor = async (agent, path = '/settings?tab=password') => {
  const page = await agent.get(path);
  const match = page.text.match(/name="_csrf" value="([^"]+)"/);
  return match ? match[1] : agent.csrf;
};
