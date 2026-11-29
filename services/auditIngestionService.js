import { UniqueConstraintError } from 'sequelize';
import { sequelize, AuditLog, AuditEventType, SourceSystem } from '../models/index.js';
import { validateEvent } from '../utils/eventValidator.js';
import { normalizeEvent } from '../utils/eventNormalizer.js';
import { computePayloadHash } from '../utils/integrityHelper.js';
import { appendAuditRecord } from './auditIntegrityService.js';
import { evaluateEvent } from './alertService.js';
import { notifyPermission } from './notificationService.js';

let eventTypeCache = null;
let eventTypeCacheAt = 0;
// Validation limits for event timestamps.
const MAX_FUTURE_SKEW_SECONDS = 300;
const MAX_EVENT_AGE_DAYS = 30;

export const invalidateEventTypeCache = () => { eventTypeCache = null; };

export const loadEventTypes = async () => {
  if (eventTypeCache && Date.now() - eventTypeCacheAt < 30000) return eventTypeCache;
  const rows = await AuditEventType.findAll({ where: { isActive: true }, raw: true });
  eventTypeCache = new Map(rows.map((r) => [r.code, r]));
  eventTypeCacheAt = Date.now();
  return eventTypeCache;
};

const touchSource = async (sourceSystem, receivedAt) => {
  const update = { lastEventReceivedAt: receivedAt, lastSuccessfulConnectionAt: receivedAt };
  if (sourceSystem.status === 'PENDING') update.status = 'ACTIVE';
  await SourceSystem.update(update, { where: { id: sourceSystem.id } });
};

const afterAccepted = async (auditLog) => {
  await evaluateEvent(auditLog);
  if (auditLog.severity === 'CRITICAL' && auditLog.sourceSystemCode !== 'MEDISENTINEL') {
    await notifyPermission('audit.view', {
      type: 'CRITICAL_AUDIT_ALERT',
      severity: 'CRITICAL',
      title: `Critical event from ${auditLog.sourceSystemName}`,
      message: `${auditLog.actionType} · ${auditLog.description}`.slice(0, 1000),
      link: `/audit/${auditLog.id}`,
      relatedAuditLogId: auditLog.id
    }).catch(() => {});
  }
};

/**
 * Validate, de-duplicate, seal and store one event.
 *
 * @returns {Promise<{ status: 'accepted'|'duplicate'|'conflict'|'rejected', httpStatus: number,
 *                     auditLog?: object, errors?: object[] }>}
 */
export const ingestEvent = async ({
  payload, sourceSystem, channel = 'INTERNAL', transaction: outerTransaction = null,
  receivedAt: receivedAtOverride = null // used only by the sample-data seeder to replay history
}) => {
  const receivedAt = receivedAtOverride || new Date();
  const eventTypes = await loadEventTypes();

  // 1. Validation ------------------------------------------------------------
  const validation = validateEvent(payload, {
    eventTypes,
    sourceSystemCode: sourceSystem.systemCode,
    now: receivedAt,
    maxFutureSkewSeconds: MAX_FUTURE_SKEW_SECONDS,
    maxEventAgeDays: MAX_EVENT_AGE_DAYS
  });
  if (!validation.valid) {
    return { status: 'rejected', httpStatus: 422, errors: validation.errors };
  }

  const payloadHash = computePayloadHash(payload);

  // 2. Idempotency -----------------------------------------------------------
  const checkExisting = async (transaction) => {
    const existing = await AuditLog.findOne({
      where: { sourceSystemId: sourceSystem.id, eventId: payload.eventId },
      attributes: ['id', 'payloadHash', 'receivedAt'],
      transaction
    });
    if (!existing) return null;
    if (existing.payloadHash === payloadHash) {
      return { status: 'duplicate', httpStatus: 200, auditLog: existing.get({ plain: true }) };
    }
    return {
      status: 'conflict', httpStatus: 409, auditLog: existing.get({ plain: true }),
      errors: [{ field: 'eventId', code: 'EVENT_ID_CONFLICT', message: 'eventId was already used for a different event payload.' }]
    };
  };

  const finishExisting = async (result) => {
    if (result.status === 'duplicate' && !sourceSystem.isInternal) await touchSource(sourceSystem, receivedAt);
    return result;
  };

  // 3. Seal & store ------------------------------------------------------------
  const store = async (transaction) => {
    const existing = await checkExisting(transaction);
    if (existing) return existing;
    const attributes = normalizeEvent(payload, { sourceSystem, eventType: validation.eventType, receivedAt, channel, payloadHash });
    const auditLog = await appendAuditRecord(attributes, transaction);
    return { status: 'accepted', httpStatus: 201, auditLog };
  };

  let result;
  try {
    result = outerTransaction ? await store(outerTransaction) : await sequelize.transaction(store);
  } catch (error) {
    if (error instanceof UniqueConstraintError) {
      const existing = await checkExisting(null);
      if (existing) return finishExisting(existing);
    }
    throw error;
  }

  if (result.status !== 'accepted') return finishExisting(result);

  const auditLog = result.auditLog;
  if (!sourceSystem.isInternal) await touchSource(sourceSystem, receivedAt);

  // Alert evaluation reads committed data, so it runs after the surrounding transaction commits.
  const plain = auditLog.get({ plain: true });
  if (outerTransaction) outerTransaction.afterCommit(() => afterAccepted(plain).catch(() => {}));
  else await afterAccepted(plain);

  return { status: 'accepted', httpStatus: 201, auditLog: plain };
};
