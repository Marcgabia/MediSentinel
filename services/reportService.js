import { Op } from 'sequelize';
import {
  sequelize, AuditLog, Alert, SourceSystem, User
} from '../models/index.js';
import { buildAuditWhere } from './auditService.js';
import { verifyChain, findDuplicateEventIds, appendOnlyTriggersPresent } from './auditIntegrityService.js';
import { localDate, ymd } from '../utils/sqlDates.js';

/**
 * Report definitions. Every report is computed from stored records; nothing is estimated.
 * Columns never include credentials, secrets, password hashes, session data or raw change payloads.
 */

const startOfDay = (d) => { const x = new Date(d); x.setHours(0, 0, 0, 0); return x; };

export const REPORTS = {
  DAILY_ACTIVITY: { name: 'Daily Audit Activity Report', description: 'Every audit event recorded on the selected day.', defaultDays: 0 },
  WEEKLY_ACTIVITY: { name: 'Weekly Audit Activity Report', description: 'Day-by-day activity totals for a seven-day period.', defaultDays: 6 },
  MONTHLY_ACTIVITY: { name: 'Monthly Audit Activity Report', description: 'Day-by-day activity totals for the month.', defaultDays: 'month' },
  SOURCE_SYSTEM_ACTIVITY: { name: 'Source System Activity Report', description: 'Activity volume and outcomes per connected system.', defaultDays: 29 },
  USER_ACTIVITY: { name: 'User Activity Report', description: 'Activity totals per user per source system.', defaultDays: 29 },
  AUTHENTICATION_ACTIVITY: { name: 'Authentication Activity Report', description: 'Logins, failed logins, logouts and password events.', defaultDays: 6 },
  FAILED_ACTIVITY: { name: 'Failed Activity Report', description: 'Events with FAILURE or DENIED outcomes.', defaultDays: 6 },
  SUSPICIOUS_ACTIVITY: { name: 'Suspicious Activity Report', description: 'Alerts raised by detection rules.', defaultDays: 29 },
  ADMINISTRATIVE_ACTIVITY: { name: 'Administrative Activity Report', description: 'Role, permission, account, settings and report events.', defaultDays: 29 },
  INTEGRITY_VERIFICATION: { name: 'Audit Integrity Verification Report', description: 'Live tamper check of the whole audit trail: signatures, hash chain, duplicates and append-only protection.', defaultDays: 0 }
};

export const resolvePeriod = (code, q = {}) => {
  const def = REPORTS[code];
  const today = new Date();
  let from = q.from ? new Date(`${q.from}T00:00:00`) : null;
  let to = q.to ? new Date(`${q.to}T23:59:59.999`) : null;
  if (from && Number.isNaN(from.getTime())) from = null;
  if (to && Number.isNaN(to.getTime())) to = null;
  if (!to) { to = new Date(today); to.setHours(23, 59, 59, 999); }
  if (!from) {
    if (def.defaultDays === 'month') from = new Date(to.getFullYear(), to.getMonth(), 1);
    else { from = startOfDay(to); from.setDate(from.getDate() - def.defaultDays); }
  }
  if (from > to) [from, to] = [startOfDay(to), new Date(from.getTime() + 86399999)];
  return { from, to, fromStr: ymd(from), toStr: ymd(to) };
};

const eventWhere = (q, period, extra = {}) => {
  const where = buildAuditWhere({ username: q.username, sourceSystemId: q.sourceSystemId, actionType: q.actionType, severity: q.severity });
  where.occurredAt = { [Op.between]: [period.from, period.to] };
  return { ...where, ...extra };
};

const EVENT_COLUMNS = [
  { key: 'occurredAt', label: 'Occurred At' }, { key: 'receivedAt', label: 'Received At' }, { key: 'auditId', label: 'Audit ID' },
  { key: 'eventId', label: 'Event ID' }, { key: 'sourceSystemName', label: 'Source System' }, { key: 'sourceModule', label: 'Module' },
  { key: 'actorUsername', label: 'User' }, { key: 'actorRole', label: 'Reported Role' }, { key: 'actionType', label: 'Action' },
  { key: 'entity', label: 'Affected Record' }, { key: 'description', label: 'Description' }, { key: 'outcome', label: 'Outcome' },
  { key: 'severity', label: 'Severity' }
];

const eventRows = async (where, limit) => {
  const rows = await AuditLog.findAll({
    where, order: [['occurredAt', 'DESC'], ['id', 'DESC']], limit,
    attributes: ['id', 'eventId', 'occurredAt', 'receivedAt', 'sourceSystemName', 'sourceModule', 'actorUsername', 'actorRole', 'actionType', 'entityType', 'entityId', 'description', 'outcome', 'severity'],
    raw: true
  });
  return rows.map((r) => ({ ...r, auditId: r.id, entity: r.entityType ? `${r.entityType} ${r.entityId || ''}`.trim() : '', link: `/audit/${r.id}` }));
};

const outcomeSummary = async (where) => {
  const rows = await AuditLog.findAll({ where, attributes: ['outcome', [sequelize.fn('COUNT', sequelize.col('id')), 'n']], group: ['outcome'], raw: true });
  const m = Object.fromEntries(rows.map((r) => [r.outcome, Number(r.n)]));
  const total = Object.values(m).reduce((a, b) => a + b, 0);
  const users = await AuditLog.count({ where, distinct: true, col: 'actorUsername' });
  return [
    { label: 'Total events', value: total }, { label: 'Successful', value: m.SUCCESS || 0 },
    { label: 'Failed', value: m.FAILURE || 0 }, { label: 'Denied', value: m.DENIED || 0 }, { label: 'Distinct users', value: users }
  ];
};

const dailyBreakdown = async (where, period) => {
  const rows = await AuditLog.findAll({
    where,
    attributes: [
      [localDate('occurredAt'), 'day'],
      [sequelize.fn('COUNT', sequelize.col('id')), 'total'],
      [sequelize.literal("SUM(outcome = 'SUCCESS')"), 'success'],
      [sequelize.literal("SUM(outcome = 'FAILURE')"), 'failure'],
      [sequelize.literal("SUM(outcome = 'DENIED')"), 'denied'],
      [sequelize.literal('COUNT(DISTINCT actorUsername)'), 'users']
    ],
    group: [localDate('occurredAt')], raw: true
  });
  const map = Object.fromEntries(rows.map((r) => [typeof r.day === 'string' ? r.day.slice(0, 10) : ymd(r.day), r]));
  const out = [];
  for (let d = startOfDay(period.from); d <= period.to; d.setDate(d.getDate() + 1)) {
    const key = ymd(d);
    const r = map[key];
    out.push({ day: key, total: Number(r?.total || 0), success: Number(r?.success || 0), failure: Number(r?.failure || 0), denied: Number(r?.denied || 0), users: Number(r?.users || 0) });
  }
  return out.reverse();
};

const DAILY_COLUMNS = [
  { key: 'day', label: 'Date' }, { key: 'total', label: 'Total Events' }, { key: 'success', label: 'Successful' },
  { key: 'failure', label: 'Failed' }, { key: 'denied', label: 'Denied' }, { key: 'users', label: 'Distinct Users' }
];

const builders = {
  async DAILY_ACTIVITY(q, period, limit) {
    const where = eventWhere(q, period);
    return { summary: await outcomeSummary(where), columns: EVENT_COLUMNS, rows: await eventRows(where, limit) };
  },
  async WEEKLY_ACTIVITY(q, period) {
    const where = eventWhere(q, period);
    return { summary: await outcomeSummary(where), columns: DAILY_COLUMNS, rows: await dailyBreakdown(where, period) };
  },
  async MONTHLY_ACTIVITY(q, period) {
    const where = eventWhere(q, period);
    return { summary: await outcomeSummary(where), columns: DAILY_COLUMNS, rows: await dailyBreakdown(where, period) };
  },
  async SOURCE_SYSTEM_ACTIVITY(q, period) {
    const where = eventWhere(q, period);
    const rows = await AuditLog.findAll({
      where,
      attributes: ['sourceSystemId', 'sourceSystemName',
        [sequelize.fn('COUNT', sequelize.col('id')), 'total'],
        [sequelize.literal("SUM(outcome = 'SUCCESS')"), 'success'], [sequelize.literal("SUM(outcome = 'FAILURE')"), 'failure'],
        [sequelize.literal("SUM(outcome = 'DENIED')"), 'denied'], [sequelize.literal('COUNT(DISTINCT actorUsername)'), 'users'],
        [sequelize.fn('MIN', sequelize.col('occurredAt')), 'firstEvent'], [sequelize.fn('MAX', sequelize.col('occurredAt')), 'lastEvent']],
      group: ['sourceSystemId', 'sourceSystemName'], order: [[sequelize.literal('total'), 'DESC']], raw: true
    });
    return {
      summary: [{ label: 'Source systems with activity', value: rows.length }, ...(await outcomeSummary(where)).slice(0, 1)],
      columns: [{ key: 'sourceSystemName', label: 'Source System' }, { key: 'total', label: 'Total' }, { key: 'success', label: 'Successful' }, { key: 'failure', label: 'Failed' }, { key: 'denied', label: 'Denied' }, { key: 'users', label: 'Distinct Users' }, { key: 'firstEvent', label: 'First Event' }, { key: 'lastEvent', label: 'Last Event' }],
      rows: rows.map((r) => ({ ...r, total: Number(r.total), success: Number(r.success), failure: Number(r.failure), denied: Number(r.denied), users: Number(r.users), link: `/audit?sourceSystemId=${r.sourceSystemId}&from=${period.fromStr}&to=${period.toStr}` }))
    };
  },
  async USER_ACTIVITY(q, period, limit) {
    const where = eventWhere(q, period);
    const rows = await AuditLog.findAll({
      where,
      attributes: ['sourceSystemId', 'sourceSystemName', 'actorUsername', 'actorUserId',
        [sequelize.fn('MAX', sequelize.col('actorRole')), 'role'],
        [sequelize.fn('COUNT', sequelize.col('id')), 'total'], [sequelize.literal("SUM(outcome = 'SUCCESS')"), 'success'],
        [sequelize.literal("SUM(outcome = 'FAILURE')"), 'failure'], [sequelize.literal("SUM(outcome = 'DENIED')"), 'denied'],
        [sequelize.fn('MAX', sequelize.col('occurredAt')), 'lastActivity']],
      group: ['sourceSystemId', 'sourceSystemName', 'actorUsername', 'actorUserId'], order: [[sequelize.literal('total'), 'DESC']], limit, raw: true
    });
    return {
      summary: [{ label: 'Users with activity', value: rows.length }, ...(await outcomeSummary(where)).slice(0, 4)],
      columns: [{ key: 'actorUsername', label: 'Username' }, { key: 'actorUserId', label: 'User ID' }, { key: 'role', label: 'Reported Role' }, { key: 'sourceSystemName', label: 'Source System' }, { key: 'total', label: 'Total' }, { key: 'success', label: 'Successful' }, { key: 'failure', label: 'Failed' }, { key: 'denied', label: 'Denied' }, { key: 'lastActivity', label: 'Last Activity' }],
      rows: rows.map((r) => ({ ...r, total: Number(r.total), success: Number(r.success), failure: Number(r.failure), denied: Number(r.denied), link: `/user-activity/profile?sourceSystemId=${r.sourceSystemId}&user=${encodeURIComponent(r.actorUserId || r.actorUsername || '')}` }))
    };
  },
  async AUTHENTICATION_ACTIVITY(q, period, limit) {
    const where = eventWhere(q, period, { actionCategory: 'AUTHENTICATION' });
    const counts = await AuditLog.findAll({ where, attributes: ['actionType', [sequelize.fn('COUNT', sequelize.col('id')), 'n']], group: ['actionType'], raw: true });
    const m = Object.fromEntries(counts.map((c) => [c.actionType, Number(c.n)]));
    return {
      summary: [{ label: 'Successful logins', value: m.LOGIN_SUCCESS || 0 }, { label: 'Failed logins', value: m.LOGIN_FAILED || 0 }, { label: 'Logouts', value: m.LOGOUT || 0 }, { label: 'Password changes', value: m.PASSWORD_CHANGED || 0 }, { label: 'Activations / deactivations', value: (m.ACCOUNT_ACTIVATED || 0) + (m.ACCOUNT_DEACTIVATED || 0) }],
      columns: EVENT_COLUMNS, rows: await eventRows(where, limit)
    };
  },
  async FAILED_ACTIVITY(q, period, limit) {
    const where = eventWhere(q, period, { outcome: { [Op.in]: ['FAILURE', 'DENIED'] } });
    return { summary: (await outcomeSummary(where)).filter((s) => s.label !== 'Successful'), columns: EVENT_COLUMNS, rows: await eventRows(where, limit) };
  },
  async SUSPICIOUS_ACTIVITY(q, period, limit) {
    const where = { firstDetectedAt: { [Op.between]: [period.from, period.to] } };
    if (q.sourceSystemId) where.sourceSystemId = Number(q.sourceSystemId);
    if (q.severity && ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].includes(q.severity)) where.severity = q.severity;
    if (q.username) where.actorUsername = { [Op.like]: `%${q.username}%` };
    const rows = await Alert.findAll({ where, include: [{ model: SourceSystem, as: 'sourceSystem', attributes: ['name'] }, { model: User, as: 'assignedTo', attributes: ['fullName'] }], order: [['firstDetectedAt', 'DESC']], limit });
    const plain = rows.map((a) => a.get({ plain: true }));
    const by = (k, v) => plain.filter((a) => a[k] === v).length;
    return {
      summary: [{ label: 'Alerts raised', value: plain.length }, { label: 'Critical', value: by('severity', 'CRITICAL') }, { label: 'High', value: by('severity', 'HIGH') }, { label: 'Still open', value: plain.filter((a) => ['OPEN', 'ACKNOWLEDGED', 'INVESTIGATING'].includes(a.status)).length }, { label: 'Resolved / dismissed', value: by('status', 'RESOLVED') + by('status', 'DISMISSED') }],
      columns: [{ key: 'alertCode', label: 'Alert ID' }, { key: 'firstDetectedAt', label: 'Detected' }, { key: 'alertType', label: 'Type' }, { key: 'severity', label: 'Severity' }, { key: 'source', label: 'Source System' }, { key: 'actorUsername', label: 'User' }, { key: 'occurrenceCount', label: 'Occurrences' }, { key: 'status', label: 'Status' }, { key: 'assignee', label: 'Assigned To' }, { key: 'title', label: 'Description' }],
      rows: plain.map((a) => ({ ...a, alertCode: `ALR-${String(a.id).padStart(6, '0')}`, source: a.sourceSystem?.name || '—', assignee: a.assignedTo?.fullName || '', link: `/alerts/${a.id}` }))
    };
  },
  async ADMINISTRATIVE_ACTIVITY(q, period, limit) {
    const where = eventWhere(q, period, { actionCategory: { [Op.in]: ['ADMINISTRATIVE', 'SYSTEM'] } });
    return { summary: await outcomeSummary(where), columns: EVENT_COLUMNS, rows: await eventRows(where, limit) };
  },
  // Verified live against the whole trail when the report is generated (the chain can only be
  // checked end to end, so the date filters do not narrow this report).
  async INTEGRITY_VERIFICATION() {
    const [chain, duplicates, triggers] = await Promise.all([verifyChain(), findDuplicateEventIds(), appendOnlyTriggersPresent()]);
    const failing = (codes) => chain.failures.filter((f) => f.issues.some((i) => codes.includes(i.code)));
    const sample = (list) => (list.length ? `Audit #${list.slice(0, 10).map((f) => f.auditLogId).join(', #')}${list.length > 10 ? ` and ${list.length - 10} more` : ''}` : '');
    const check = (name, codes) => {
      const items = failing(codes);
      const failed = codes.reduce((s, c) => s + (chain.issueCounts[c] || 0), 0);
      return {
        check: name, result: chain.checked ? (failed ? 'FAIL' : 'PASS') : 'NOT_TESTED', checked: chain.checked, failed,
        detail: chain.checked ? (failed ? sample(items) : `All ${chain.checked} record(s) passed.`) : 'No audit records exist yet.'
      };
    };
    const triggersMissing = (triggers.update ? 0 : 1) + (triggers.delete ? 0 : 1);
    const rows = [
      check('Integrity signature validity', ['SIGNATURE_MISMATCH']),
      check('Missing integrity information', ['MISSING_INTEGRITY']),
      check('Hash / signature format', ['INVALID_HASH_FORMAT']),
      check('Signing key availability', ['UNKNOWN_SIGNING_KEY']),
      check('Hash-chain continuity', ['CHAIN_BROKEN']),
      {
        check: 'Duplicate event identifiers', result: duplicates.length ? 'FAIL' : (chain.checked ? 'PASS' : 'NOT_TESTED'), checked: chain.checked, failed: duplicates.length,
        detail: duplicates.length ? duplicates.slice(0, 10).map((d) => `${d.eventId} ×${d.occurrences}`).join(', ') : 'Every (source, eventId) pair is unique.'
      },
      {
        check: 'Append-only database protection', result: triggersMissing ? 'FAIL' : 'PASS', checked: 2, failed: triggersMissing,
        detail: triggersMissing ? `Missing trigger(s): ${[!triggers.update && 'UPDATE', !triggers.delete && 'DELETE'].filter(Boolean).join(', ')} on audit_logs.` : 'UPDATE and DELETE triggers are installed on audit_logs.'
      }
    ];
    return {
      summary: [
        { label: 'Records verified', value: chain.checked },
        { label: 'Records failing verification', value: chain.failures.length },
        { label: 'Chain breaks', value: chain.issueCounts.CHAIN_BROKEN || 0 },
        { label: 'Duplicate event IDs', value: duplicates.length },
        { label: 'Missing protection triggers', value: triggersMissing }
      ],
      columns: [{ key: 'check', label: 'Check' }, { key: 'result', label: 'Result' }, { key: 'checked', label: 'Items Checked' }, { key: 'failed', label: 'Failed' }, { key: 'detail', label: 'Detail' }],
      rows
    };
  }
};

export const generateReport = async (code, q = {}, { limit = 500 } = {}) => {
  const def = REPORTS[code];
  if (!def) throw Object.assign(new Error('Unknown report.'), { status: 404 });
  const period = resolvePeriod(code, q);
  const built = await builders[code](q, period, limit);
  return {
    code, ...def, period, generatedAt: new Date(),
    filters: { from: period.fromStr, to: period.toStr, username: q.username || '', sourceSystemId: q.sourceSystemId || '', actionType: q.actionType || '', severity: q.severity || '' },
    ...built,
    truncated: built.rows.length >= limit
  };
};
