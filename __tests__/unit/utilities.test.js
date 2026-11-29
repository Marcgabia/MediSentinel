import { Op } from 'sequelize';
import { normalizeEvent, redactSensitive } from '../../utils/eventNormalizer.js';
import { diffChanges, summarizeDiff } from '../../utils/changeDiff.js';
import { toCsv, escapeCsvCell } from '../../utils/csv.js';
import { buildPagination, parsePagination } from '../../utils/pagination.js';
import { buildAuditWhere } from '../../services/auditService.js';
import { resolvePeriod } from '../../services/reportService.js';
import { DEFAULT_EVENT_TYPES } from '../../utils/auditConstants.js';
import { sequelize } from '../../models/index.js';

afterAll(() => sequelize.close());

describe('event normalisation', () => {
  const source = { id: 7, systemCode: 'PHARMACORE_POS', name: 'PharmaCore POS' };
  const type = DEFAULT_EVENT_TYPES.find((t) => t.code === 'TRANSACTION_VOIDED');
  test('snapshots identity, separates occurrence/receipt time, applies defaults and aliases', () => {
    const receivedAt = new Date('2026-11-12T10:30:05Z');
    const out = normalizeEvent({
      eventId: ' E1 ', occurredAt: '2026-11-12T18:30:00+08:00', sourceSystem: 'PHARMACORE_POS', sourceModule: 'Sales',
      actor: { userId: 42, username: 'cashier01', role: 'Cashier' }, action: 'TRANSACTION_VOIDED', entity: { type: 'Sale', id: 99 },
      description: ' Voided ', outcome: 'failed', context: { ipAddress: '10.0.0.1' }
    }, { sourceSystem: source, eventType: type, receivedAt, payloadHash: 'h' });
    expect(out).toMatchObject({
      eventId: 'E1', sourceSystemId: 7, sourceSystemName: 'PharmaCore POS', actorUserId: '42', actorRole: 'Cashier',
      entityId: '99', outcome: 'FAILURE', severity: 'MEDIUM', actionCategory: 'OPERATIONAL', ipAddress: '10.0.0.1', description: 'Voided'
    });
    expect(out.occurredAt.toISOString()).toBe('2026-11-12T10:30:00.000Z');
    expect(out.receivedAt).toBe(receivedAt);
  });
  test('redacts passwords, tokens and secrets from change payloads', () => {
    const { value, redacted } = redactSensitive({ username: 'a', password: 'x', nested: { apiKey: 'k', ok: 1 }, list: [{ token: 't' }] });
    expect(value).toEqual({ username: 'a', password: '[REDACTED]', nested: { apiKey: '[REDACTED]', ok: 1 }, list: [{ token: '[REDACTED]' }] });
    expect(redacted).toEqual(['password', 'nested.apiKey', 'list[0].token']);
  });
});

describe('before/after comparison', () => {
  test('highlights changed, added, removed and unchanged fields', () => {
    const rows = diffChanges(
      { transactionStatus: 'Pending', paymentStatus: 'Unpaid', cashier: 'a', meta: { till: 1 } },
      { transactionStatus: 'Completed', paymentStatus: 'Paid', cashier: 'a', receipt: 'R-1', meta: { till: 2 } }
    );
    const byField = Object.fromEntries(rows.map((r) => [r.field, r.change]));
    expect(byField).toEqual({ cashier: 'UNCHANGED', 'meta.till': 'CHANGED', paymentStatus: 'CHANGED', receipt: 'ADDED', transactionStatus: 'CHANGED' });
    expect(summarizeDiff(rows)).toEqual({ changed: 3, added: 1, removed: 0, unchanged: 1 });
    expect(rows.find((r) => r.field === 'transactionStatus').label).toBe('Transaction Status');
  });
  test('handles creation (no before) and deletion (no after)', () => {
    expect(diffChanges(null, { a: 1 })[0].change).toBe('ADDED');
    expect(diffChanges({ a: 1 }, null)[0].change).toBe('REMOVED');
  });
});

describe('CSV export', () => {
  test('escapes quotes/newlines and neutralises spreadsheet formulas', () => {
    expect(escapeCsvCell('=HYPERLINK("x")')).toBe('"\'=HYPERLINK(""x"")"');
    expect(escapeCsvCell('a\nb')).toBe('"a b"');
    const csv = toCsv([{ key: 'a', label: 'A' }], [{ a: '+1' }, { a: null }]);
    expect(csv.split('\r\n')).toEqual(['﻿"A"', '"\'+1"', '""']);
  });
});

describe('pagination', () => {
  test('parses bounds and preserves filters in links', () => {
    expect(parsePagination({ page: '-3', limit: '1000' })).toEqual({ page: 1, limit: 100, offset: 0 });
    const p = buildPagination({ page: 2, limit: 10, total: 45, query: { q: 'abc', page: 2 }, basePath: '/audit' });
    expect(p).toMatchObject({ totalPages: 5, from: 11, to: 20, hasPrev: true, hasNext: true });
    expect(p.nextUrl).toBe('/audit?q=abc&page=3');
  });
});

describe('report filtering', () => {
  test('builds WHERE clauses from search filters', () => {
    const where = buildAuditWhere({ username: 'cash', eventId: 'E1', entityId: 'SALE-1', sourceSystemId: '3', actionType: 'UPDATE', severity: 'HIGH', outcome: 'FAILURE', actorRole: 'Cashier', from: '2026-11-01', to: '2026-11-02' });
    expect(where.actorUsername).toEqual({ [Op.like]: '%cash%' });
    expect(where).toMatchObject({ eventId: 'E1', entityId: 'SALE-1', sourceSystemId: 3, actionType: 'UPDATE', severity: 'HIGH', outcome: 'FAILURE', actorRole: 'Cashier' });
    expect(where.occurredAt[Op.gte].getHours()).toBe(0);
    expect(where.occurredAt[Op.lte].getMinutes()).toBe(59);
  });
  test('ignores invalid enum values', () => {
    expect(buildAuditWhere({ severity: 'EXTREME', outcome: 'MAYBE' })).toEqual({});
  });
  test('resolves default report periods', () => {
    const daily = resolvePeriod('DAILY_ACTIVITY', {});
    expect(daily.fromStr).toBe(daily.toStr);
    const weekly = resolvePeriod('WEEKLY_ACTIVITY', { to: '2026-11-12' });
    expect(weekly.fromStr).toBe('2026-11-06');
    const monthly = resolvePeriod('MONTHLY_ACTIVITY', { to: '2026-11-12' });
    expect(monthly.fromStr).toBe('2026-11-01');
    const swapped = resolvePeriod('USER_ACTIVITY', { from: '2026-11-12', to: '2026-11-01' });
    expect(swapped.from <= swapped.to).toBe(true);
  });
});
