// Registers the pharmacy systems MediSentinel will audit: POS, Inventory and Kiosk.
// They are added as PENDING (not connected). A system becomes ACTIVE by itself when its first
// audit event is received.
//
//   npm run systems:register
//
// Safe to repeat: existing systems are left unchanged, missing ones are added.
import { sequelize, SourceSystem, User, Role, AuditEventType, AuditEventRegistry } from '../models/index.js';
import { runMigrations } from '../utils/migrator.js';
import { seedReferenceData, applyPosRegistryTemplate } from '../utils/seedReferenceData.js';
import { recordInternalEvent } from '../services/auditService.js';
import { sessionIdentity } from '../middleware/auth.js';

const SYSTEMS = [
  {
    systemCode: 'PHARMACORE_POS',
    name: 'PharmaCore POS',
    description: 'Pharmacy point-of-sale system. Submits customer, store configuration, branch, product, transaction, void authorization, report and price-check events.',
    registry: 'POS_TEMPLATE'
  },
  {
    systemCode: 'PHARMA_INVENTORY',
    name: 'Pharmacy Inventory Management System',
    description: 'Inventory and stock management system. Submits stock movements, adjustments and authentication events.',
    registry: [
      ['LOGIN_SUCCESS', 'Authentication'], ['LOGOUT', 'Authentication'], ['INVENTORY_UPDATED', 'Inventory'],
      ['STOCK_IN', 'Stock'], ['STOCK_OUT', 'Stock'], ['INVENTORY_ADJUSTMENT', 'Stock'], ['REPORT_EXPORTED', 'Reports']
    ]
  },
  {
    systemCode: 'PHARMA_KIOSK',
    name: 'Pharmacy Kiosk',
    description: 'Self-service kiosk. Will submit kiosk orders, payments, prescription requests, staff overrides and device events once its audit events are defined.',
    // Kiosk event types are not defined yet; expected events are registered once they are.
    registry: []
  }
];

const run = async () => {
  await runMigrations({ log: () => {} });
  await seedReferenceData({ log: () => {} });

  const admin = await User.findOne({ include: [{ model: Role, as: 'role', where: { code: 'SYSTEM_ADMIN' } }], order: [['id', 'ASC']] });
  if (!admin) throw new Error('No administrator account found. Run npm run migrate first.');
  const adminIdentity = sessionIdentity(admin);
  const types = new Map((await AuditEventType.findAll({ raw: true })).map((t) => [t.code, t]));

  for (const def of SYSTEMS) {
    if (await SourceSystem.findOne({ where: { systemCode: def.systemCode } })) {
      console.log(`  = ${def.name} (already registered)`);
      continue;
    }
    await sequelize.transaction(async (transaction) => {
      const source = await SourceSystem.create({
        systemCode: def.systemCode, name: def.name, description: def.description,
        environment: 'PRODUCTION', status: 'PENDING', registeredByUserId: admin.id, registeredAt: new Date()
      }, { transaction });
      if (def.registry === 'POS_TEMPLATE') {
        await applyPosRegistryTemplate(source.id, admin.id, transaction);
      } else {
        for (const [code, module] of def.registry) {
          await AuditEventRegistry.create({ sourceSystemId: source.id, eventTypeId: types.get(code).id, sourceModule: module, isRequired: true, createdByUserId: admin.id }, { transaction });
        }
      }
      await recordInternalEvent({
        user: adminIdentity, action: 'SOURCE_SYSTEM_REGISTERED', module: 'Source Systems',
        entity: { type: 'SourceSystem', id: def.systemCode },
        description: `Registered ${def.name} (${def.systemCode}) as a pending system`, transaction
      });
    });
    console.log(`  + ${def.name} (pending — not connected yet)`);
  }
};

try {
  await run();
} catch (error) {
  console.error('\n✗', error.message);
  process.exitCode = 1;
} finally {
  await sequelize.close();
}
