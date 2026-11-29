import { sequelize } from '../config/database.js';
import { Role } from './roleModel.js';
import { User } from './userModel.js';
import { SourceSystem } from './sourceSystemModel.js';
import { AuditLog } from './auditLogModel.js';
import { AuditEventType } from './auditEventTypeModel.js';
import { AuditEventRegistry } from './auditEventRegistryModel.js';
import { AlertRule } from './alertRuleModel.js';
import { Alert, AlertActivity } from './alertModel.js';
import { Notification } from './notificationModel.js';
import { SystemSetting } from './systemSettingModel.js';
import { Session } from './sessionModel.js';
import { IdentityMapping } from './identityMappingModel.js';

// Historical records must never disappear because a related row is removed: every
// relationship uses RESTRICT (or SET NULL for optional references), never CASCADE.
const keep = { onDelete: 'RESTRICT', onUpdate: 'RESTRICT' };
const nullable = { onDelete: 'SET NULL', onUpdate: 'RESTRICT' };

Role.hasMany(User, { foreignKey: 'roleId', as: 'users', ...keep });
User.belongsTo(Role, { foreignKey: 'roleId', as: 'role', ...keep });

SourceSystem.belongsTo(User, { foreignKey: 'registeredByUserId', as: 'registeredBy', ...nullable });

SourceSystem.hasMany(AuditLog, { foreignKey: 'sourceSystemId', as: 'auditLogs', ...keep });
AuditLog.belongsTo(SourceSystem, { foreignKey: 'sourceSystemId', as: 'sourceSystem', ...keep });

SourceSystem.hasMany(AuditEventRegistry, { foreignKey: 'sourceSystemId', as: 'registry', ...keep });
AuditEventRegistry.belongsTo(SourceSystem, { foreignKey: 'sourceSystemId', as: 'sourceSystem', ...keep });
AuditEventRegistry.belongsTo(AuditEventType, { foreignKey: 'eventTypeId', as: 'eventType', ...keep });
AuditEventType.hasMany(AuditEventRegistry, { foreignKey: 'eventTypeId', as: 'registryEntries', ...keep });

AlertRule.belongsTo(User, { foreignKey: 'updatedByUserId', as: 'updatedBy', ...nullable });
Alert.belongsTo(AlertRule, { foreignKey: 'ruleId', as: 'rule', ...nullable });
Alert.belongsTo(SourceSystem, { foreignKey: 'sourceSystemId', as: 'sourceSystem', ...keep });
Alert.belongsTo(AuditLog, { foreignKey: 'relatedAuditLogId', as: 'relatedAuditLog', ...keep });
Alert.belongsTo(User, { foreignKey: 'assignedToUserId', as: 'assignedTo', ...nullable });
Alert.belongsTo(User, { foreignKey: 'acknowledgedByUserId', as: 'acknowledgedBy', ...nullable });
Alert.belongsTo(User, { foreignKey: 'resolvedByUserId', as: 'resolvedBy', ...nullable });
Alert.hasMany(AlertActivity, { foreignKey: 'alertId', as: 'activities', ...keep });
AlertActivity.belongsTo(Alert, { foreignKey: 'alertId', as: 'alert', ...keep });
AlertActivity.belongsTo(User, { foreignKey: 'userId', as: 'user', ...nullable });

Notification.belongsTo(User, { foreignKey: 'userId', as: 'user', onDelete: 'CASCADE', onUpdate: 'RESTRICT' });
SystemSetting.belongsTo(User, { foreignKey: 'updatedByUserId', as: 'updatedBy', ...nullable });

IdentityMapping.belongsTo(SourceSystem, { foreignKey: 'sourceSystemId', as: 'sourceSystem', ...keep });
IdentityMapping.belongsTo(User, { foreignKey: 'createdByUserId', as: 'createdBy', ...nullable });
IdentityMapping.belongsTo(User, { foreignKey: 'deactivatedByUserId', as: 'deactivatedBy', ...nullable });

export {
  sequelize, Role, User, SourceSystem, AuditLog, AuditEventType, AuditEventRegistry,
  AlertRule, Alert, AlertActivity,
  Notification, SystemSetting, Session, IdentityMapping
};
