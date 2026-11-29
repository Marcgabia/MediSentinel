import express from 'express';
import { requireAuth } from '../middleware/auth.js';
import { requirePermission as can } from '../middleware/permissions.js';
import { noStore } from '../middleware/requestValidation.js';
import { asyncRouter } from '../middleware/errorHandler.js';
import { dashboardPage, dashboardChartData } from '../controllers/dashboardController.js';
import { auditIndex, auditDetail, auditExport } from '../controllers/auditController.js';
import { activityIndex, activityProfile } from '../controllers/userActivityController.js';
import { alertsIndex, alertDetail, alertAction, rulesPage, saveRule } from '../controllers/alertController.js';
import { reportsIndex, viewReport, exportReport } from '../controllers/reportController.js';
import { notificationsIndex, openNotification, toggleRead, readAll, notificationFeed } from '../controllers/notificationController.js';
import {
  usersIndex, newUserForm, createUserAction, editUserForm, updateUserAction, toggleActiveAction, resetPasswordAction, unlockAction, rolesPage, updateRoleAction
} from '../controllers/userController.js';
import { settingsPage, saveSettings, changeOwnPassword, createEventType, toggleEventType } from '../controllers/settingsController.js';
import {
  transactionsIndex, transactionTimeline, voidsIndex, configurationIndex, crossSystemIndex, identitiesPage, createIdentity, deactivateIdentity, pharmacyDashboard
} from '../controllers/posAuditController.js';

// Authenticated dashboard routes. Every route is guarded by an explicit permission.
const router = asyncRouter(express.Router());
router.use(requireAuth, noStore);

// Dashboard
router.get('/dashboard', can('dashboard.view'), dashboardPage);
router.get('/dashboard/charts.json', can('dashboard.view'), dashboardChartData);
router.get('/dashboard/pharmacy', can('dashboard.view'), pharmacyDashboard);

// Audit trail (read-only: there are deliberately no edit / delete routes)
router.get('/audit', can('audit.view'), auditIndex);
router.get('/audit/export', can('audit.export'), auditExport);
// Pharmacy application views (declared before /audit/:id)
router.get('/audit/transactions', can('transactions.view'), transactionsIndex);
router.get('/audit/transactions/:ref', can('transactions.view'), transactionTimeline);
router.get('/audit/voids', can('transactions.view'), voidsIndex);
router.get('/audit/configuration', can('audit.view'), configurationIndex);
router.get('/audit/cross-system', can('audit.view'), crossSystemIndex);
router.get('/audit/identities', can('users.manage'), identitiesPage);
router.post('/audit/identities', can('users.manage'), createIdentity);
router.post('/audit/identities/:id/deactivate', can('users.manage'), deactivateIdentity);
router.get('/audit/:id', can('audit.view'), auditDetail);

// User activity monitoring
router.get('/user-activity', can('activity.view'), activityIndex);
router.get('/user-activity/profile', can('activity.view'), activityProfile);

// Suspicious activity alerts
router.get('/alerts', can('alerts.view'), alertsIndex);
router.get('/alerts/rules', can('alertRules.manage'), rulesPage);
router.post('/alerts/rules/:id', can('alertRules.manage'), saveRule);
router.get('/alerts/:id', can('alerts.view'), alertDetail);
router.post('/alerts/:id/action', can('alerts.manage'), alertAction);


// Reports
router.get('/reports', can('reports.view'), reportsIndex);
router.get('/reports/:code', can('reports.view'), viewReport);
router.get('/reports/:code/export', can('reports.export'), exportReport);

// Notifications
router.get('/notifications', can('notifications.view'), notificationsIndex);
router.get('/notifications/feed.json', can('notifications.view'), notificationFeed);
router.post('/notifications/read-all', can('notifications.view'), readAll);
router.get('/notifications/:id/open', can('notifications.view'), openNotification);
router.post('/notifications/:id/read', can('notifications.view'), toggleRead);

// Internal user & permission management
router.get('/users', can('users.manage'), usersIndex);
router.get('/users/new', can('users.manage'), newUserForm);
router.get('/users/roles', can('users.manage'), rolesPage);
router.post('/users/roles/:id', can('users.manage'), updateRoleAction);
router.post('/users', can('users.manage'), createUserAction);
router.get('/users/:id/edit', can('users.manage'), editUserForm);
router.post('/users/:id', can('users.manage'), updateUserAction);
router.post('/users/:id/active', can('users.manage'), toggleActiveAction);
router.post('/users/:id/password', can('users.manage'), resetPasswordAction);
router.post('/users/:id/unlock', can('users.manage'), unlockAction);

// Settings (password change is available to every signed-in user)
router.get('/settings', settingsPage);
router.post('/settings/password', changeOwnPassword);
router.post('/settings/system', can('settings.manage'), saveSettings);
router.post('/settings/event-types', can('settings.manage'), createEventType);
router.post('/settings/event-types/:id/toggle', can('settings.manage'), toggleEventType);

export default router;
