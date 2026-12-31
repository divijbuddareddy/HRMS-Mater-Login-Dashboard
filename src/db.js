'use strict';
// Queries against the HRMS database. Table and column names follow its Prisma schema.
const crypto = require('node:crypto');

const ADMIN_ROLES = ['COMPANY_ADMIN', 'HR_ADMIN'];
const UTC_NOW = "(now() at time zone 'utc')";

const SQL = {
  superAdmin: `
    SELECT u.id, u."tenantId", u.email, u."passwordHash"
    FROM "User" u
    JOIN "UserRole" ur ON ur."userId" = u.id
    JOIN "Role" r ON r.id = ur."roleId"
    WHERE lower(u.email) = lower($1) AND u.status = 'ACTIVE' AND r.name = 'PLATFORM_SUPER_ADMIN'`,
  admins: `
    SELECT t.id AS "tenantId", t.name AS "tenantName", t.slug, t.status AS "tenantStatus",
           u.id AS "userId", u.email, u.status AS "userStatus", u."mustChangePassword",
           e."displayName", array_agg(r.name ORDER BY r.name) AS roles
    FROM "User" u
    JOIN "Tenant" t ON t.id = u."tenantId"
    JOIN "UserRole" ur ON ur."userId" = u.id
    JOIN "Role" r ON r.id = ur."roleId"
    LEFT JOIN "Employee" e ON e."userId" = u.id
    GROUP BY t.id, u.id, e."displayName"
    HAVING bool_or(r.name = ANY($1)) AND NOT bool_or(r.name = 'PLATFORM_SUPER_ADMIN')
    ORDER BY t.name, u.email`,
  target: `
    SELECT u.id, u."tenantId", u.email, u.status, u."mustChangePassword", t.status AS "tenantStatus",
           e.id AS "employeeId", e."departmentId", e."branchLocationId", e."legalEntityId"
    FROM "User" u
    JOIN "Tenant" t ON t.id = u."tenantId"
    LEFT JOIN "Employee" e ON e."userId" = u.id
    WHERE u.id = $1`,
  roles: `
    SELECT r.name, p."permissionKey", p."dataScope", p."isSensitive"
    FROM "UserRole" ur
    JOIN "Role" r ON r.id = ur."roleId"
    LEFT JOIN "Permission" p ON p."roleId" = r.id
    WHERE ur."userId" = $1`,
  impersonationLog: `
    INSERT INTO "SupportImpersonationLog" (id, "tenantId", "supportUserId", "targetUserId", reason, "startedAt")
    VALUES ($1, $2, $3, $4, $5, ${UTC_NOW})`,
  auditLog: `
    INSERT INTO "AuditLog" (id, "tenantId", "actorId", "actorRole", action, "entityType", "entityId", "afterState", "ipAddress", "userAgent", "createdAt")
    VALUES ($1, $2, $3, 'PLATFORM_SUPER_ADMIN', 'SUPPORT_IMPERSONATION_START', 'USER', $4, $5, $6, $7, ${UTC_NOW})`,
};

function createDb(pool) {
  return {
    async findSuperAdmin(email) {
      return (await pool.query(SQL.superAdmin, [email])).rows[0] || null;
    },
    async listAdmins() {
      return (await pool.query(SQL.admins, [ADMIN_ROLES])).rows;
    },
    async findTarget(userId) {
      const user = (await pool.query(SQL.target, [userId])).rows[0];
      if (!user) return null;
      const rows = (await pool.query(SQL.roles, [userId])).rows;
      return {
        ...user,
        roles: [...new Set(rows.map((r) => r.name))],
        permissions: rows
          .filter((r) => r.permissionKey)
          .map(({ permissionKey, dataScope, isSensitive }) => ({ permissionKey, dataScope, isSensitive })),
      };
    },
    /** Both records are written together. If either fails, no session is issued. */
    async recordAccess({ admin, target, ip, userAgent }) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query(SQL.impersonationLog, [
          crypto.randomUUID(), target.tenantId, admin.id, target.id, 'Opened from master login dashboard',
        ]);
        await client.query(SQL.auditLog, [
          crypto.randomUUID(), target.tenantId, admin.id, target.id,
          JSON.stringify({ targetEmail: target.email, via: 'master-login-dashboard' }), ip, userAgent,
        ]);
        await client.query('COMMIT');
      } catch (error) {
        await client.query('ROLLBACK');
        throw error;
      } finally {
        client.release();
      }
    },
  };
}

module.exports = { createDb, SQL, ADMIN_ROLES };
