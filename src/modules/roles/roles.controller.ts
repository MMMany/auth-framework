import type { RequestHandler } from 'express';
import { AppError, ErrorCode } from '../../shared/errors/app-error.js';
import { buildPaginationMeta, sendSuccess } from '../../shared/http/response.js';
import type {
  CreateRoleBody,
  DeleteRoleQuery,
  ListRolesQuery,
  RoleIdParam,
  UpdateRoleBody,
} from './roles.schema.js';
import type { RolesService } from './roles.service.js';

export interface RolesController {
  listRoles: RequestHandler;
  getRoleById: RequestHandler;
  createRole: RequestHandler;
  updateRole: RequestHandler;
  softDeleteRole: RequestHandler;
}

export function createRolesController(rolesService: RolesService): RolesController {
  return {
    listRoles: async (req, res, next) => {
      try {
        const query = req.validated?.query as ListRolesQuery;
        const result = await rolesService.listRoles(query);
        sendSuccess(res, result.items, 200, {
          ...buildPaginationMeta(result.page, result.limit, result.total),
        });
      } catch (error) {
        next(error);
      }
    },

    getRoleById: async (req, res, next) => {
      try {
        const params = req.validated?.params as RoleIdParam;
        const role = await rolesService.getRoleById(params.id);
        sendSuccess(res, role, 200);
      } catch (error) {
        next(error);
      }
    },

    createRole: async (req, res, next) => {
      try {
        const body = req.body as CreateRoleBody;
        const role = await rolesService.createRole(body);
        sendSuccess(res, role, 201);
      } catch (error) {
        next(error);
      }
    },

    updateRole: async (req, res, next) => {
      try {
        const params = req.validated?.params as RoleIdParam;
        const body = req.body as UpdateRoleBody;
        const role = await rolesService.updateRole(params.id, body);
        sendSuccess(res, role, 200);
      } catch (error) {
        next(error);
      }
    },

    softDeleteRole: async (req, res, next) => {
      try {
        if (!req.auth) {
          throw new AppError(401, ErrorCode.AUTH_UNAUTHORIZED, 'Authentication required');
        }
        const params = req.validated?.params as RoleIdParam;
        const query = req.validated?.query as DeleteRoleQuery;
        const result = await rolesService.softDeleteRole(req.auth.id, params.id, query.force);
        sendSuccess(res, result, 200);
      } catch (error) {
        next(error);
      }
    },
  };
}
