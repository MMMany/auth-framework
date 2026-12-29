import type { RequestHandler } from 'express';
import type { AppEnv } from '../../config/env.js';
import { AppError, ErrorCode } from '../../shared/errors/app-error.js';
import { buildPaginationMeta, sendSuccess } from '../../shared/http/response.js';
import { clearRefreshTokenCookie } from '../auth/auth.controller.js';
import type {
  ApprovalBody,
  AssignRolesBody,
  ChangeMyPasswordBody,
  ListUsersQuery,
  UpdateUserBody,
  UserIdParam,
  UserRoleParam,
} from './users.schema.js';
import type { UsersService } from './users.service.js';

export interface UsersController {
  getMyProfile: RequestHandler;
  changeMyPassword: RequestHandler;
  listUsers: RequestHandler;
  getUserById: RequestHandler;
  approveOrRejectUser: RequestHandler;
  updateUser: RequestHandler;
  softDeleteUser: RequestHandler;
  assignRoles: RequestHandler;
  revokeRole: RequestHandler;
}

export function createUsersController(usersService: UsersService, env: AppEnv): UsersController {
  return {
    getMyProfile: async (req, res, next) => {
      try {
        if (!req.auth) {
          throw new AppError(401, ErrorCode.AUTH_UNAUTHORIZED, 'Authentication required');
        }
        const profile = await usersService.getMyProfile(req.auth.id, req.auth);
        sendSuccess(res, profile, 200);
      } catch (error) {
        next(error);
      }
    },

    changeMyPassword: async (req, res, next) => {
      try {
        if (!req.auth) {
          throw new AppError(401, ErrorCode.AUTH_UNAUTHORIZED, 'Authentication required');
        }
        const body = req.body as ChangeMyPasswordBody;
        await usersService.changeMyPassword(req.auth.id, body.currentPassword, body.newPassword);

        if (env.REFRESH_TOKEN_TRANSPORT === 'cookie') {
          clearRefreshTokenCookie(res, env);
        }

        sendSuccess(res, { passwordChanged: true as const }, 200);
      } catch (error) {
        next(error);
      }
    },

    listUsers: async (req, res, next) => {
      try {
        const query = req.validated?.query as ListUsersQuery;
        const result = await usersService.listUsers(query);
        sendSuccess(res, result.items, 200, {
          ...buildPaginationMeta(result.page, result.limit, result.total),
        });
      } catch (error) {
        next(error);
      }
    },

    getUserById: async (req, res, next) => {
      try {
        const params = req.validated?.params as UserIdParam;
        const user = await usersService.getUserById(params.id);
        sendSuccess(res, user, 200);
      } catch (error) {
        next(error);
      }
    },

    approveOrRejectUser: async (req, res, next) => {
      try {
        if (!req.auth) {
          throw new AppError(401, ErrorCode.AUTH_UNAUTHORIZED, 'Authentication required');
        }
        const params = req.validated?.params as UserIdParam;
        const body = req.body as ApprovalBody;
        const user = await usersService.approveOrRejectUser(req.auth.id, params.id, body);
        sendSuccess(res, user, 200);
      } catch (error) {
        next(error);
      }
    },

    updateUser: async (req, res, next) => {
      try {
        const params = req.validated?.params as UserIdParam;
        const body = req.body as UpdateUserBody;
        const user = await usersService.updateUser(params.id, body);
        sendSuccess(res, user, 200);
      } catch (error) {
        next(error);
      }
    },

    softDeleteUser: async (req, res, next) => {
      try {
        if (!req.auth) {
          throw new AppError(401, ErrorCode.AUTH_UNAUTHORIZED, 'Authentication required');
        }
        const params = req.validated?.params as UserIdParam;
        const result = await usersService.softDeleteUser(req.auth.id, params.id);
        sendSuccess(res, result, 200);
      } catch (error) {
        next(error);
      }
    },

    assignRoles: async (req, res, next) => {
      try {
        if (!req.auth) {
          throw new AppError(401, ErrorCode.AUTH_UNAUTHORIZED, 'Authentication required');
        }
        const params = req.validated?.params as UserIdParam;
        const body = req.body as AssignRolesBody;
        const user = await usersService.assignRoles(req.auth.id, params.id, body.roleIds);
        sendSuccess(res, user, 200);
      } catch (error) {
        next(error);
      }
    },

    revokeRole: async (req, res, next) => {
      try {
        if (!req.auth) {
          throw new AppError(401, ErrorCode.AUTH_UNAUTHORIZED, 'Authentication required');
        }
        const params = req.validated?.params as UserRoleParam;
        const user = await usersService.revokeRole(req.auth.id, params.id, params.roleId);
        sendSuccess(res, user, 200);
      } catch (error) {
        next(error);
      }
    },
  };
}
