import type { RequestHandler } from 'express';
import type { AppEnv } from '../../config/env.js';
import { AppError, ErrorCode } from '../../shared/errors/app-error.js';
import { sendSuccess } from '../../shared/http/response.js';
import { clearRefreshTokenCookie } from '../auth/auth.controller.js';
import type { ChangeMyPasswordBody } from './users.schema.js';
import type { UsersService } from './users.service.js';

export interface UsersController {
  getMyProfile: RequestHandler;
  changeMyPassword: RequestHandler;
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
  };
}
