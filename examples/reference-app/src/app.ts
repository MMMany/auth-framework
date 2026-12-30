import cookieParser from "cookie-parser";
import express, { type Express } from "express";
import helmet from "helmet";
import mongoose from "mongoose";
import { z } from "zod";
import {
    BaseListUsersQuerySchema,
    createDefaultPasswordSchema,
    createDefaultUserIdSchema,
    type DefaultAuthPermissionKey,
    type RefreshTokenConfig,
    type RefreshTokenStore,
} from "../../../src/core/index.js";
import {
    clearRefreshTokenCookie,
    createAuthKit,
    createErrorHandler,
    notFoundHandler,
    requestIdMiddleware,
    sendSerializedSuccess,
} from "../../../src/express/index.js";
import {
    createMongooseRepositories,
    type DefaultUser,
    type DefaultUserCreateExtra,
    type DefaultUserListFilter,
    type DefaultUserUpdateExtra,
} from "../../../src/mongoose/index.js";
import {
    PasswordResetService,
    createPasswordResetRouter,
    type MailProvider,
} from "../../../src/password-reset/index.js";
import { createMongoosePasswordResetTokenStore } from "../../../src/password-reset/mongoose.js";
import type { AppEnv } from "./config/env.js";
import { createRequestLoggerMiddleware } from "./http/request-logger.js";
import { createLogger, type AppLogger } from "./logger/winston-logger.js";
import { createMailProvider } from "./mail/create-mail-provider.js";
import { mountSwagger } from "./openapi/registry.js";
import "./openapi/routes.js";

export interface AppDependencies {
    env: AppEnv;
    logger?: AppLogger;
    refreshTokenStore?: RefreshTokenStore;
    mailProvider?: MailProvider;
}

type DatabaseStatus = "disconnected" | "connected" | "connecting" | "disconnecting";

const OBJECT_ID_REGEX = /^[0-9a-fA-F]{24}$/;

const ObjectIdSchema = z.string().regex(OBJECT_ID_REGEX, "Must be a valid 24-character hexadecimal ObjectId");

const ObjectIdParamSchema = z.object({
    id: ObjectIdSchema,
});

const ObjectIdUserRoleParamSchema = z.object({
    id: ObjectIdSchema,
    roleId: ObjectIdSchema,
});

const ReferenceSignupBodySchema = z.object({
    userId: createDefaultUserIdSchema(),
    password: createDefaultPasswordSchema(),
    org: z.string().trim().min(1, "org is required").max(100),
    partname: z.string().trim().min(1, "partname is required").max(100),
});

const ReferenceListUsersQuerySchema = BaseListUsersQuerySchema.extend({
    org: z.string().trim().min(1).max(100).optional(),
    partname: z.string().trim().min(1).max(100).optional(),
});

const ReferenceUpdateUserBodySchema = z
    .object({
        org: z.string().trim().min(1, "org cannot be empty").max(100).optional(),
        partname: z.string().trim().min(1, "partname cannot be empty").max(100).optional(),
    })
    .refine((data) => data.org !== undefined || data.partname !== undefined, {
        message: "At least one of org or partname must be provided",
    });

function getDatabaseStatus(readyState: number): DatabaseStatus {
    switch (readyState) {
        case 1:
            return "connected";
        case 2:
            return "connecting";
        case 3:
            return "disconnecting";
        default:
            return "disconnected";
    }
}

export function createApp(deps: AppDependencies): Express {
    const { env } = deps;
    const logger =
        deps.logger ??
        createLogger({
            nodeEnv: env.NODE_ENV,
            logLevel: env.LOG_LEVEL,
        });

    const repositories = createMongooseRepositories({ connection: mongoose.connection });
    const refreshTokenStore = deps.refreshTokenStore ?? repositories.refreshTokenStore;
    const mailProvider = deps.mailProvider ?? createMailProvider(env, logger);

    const refreshTokenConfig: RefreshTokenConfig = {
        ttlDays: env.REFRESH_TOKEN_TTL_DAYS,
        transport: env.REFRESH_TOKEN_TRANSPORT,
        cookie: {
            name: env.REFRESH_TOKEN_COOKIE_NAME,
            path: "/api/v1/auth",
            secure: env.COOKIE_SECURE,
            sameSite: env.COOKIE_SAME_SITE,
        },
    };

    const authKit = createAuthKit<
        DefaultUser,
        DefaultAuthPermissionKey,
        DefaultUserCreateExtra,
        DefaultUserUpdateExtra,
        DefaultUserListFilter
    >({
        jwt: {
            accessSecret: env.JWT_ACCESS_SECRET,
            accessExpiresIn: env.JWT_ACCESS_EXPIRES_IN,
        },
        refreshToken: refreshTokenConfig,
        repositories: {
            users: repositories.users,
            roles: repositories.roles,
            permissionSnapshots: repositories.permissionSnapshots,
            refreshTokenStore,
        },
        logger,
        http: {
            idParamSchema: ObjectIdParamSchema,
            userRoleParamSchema: ObjectIdUserRoleParamSchema,
        },
    });

    const passwordResetTokenStore = createMongoosePasswordResetTokenStore({
        connection: mongoose.connection,
    });
    const passwordResetService = new PasswordResetService<DefaultUser>({
        config: {
            enabled: env.ENABLE_EMAIL_PASSWORD_RESET,
            tokenTtlMinutes: env.PASSWORD_RESET_TOKEN_TTL_MIN,
            resetUrlBase: env.PASSWORD_RESET_URL_BASE,
            mailFixedDomain: env.MAIL_FIXED_DOMAIN,
        },
        users: repositories.users,
        tokenStore: passwordResetTokenStore,
        refreshTokenStore,
        mailProvider,
        logger,
    });

    const app = express();

    app.set("trust proxy", 1);
    app.use(helmet());
    app.use(requestIdMiddleware);
    app.use(createRequestLoggerMiddleware(logger));
    app.use(express.json({ limit: "1mb" }));
    app.use(cookieParser());

    app.get("/health", (_req, res) => {
        sendSerializedSuccess(res, {
            status: "ok" as const,
            database: getDatabaseStatus(mongoose.connection.readyState),
            timestamp: new Date().toISOString(),
        });
    });

    app.use(
        "/api/v1/auth/password-reset",
        createPasswordResetRouter<DefaultUser>({
            service: passwordResetService,
            onConfirmSuccess: (res) => {
                if (refreshTokenConfig.transport === "cookie") {
                    clearRefreshTokenCookie(res, refreshTokenConfig);
                }
            },
        }),
    );

    app.use(
        "/api/v1/auth",
        authKit.routers.createAuthRouter({
            signupBodySchema: ReferenceSignupBodySchema,
            extractSignupExtra: (body) => ({
                org: body.org,
                partname: body.partname,
            }),
        }),
    );

    // Mount static /me & /me/password before parameterized /:id routes
    app.use("/api/v1/users", authKit.routers.createUserSelfRouter());
    app.use(
        "/api/v1/users",
        authKit.routers.createUserProfileCrudRouter({
            listQuerySchema: ReferenceListUsersQuerySchema,
            extractListFilter: (query) => ({
                org: query.org,
                partname: query.partname,
            }),
            updateBodySchema: ReferenceUpdateUserBodySchema,
            extractUpdateExtra: (body) => ({
                org: body.org,
                partname: body.partname,
            }),
        }),
    );
    app.use("/api/v1/users", authKit.routers.createUserAdminActionsRouter());

    app.use("/api/v1/roles", authKit.routers.createRolesRouter());
    app.use("/api/v1/permissions", authKit.routers.createPermissionsRouter());

    mountSwagger(app, env);

    app.use(notFoundHandler);
    app.use(createErrorHandler(logger));

    return app;
}
