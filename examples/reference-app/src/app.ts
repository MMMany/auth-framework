import cookieParser from "cookie-parser";
import express, { type Express } from "express";
import helmet from "helmet";
import mongoose from "mongoose";
import type { DefaultAuthPermissionKey, RefreshTokenConfig, RefreshTokenStore } from "../../../src/core/index.js";
import {
    createAuthKit,
    createErrorHandler,
    notFoundHandler,
    requestIdMiddleware,
    sendSerializedSuccess,
} from "../../../src/express/index.js";
import { createMongooseErrorMapper } from "../../../src/mongoose/index.js";
import type { MailProvider } from "../../../src/password-reset/index.js";
import { createMongoosePasswordResetTokenStore } from "../../../src/password-reset/mongoose.js";
import type { AppEnv } from "./config/env.js";
import { createRequestLoggerMiddleware } from "./http/request-logger.js";
import { createLogger, type AppLogger } from "./logger/winston-logger.js";
import { createMailProvider } from "./mail/create-mail-provider.js";
import { mountSwagger } from "./openapi/registry.js";
import "./openapi/routes.js";
import {
    ObjectIdParamSchema,
    ObjectIdUserRoleParamSchema,
    ReferenceListUsersQuerySchema,
    ReferenceSignupBodySchema,
    ReferenceUpdateUserBodySchema,
    createReferenceRepositories,
    type ReferenceUser,
    type ReferenceUserCreateExtra,
    type ReferenceUserListFilter,
    type ReferenceUserUpdateExtra,
} from "./users/reference-user.js";

export interface AppDependencies {
    env: AppEnv;
    logger?: AppLogger;
    refreshTokenStore?: RefreshTokenStore;
    mailProvider?: MailProvider;
}

type DatabaseStatus = "disconnected" | "connected" | "connecting" | "disconnecting";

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

    const repositories = createReferenceRepositories(mongoose.connection);
    const refreshTokenStore = deps.refreshTokenStore ?? repositories.refreshTokenStore;
    const mailProvider = deps.mailProvider ?? createMailProvider(env, logger);
    const passwordResetTokenStore = createMongoosePasswordResetTokenStore({
        connection: mongoose.connection,
    });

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
        ReferenceUser,
        DefaultAuthPermissionKey,
        ReferenceUserCreateExtra,
        ReferenceUserUpdateExtra,
        ReferenceUserListFilter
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
        passwordReset: {
            config: {
                enabled: env.ENABLE_EMAIL_PASSWORD_RESET,
                tokenTtlMinutes: env.PASSWORD_RESET_TOKEN_TTL_MIN,
                resetUrlBase: env.PASSWORD_RESET_URL_BASE,
                mailFixedDomain: env.MAIL_FIXED_DOMAIN,
            },
            tokenStore: passwordResetTokenStore,
            mailProvider,
        },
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
        "/api/v1",
        authKit.createRouter({
            auth: {
                signupBodySchema: ReferenceSignupBodySchema,
                extractSignupExtra: (body) => ({
                    org: body.org,
                    partname: body.partname,
                }),
            },
            userProfileCrud: {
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
            },
        }),
    );

    mountSwagger(app, env);

    app.use(notFoundHandler);
    app.use(
        createErrorHandler({
            logger,
            errorMappers: [createMongooseErrorMapper()],
        }),
    );

    return app;
}
