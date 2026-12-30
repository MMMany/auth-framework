// #region quick-start
import cookieParser from "cookie-parser";
import express, { type Express } from "express";
import mongoose from "mongoose";
import { z } from "zod";
import {
    createDefaultPasswordSchema,
    createDefaultUserIdSchema,
    noopLogger,
    type AuthLogger,
    type DefaultAuthPermissionKey,
} from "auth-framework/core";
import {
    createAuthKit,
    createErrorHandler,
    getAuthContext,
    notFoundHandler,
    requestIdMiddleware,
} from "auth-framework/express";
import {
    createMongooseRepositories,
    type DefaultUser,
    type DefaultUserCreateExtra,
    type DefaultUserListFilter,
    type DefaultUserUpdateExtra,
} from "auth-framework/mongoose";

// 호스트 앱이 소유하는 도메인 권한 유니온
type AppPermission = DefaultAuthPermissionKey | "orders:read" | "orders:write";

const SignupBodySchema = z.object({
    userId: createDefaultUserIdSchema(),
    password: createDefaultPasswordSchema(),
    org: z.string().trim().min(1).max(100),
    partname: z.string().trim().min(1).max(100),
});

export async function createHostApp(
    mongoUri: string,
    jwtSecret: string,
    logger: AuthLogger = noopLogger,
): Promise<Express> {
    const connection = await mongoose.createConnection(mongoUri).asPromise();
    const repositories = createMongooseRepositories({
        connection,
        collectionPrefix: "svc_", // 선택: 컬렉션 네이밍 격리
    });

    const authKit = createAuthKit<
        DefaultUser,
        AppPermission,
        DefaultUserCreateExtra,
        DefaultUserUpdateExtra,
        DefaultUserListFilter
    >({
        jwt: {
            accessSecret: jwtSecret,
            accessExpiresIn: "15m",
        },
        refreshToken: {
            ttlDays: 14,
            transport: "cookie",
            cookie: {
                name: "auth_rt",
                path: "/api/v1/auth", // 마운트 경로와 일치하도록 명시
                secure: true,
                sameSite: "lax",
            },
        },
        repositories,
        logger,
    });

    const app = express();
    app.disable("x-powered-by");
    app.use(requestIdMiddleware);
    app.use(express.json({ limit: "1mb" }));
    app.use(cookieParser());

    // 1) 인증 라우터
    app.use(
        "/api/v1/auth",
        authKit.routers.createAuthRouter({
            signupBodySchema: SignupBodySchema,
            extractSignupExtra: (body) => ({ org: body.org, partname: body.partname }),
        }),
    );

    // 2) 사용자 라우터 선택 마운트 (정적 /me 라우트를 파라미터 /:id 보다 먼저 등록)
    app.use("/api/v1/users", authKit.routers.createUserSelfRouter());
    app.use("/api/v1/users", authKit.routers.createUserAdminActionsRouter());

    // 3) 역할 및 단위 권한 스냅샷 라우터
    app.use("/api/v1/roles", authKit.routers.createRolesRouter());
    app.use("/api/v1/permissions", authKit.routers.createPermissionsRouter());

    // 4) 호스트 도메인 API에 타입 안전한 RBAC 미들웨어 적용
    app.get(
        "/api/v1/orders",
        authKit.middleware.authenticate,
        authKit.middleware.requirePermission("orders:read"),
        (req, res) => {
            const auth = getAuthContext<DefaultUser, AppPermission>(req);
            res.json({
                requestedBy: auth?.user.userId,
                org: auth?.user.org,
                permissions: auth ? Array.from(auth.permissions) : [],
            });
        },
    );

    app.use(notFoundHandler);
    app.use(createErrorHandler(logger));

    return app;
}
// #endregion quick-start
