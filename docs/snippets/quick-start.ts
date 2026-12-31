// #region quick-start
import cookieParser from "cookie-parser";
import express, { type Express } from "express";
import mongoose from "mongoose";
import {
    createAuthKit,
    createErrorHandler,
    createQuickstartAuthKit,
    getAuthContext,
    noopLogger,
    notFoundHandler,
    requestIdMiddleware,
    type AuthKit,
    type AuthLogger,
    type CoreUser,
    type DefaultAuthPermissionKey,
} from "auth-framework";
import { createMongooseErrorMapper, createMongooseRepositories } from "auth-framework/mongoose";

// 호스트 앱이 소유하는 도메인 권한 유니온
type AppPermission = DefaultAuthPermissionKey | "orders:read" | "orders:write";

// Quickstart와 Production이 동일한 라우터 마운트 함수를 공유
function attachAuthAndDomainRoutes(app: Express, authKit: AuthKit<CoreUser, AppPermission>): void {
    // /auth, /users(/me 선행 보장), /roles, /permissions를 단일 마운트로 연결
    app.use("/api/v1", authKit.createRouter());

    // 호스트 도메인 API에 타입 안전한 RBAC 미들웨어 적용
    app.get(
        "/api/v1/orders",
        authKit.middleware.authenticate,
        authKit.middleware.requirePermission("orders:read"),
        (req, res) => {
            const auth = getAuthContext<CoreUser, AppPermission>(req);
            res.json({
                requestedBy: auth?.user.userId,
                permissions: auth ? Array.from(auth.permissions) : [],
            });
        },
    );
}

// 1단계: DB 없이 즉시 실행하는 프로토타입 (In-memory)
export async function createPrototypeApp(): Promise<Express> {
    const authKit = await createQuickstartAuthKit<CoreUser, AppPermission>({
        policy: { signupPolicy: "AUTO_ACTIVE" },
        extraPermissions: [
            {
                key: "orders:read",
                resource: "orders",
                action: "read",
                category: "orders",
                description: "주문 목록 및 상세 조회",
            },
        ],
        seedUsers: [{ userId: "admin", password: "ChangeMe1234!", roleCodes: ["SUPER_ADMIN"] }],
    });

    const app = express();
    app.disable("x-powered-by");
    app.use(requestIdMiddleware);
    app.use(express.json({ limit: "1mb" }));
    attachAuthAndDomainRoutes(app, authKit);
    app.use(notFoundHandler);
    app.use(createErrorHandler());
    return app;
}

// 2단계: 라우터 변경 없이 Mongoose 9 프로덕션 저장소로 승격
export async function createProductionApp(
    mongoUri: string,
    jwtSecret: string,
    logger: AuthLogger = noopLogger,
): Promise<Express> {
    const connection = await mongoose.createConnection(mongoUri).asPromise();
    const repositories = createMongooseRepositories({
        connection,
        collectionPrefix: "svc_", // 선택: 컬렉션 네이밍 격리
    });

    const authKit = createAuthKit<CoreUser, AppPermission>({
        jwt: {
            algorithm: "HS256",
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
    attachAuthAndDomainRoutes(app, authKit);
    app.use(notFoundHandler);
    // Mongoose 에러 매퍼를 명시적으로 주입해 Express 코어의 DB 비의존성 유지
    app.use(createErrorHandler({ logger, errorMappers: [createMongooseErrorMapper()] }));

    return app;
}
// #endregion quick-start
