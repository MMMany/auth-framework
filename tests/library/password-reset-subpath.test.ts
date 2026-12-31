import express, { type ErrorRequestHandler } from "express";
import { MongoMemoryServer } from "mongodb-memory-server";
import mongoose, { type Connection } from "mongoose";
import request from "supertest";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { AppError, ErrorCode } from "../../src/core/errors/app-error.js";
import type { AuthLogger } from "../../src/core/logger/logger.js";
import type { AuthAuditEvent } from "../../src/core/ports/audit.port.js";
import type { CoreUser } from "../../src/core/ports/user.repository.js";
import { sha256Hex } from "../../src/core/security/hash.js";
import { hashPassword, verifyPassword } from "../../src/core/security/password.js";
import {
    createErrorHandler,
    requestIdMiddleware,
    setRequestId,
    type ResponseSerializer,
} from "../../src/express/index.js";
import { createMongooseErrorMapper } from "../../src/mongoose/error-mapper.js";
import {
    ConsoleMailProvider,
    HttpMailApiProvider,
    PasswordResetService,
    buildDefaultPasswordResetEmail,
    createPasswordResetRouter,
} from "../../src/password-reset/index.js";
import { createMongoosePasswordResetTokenStore } from "../../src/password-reset/mongoose.js";
import {
    InMemoryPasswordResetTokenStore,
    InMemoryRefreshTokenStore,
    InMemoryUserRepository,
    MockMailProvider,
} from "../../src/testing/index.js";

interface CustomAppUser extends CoreUser {
    employeeNumber: string;
}

function createSpyLogger(): {
    logger: AuthLogger;
    child: ReturnType<typeof vi.fn>;
    info: ReturnType<typeof vi.fn>;
    warn: ReturnType<typeof vi.fn>;
    error: ReturnType<typeof vi.fn>;
    debug: ReturnType<typeof vi.fn>;
} {
    const debug = vi.fn();
    const info = vi.fn();
    const warn = vi.fn();
    const error = vi.fn();
    const logger: AuthLogger = {
        debug,
        info,
        warn,
        error,
        child: vi.fn(),
    };
    const child = vi.fn(() => logger);
    logger.child = child;
    return { logger, child, info, warn, error, debug };
}

function extractTokenFromHtml(html: string): string {
    const match = html.match(/[?&]token=([^&"'\s<]+)/);
    if (!match?.[1]) {
        throw new Error(`Could not extract token from html: ${html}`);
    }
    return decodeURIComponent(match[1]);
}

describe("password-reset subpath", () => {
    describe("PasswordResetService configuration and security invariants", () => {
        it("fails fast in constructor when enabled without recipient resolver/domain or valid resetUrlBase", () => {
            const users = new InMemoryUserRepository();
            const tokenStore = new InMemoryPasswordResetTokenStore();
            const refreshTokenStore = new InMemoryRefreshTokenStore();
            const mailProvider = new MockMailProvider();

            expect(
                () =>
                    new PasswordResetService({
                        config: {
                            enabled: true,
                            tokenTtlMinutes: 30,
                            resetUrlBase: "https://app.local/reset-password",
                        },
                        users,
                        tokenStore,
                        refreshTokenStore,
                        mailProvider,
                    }),
            ).toThrowError(AppError);

            expect(
                () =>
                    new PasswordResetService({
                        config: {
                            enabled: true,
                            tokenTtlMinutes: 30,
                            resetUrlBase: "https://app.local/reset-password",
                            mailFixedDomain: "   ",
                        },
                        users,
                        tokenStore,
                        refreshTokenStore,
                        mailProvider,
                    }),
            ).toThrowError(AppError);

            expect(
                () =>
                    new PasswordResetService({
                        config: {
                            enabled: true,
                            tokenTtlMinutes: 30,
                            resetUrlBase: "not-a-valid-url",
                            mailFixedDomain: "corp.local",
                        },
                        users,
                        tokenStore,
                        refreshTokenStore,
                        mailProvider,
                    }),
            ).toThrowError(AppError);

            expect(
                () =>
                    new PasswordResetService({
                        config: {
                            enabled: true,
                            tokenTtlMinutes: 0,
                            resetUrlBase: "https://app.local/reset-password",
                            mailFixedDomain: "corp.local",
                        },
                        users,
                        tokenStore,
                        refreshTokenStore,
                        mailProvider,
                    }),
            ).toThrowError(AppError);

            expect(
                () =>
                    new PasswordResetService({
                        config: {
                            enabled: false,
                            tokenTtlMinutes: 0,
                            resetUrlBase: "",
                        },
                        users,
                        tokenStore,
                        refreshTokenStore,
                        mailProvider,
                    }),
            ).not.toThrow();
        });

        it("throws 403 FEATURE_DISABLED for requestReset and confirmReset when disabled", async () => {
            const service = new PasswordResetService({
                config: {
                    enabled: false,
                    tokenTtlMinutes: 30,
                    resetUrlBase: "",
                },
                users: new InMemoryUserRepository(),
                tokenStore: new InMemoryPasswordResetTokenStore(),
                refreshTokenStore: new InMemoryRefreshTokenStore(),
                mailProvider: new MockMailProvider(),
            });

            await expect(service.requestReset("alice")).rejects.toMatchObject({
                statusCode: 403,
                code: ErrorCode.FEATURE_DISABLED,
            });

            await expect(service.confirmReset("any-token", "NewPass123!")).rejects.toMatchObject({
                statusCode: 403,
                code: ErrorCode.FEATURE_DISABLED,
            });
        });

        it("prevents account enumeration and does not invoke hooks/store/mail for non-active or missing users", async () => {
            const users = new InMemoryUserRepository();
            const tokenStore = new InMemoryPasswordResetTokenStore();
            const refreshTokenStore = new InMemoryRefreshTokenStore();
            const mailProvider = new MockMailProvider();

            const invalidateSpy = vi.spyOn(tokenStore, "invalidateUnusedByUserId");
            const createSpy = vi.spyOn(tokenStore, "create");
            const mailSendSpy = vi.spyOn(mailProvider, "send");
            const resolveRecipient = vi.fn((user: CoreUser) => `${user.userId}@custom.local`);
            const buildEmail = vi.fn((ctx) => buildDefaultPasswordResetEmail(ctx));

            const passwordHash = await hashPassword("Initial123!");
            await users.create({
                userId: "pending.user",
                passwordHash,
                status: "PENDING",
                roleIds: [],
            });
            await users.create({
                userId: "rejected.user",
                passwordHash,
                status: "REJECTED",
                roleIds: [],
            });
            const deletedUser = await users.create({
                userId: "deleted.user",
                passwordHash,
                status: "ACTIVE",
                roleIds: [],
            });
            await users.softDelete(deletedUser.id, { deletedBy: "admin", deletedAt: new Date() });

            const activeUser = await users.create({
                userId: "active.user",
                passwordHash,
                status: "ACTIVE",
                roleIds: [],
            });

            const service = new PasswordResetService({
                config: {
                    enabled: true,
                    tokenTtlMinutes: 30,
                    resetUrlBase: "https://app.local/reset",
                    resolveRecipient,
                    buildEmail,
                },
                users,
                tokenStore,
                refreshTokenStore,
                mailProvider,
            });

            const missingRes = await service.requestReset("does.not.exist");
            const pendingRes = await service.requestReset("pending.user");
            const rejectedRes = await service.requestReset("rejected.user");
            const deletedRes = await service.requestReset("deleted.user");

            expect(invalidateSpy).not.toHaveBeenCalled();
            expect(createSpy).not.toHaveBeenCalled();
            expect(resolveRecipient).not.toHaveBeenCalled();
            expect(buildEmail).not.toHaveBeenCalled();
            expect(mailSendSpy).not.toHaveBeenCalled();

            const activeRes = await service.requestReset(`  ${activeUser.userId.toUpperCase()}  `);
            expect(missingRes).toEqual(activeRes);
            expect(pendingRes).toEqual(activeRes);
            expect(rejectedRes).toEqual(activeRes);
            expect(deletedRes).toEqual(activeRes);
            expect(mailProvider.sentMessages).toHaveLength(1);
        });

        it("supports custom hooks, invalidates prior tokens, atomically consumes once, bumps tokenVersion, and revokes sessions", async () => {
            const users = new InMemoryUserRepository<CustomAppUser, { employeeNumber: string }>();
            const tokenStore = new InMemoryPasswordResetTokenStore();
            const refreshTokenStore = new InMemoryRefreshTokenStore();
            const mailProvider = new MockMailProvider();

            const initialHash = await hashPassword("OldPass123!");
            const alice = await users.create({
                userId: "alice",
                passwordHash: initialHash,
                status: "ACTIVE",
                roleIds: [],
                employeeNumber: "EMP-42",
            });

            const expiresAt = new Date(Date.now() + 3600_000);
            await refreshTokenStore.create({
                tokenId: "rt-1",
                userId: alice.id,
                familyId: "fam-1",
                tokenHash: sha256Hex("raw-rt-1"),
                userAgent: "vitest",
                ip: "127.0.0.1",
                expiresAt,
            });

            const service = new PasswordResetService<CustomAppUser>({
                config: {
                    enabled: true,
                    tokenTtlMinutes: 15,
                    resetUrlBase: "https://portal.corp.local/auth/reset?lang=ko",
                    resolveRecipient: (user) => `${user.employeeNumber.toLowerCase()}@corp.local`,
                    buildEmail: (ctx) => ({
                        subject: `Reset for ${ctx.user.employeeNumber}`,
                        html: `<a href="${ctx.resetUrl}">Reset (${ctx.expiresInMinutes}m)</a>`,
                    }),
                },
                users,
                tokenStore,
                refreshTokenStore,
                mailProvider,
            });

            await service.requestReset("alice");
            expect(mailProvider.sentMessages).toHaveLength(1);
            expect(mailProvider.sentMessages[0].to).toBe("emp-42@corp.local");
            expect(mailProvider.sentMessages[0].subject).toBe("Reset for EMP-42");
            expect(mailProvider.sentMessages[0].html).toContain("lang=ko");
            const firstToken = extractTokenFromHtml(mailProvider.sentMessages[0].html);

            // Second request invalidates first token
            await service.requestReset("alice");
            expect(mailProvider.sentMessages).toHaveLength(2);
            const secondToken = extractTokenFromHtml(mailProvider.sentMessages[1].html);
            expect(secondToken).not.toBe(firstToken);

            await expect(service.confirmReset(firstToken, "NewPass456!")).rejects.toMatchObject({
                statusCode: 400,
                code: ErrorCode.PASSWORD_RESET_TOKEN_INVALID,
            });

            // Concurrent confirmation with the valid second token allows only one winner
            const raceResults = await Promise.allSettled([
                service.confirmReset(secondToken, "NewPass456!"),
                service.confirmReset(secondToken, "OtherPass789!"),
            ]);

            const succeeded = raceResults.filter((r) => r.status === "fulfilled");
            const failed = raceResults.filter((r): r is PromiseRejectedResult => r.status === "rejected");
            expect(succeeded).toHaveLength(1);
            expect(failed).toHaveLength(1);
            expect(failed[0].reason).toMatchObject({
                statusCode: 400,
                code: ErrorCode.PASSWORD_RESET_TOKEN_INVALID,
            });

            // Replay fails
            await expect(service.confirmReset(secondToken, "ReplayPass999!")).rejects.toMatchObject({
                statusCode: 400,
                code: ErrorCode.PASSWORD_RESET_TOKEN_INVALID,
            });

            // User password updated & tokenVersion incremented
            const updated = await users.findById(alice.id);
            expect(updated).not.toBeNull();
            expect(updated!.tokenVersion).toBe(alice.tokenVersion + 1);
            expect(await verifyPassword("OldPass123!", updated!.passwordHash)).toBe(false);
            expect(
                (await verifyPassword("NewPass456!", updated!.passwordHash)) ||
                    (await verifyPassword("OtherPass789!", updated!.passwordHash)),
            ).toBe(true);

            // All refresh tokens revoked
            const storedRt = await refreshTokenStore.findByTokenHash(sha256Hex("raw-rt-1"));
            expect(storedRt?.revokedAt).not.toBeNull();
        });

        it("rejects confirmReset if user was soft-deleted after token issuance", async () => {
            const users = new InMemoryUserRepository();
            const tokenStore = new InMemoryPasswordResetTokenStore();
            const refreshTokenStore = new InMemoryRefreshTokenStore();
            const mailProvider = new MockMailProvider();

            const bob = await users.create({
                userId: "bob",
                passwordHash: await hashPassword("OldPass123!"),
                status: "ACTIVE",
                roleIds: [],
            });

            const service = new PasswordResetService({
                config: {
                    enabled: true,
                    tokenTtlMinutes: 30,
                    resetUrlBase: "https://app.local/reset",
                    mailFixedDomain: "corp.local",
                },
                users,
                tokenStore,
                refreshTokenStore,
                mailProvider,
            });

            await service.requestReset("bob");
            expect(mailProvider.sentMessages[0].to).toBe("bob@corp.local");
            const token = extractTokenFromHtml(mailProvider.sentMessages[0].html);

            await users.softDelete(bob.id, { deletedBy: "admin", deletedAt: new Date() });

            await expect(service.confirmReset(token, "NewPass456!")).rejects.toMatchObject({
                statusCode: 400,
                code: ErrorCode.PASSWORD_RESET_TOKEN_INVALID,
            });
        });

        it("escapes HTML special characters in buildDefaultPasswordResetEmail", () => {
            const email = buildDefaultPasswordResetEmail({
                userId: '<script>alert("xss")</script>',
                resetUrl: 'https://app.local/reset?a=1&b="quoted"',
                expiresInMinutes: 20,
            });
            expect(email.html).toContain("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;");
            expect(email.html).toContain("https://app.local/reset?a=1&amp;b=&quot;quoted&quot;");
            expect(email.html).not.toContain("<script>");
            expect(email.html).toContain("20 minutes");
        });

        it("emits best-effort audit events for password_reset.requested and password_reset.confirmed without leaking tokens", async () => {
            const users = new InMemoryUserRepository();
            const tokenStore = new InMemoryPasswordResetTokenStore();
            const refreshTokenStore = new InMemoryRefreshTokenStore();
            const mailProvider = new MockMailProvider();

            const alice = await users.create({
                userId: "alice",
                passwordHash: await hashPassword("OldPass123!"),
                status: "ACTIVE",
                roleIds: [],
            });

            const events: AuthAuditEvent[] = [];
            const service = new PasswordResetService({
                config: {
                    enabled: true,
                    tokenTtlMinutes: 30,
                    resetUrlBase: "https://app.local/reset",
                    mailFixedDomain: "corp.local",
                },
                users,
                tokenStore,
                refreshTokenStore,
                mailProvider,
                onAuditEvent: (event) => {
                    events.push(event);
                    throw new Error("audit listener boom");
                },
            });

            // Non-existent user does not emit audit event
            await service.requestReset("missing-user");
            expect(events).toHaveLength(0);

            // Active user emits password_reset.requested
            await service.requestReset("alice");
            expect(events).toHaveLength(1);
            expect(events[0].type).toBe("password_reset.requested");
            expect(events[0].targetId).toBe(alice.id);
            expect(events[0].userId).toBe("alice");

            const rawToken = extractTokenFromHtml(mailProvider.sentMessages[0].html);
            expect(JSON.stringify(events[0])).not.toContain(rawToken);

            // Confirm emits password_reset.confirmed
            await service.confirmReset(rawToken, "NewPass456!");
            expect(events).toHaveLength(2);
            expect(events[1].type).toBe("password_reset.confirmed");
            expect(events[1].actorId).toBe(alice.id);
            expect(events[1].targetId).toBe(alice.id);
            expect(JSON.stringify(events[1])).not.toContain(rawToken);
            expect(JSON.stringify(events[1])).not.toContain("NewPass456!");
        });
    });

    describe("Mail Providers", () => {
        it("ConsoleMailProvider dispatches through AuthLogger without calling console.*", async () => {
            const { logger, child, info } = createSpyLogger();
            const consoleLogSpy = vi.spyOn(console, "log");
            const provider = new ConsoleMailProvider(logger);

            await provider.send({
                to: "alice@corp.local",
                subject: "Subject",
                html: "<p>Hello</p>",
            });

            expect(child).toHaveBeenCalledWith("mail");
            expect(info).toHaveBeenCalledWith("Email dispatched via ConsoleMailProvider", {
                to: "alice@corp.local",
                subject: "Subject",
                html: "<p>Hello</p>",
            });
            expect(consoleLogSpy).not.toHaveBeenCalled();
            consoleLogSpy.mockRestore();
        });

        it("HttpMailApiProvider sends JSON payload with headers/buildPayload hooks and maps errors to 502 MAIL_DELIVERY_FAILED", async () => {
            const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ ok: true }), { status: 202 }));
            const provider = new HttpMailApiProvider({
                apiUrl: "https://mail-gateway.internal/v1/send",
                apiKey: "secret-api-key",
                from: "noreply@corp.local",
                headers: { "X-Tenant": "ops" },
                buildPayload: (msg, from) => ({ sender: from, recipient: msg.to, title: msg.subject, body: msg.html }),
                fetchImpl: fetchMock,
            });

            await provider.send({
                to: "alice@corp.local",
                subject: "Reset",
                html: "<p>Link</p>",
            });

            expect(fetchMock).toHaveBeenCalledTimes(1);
            const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
            expect(url).toBe("https://mail-gateway.internal/v1/send");
            expect(init.method).toBe("POST");
            expect(init.headers).toMatchObject({
                "Content-Type": "application/json",
                Authorization: "Bearer secret-api-key",
                "X-Tenant": "ops",
            });
            expect(JSON.parse(init.body as string)).toEqual({
                sender: "noreply@corp.local",
                recipient: "alice@corp.local",
                title: "Reset",
                body: "<p>Link</p>",
            });

            // Non-2xx response -> 502 MAIL_DELIVERY_FAILED
            const failingProvider = new HttpMailApiProvider({
                apiUrl: "https://mail-gateway.internal/v1/send",
                from: "noreply@corp.local",
                fetchImpl: vi.fn().mockResolvedValue(new Response("gateway error", { status: 503 })),
            });
            await expect(failingProvider.send({ to: "a@b.c", subject: "s", html: "<p>x</p>" })).rejects.toMatchObject({
                statusCode: 502,
                code: ErrorCode.MAIL_DELIVERY_FAILED,
            });

            // Network failure -> 502 MAIL_DELIVERY_FAILED
            const networkErrorProvider = new HttpMailApiProvider({
                apiUrl: "https://mail-gateway.internal/v1/send",
                from: "noreply@corp.local",
                fetchImpl: vi.fn().mockRejectedValue(new Error("ECONNREFUSED")),
            });
            await expect(
                networkErrorProvider.send({ to: "a@b.c", subject: "s", html: "<p>x</p>" }),
            ).rejects.toMatchObject({
                statusCode: 502,
                code: ErrorCode.MAIL_DELIVERY_FAILED,
            });

            // Invalid apiUrl -> fails fast in constructor
            expect(
                () =>
                    new HttpMailApiProvider({
                        apiUrl: "not-a-url",
                        from: "noreply@corp.local",
                    }),
            ).toThrowError(AppError);

            // Timeout abort -> 502 MAIL_DELIVERY_FAILED
            const timeoutProvider = new HttpMailApiProvider({
                apiUrl: "https://mail-gateway.internal/v1/send",
                from: "noreply@corp.local",
                timeoutMs: 15,
                fetchImpl: (_input, init) =>
                    new Promise<Response>((_resolve, reject) => {
                        init?.signal?.addEventListener("abort", () => {
                            reject(new Error("Aborted"));
                        });
                    }),
            });
            await expect(timeoutProvider.send({ to: "a@b.c", subject: "s", html: "<p>x</p>" })).rejects.toMatchObject({
                statusCode: 502,
                code: ErrorCode.MAIL_DELIVERY_FAILED,
            });
        });
    });

    describe("createPasswordResetRouter (Express 5)", () => {
        function buildApp(router: express.Router, requestId = "req-test-123"): express.Express {
            const app = express();
            app.use(express.json());
            app.use((_req, res, next) => {
                res.locals.requestId = requestId;
                next();
            });
            app.use("/password-reset", router);
            const errorHandler: ErrorRequestHandler = (err, _req, res, _next) => {
                if (err instanceof AppError) {
                    res.status(err.statusCode).json({
                        success: false,
                        error: {
                            code: err.code,
                            message: err.message,
                            ...(err.details !== undefined ? { details: err.details } : {}),
                        },
                    });
                    return;
                }
                res.status(500).json({ success: false, error: { code: "INTERNAL_SERVER_ERROR" } });
            };
            app.use(errorHandler);
            return app;
        }

        it("handles POST /request and POST /confirm with default envelope and validates bodies", async () => {
            const users = new InMemoryUserRepository();
            const tokenStore = new InMemoryPasswordResetTokenStore();
            const refreshTokenStore = new InMemoryRefreshTokenStore();
            const mailProvider = new MockMailProvider();

            const alice = await users.create({
                userId: "alice",
                passwordHash: await hashPassword("StartPass1!"),
                status: "ACTIVE",
                roleIds: [],
            });

            const service = new PasswordResetService({
                config: {
                    enabled: true,
                    tokenTtlMinutes: 30,
                    resetUrlBase: "https://app.local/reset",
                    mailFixedDomain: "corp.local",
                },
                users,
                tokenStore,
                refreshTokenStore,
                mailProvider,
            });

            const app = buildApp(createPasswordResetRouter({ service }));

            // Invalid body -> 400 VALIDATION_ERROR
            const badReq = await request(app).post("/password-reset/request").send({ userId: "   " });
            expect(badReq.status).toBe(400);
            expect(badReq.body.error.code).toBe(ErrorCode.VALIDATION_ERROR);

            // Valid request -> 200 standard envelope
            const reqRes = await request(app).post("/password-reset/request").send({ userId: "ALICE" });
            expect(reqRes.status).toBe(200);
            expect(reqRes.body.success).toBe(true);
            expect(typeof reqRes.body.data.message).toBe("string");
            expect(reqRes.body.meta.requestId).toBe("req-test-123");
            expect(typeof reqRes.body.meta.timestamp).toBe("string");
            expect(mailProvider.sentMessages).toHaveLength(1);

            const rawToken = extractTokenFromHtml(mailProvider.sentMessages[0].html);

            // Weak password -> 400 VALIDATION_ERROR
            const weakPwRes = await request(app)
                .post("/password-reset/confirm")
                .send({ token: rawToken, newPassword: "short" });
            expect(weakPwRes.status).toBe(400);
            expect(weakPwRes.body.error.code).toBe(ErrorCode.VALIDATION_ERROR);

            // Valid confirm -> 200 { reset: true }
            const confirmRes = await request(app)
                .post("/password-reset/confirm")
                .send({ token: rawToken, newPassword: "UpdatedPass99!" });
            expect(confirmRes.status).toBe(200);
            expect(confirmRes.body.success).toBe(true);
            expect(confirmRes.body.data).toEqual({ reset: true });
            expect(confirmRes.body.meta.requestId).toBe("req-test-123");

            const reloaded = await users.findById(alice.id);
            expect(await verifyPassword("UpdatedPass99!", reloaded!.passwordHash)).toBe(true);
        });

        it("supports shared ResponseSerializer, WeakMap requestId, rateLimiters, automatic cookie clear, custom schemas, and returns 403 when disabled", async () => {
            const users = new InMemoryUserRepository();
            const tokenStore = new InMemoryPasswordResetTokenStore();
            const refreshTokenStore = new InMemoryRefreshTokenStore();
            const mailProvider = new MockMailProvider();

            const alice = await users.create({
                userId: "valid-user",
                passwordHash: await hashPassword("StartPassword1!"),
                status: "ACTIVE",
                roleIds: [],
            });

            const disabledService = new PasswordResetService({
                config: { enabled: false, tokenTtlMinutes: 30, resetUrlBase: "" },
                users,
                tokenStore,
                refreshTokenStore,
                mailProvider,
            });

            const disabledApp = buildApp(createPasswordResetRouter({ service: disabledService }));
            const disabledRes = await request(disabledApp).post("/password-reset/request").send({});
            expect(disabledRes.status).toBe(403);
            expect(disabledRes.body.error.code).toBe(ErrorCode.FEATURE_DISABLED);

            const enabledService = new PasswordResetService({
                config: {
                    enabled: true,
                    tokenTtlMinutes: 30,
                    resetUrlBase: "https://app.local/reset",
                    mailFixedDomain: "corp.local",
                },
                users,
                tokenStore,
                refreshTokenStore,
                mailProvider,
            });

            const customSerializer: ResponseSerializer = {
                sendSuccess(res, data, options) {
                    res.status(options?.statusCode ?? 200).json({ ok: true, payload: data });
                },
            };

            const customApp = buildApp(
                createPasswordResetRouter({
                    service: enabledService,
                    userIdSchema: z.string().trim().min(5),
                    passwordSchema: z.string().min(12),
                    serializer: customSerializer,
                }),
            );

            const shortUserRes = await request(customApp).post("/password-reset/request").send({ userId: "abc" });
            expect(shortUserRes.status).toBe(400);

            const okRes = await request(customApp).post("/password-reset/request").send({ userId: "valid-user" });
            expect(okRes.status).toBe(200);
            expect(okRes.body.ok).toBe(true);
            expect(typeof okRes.body.payload.message).toBe("string");

            // WeakMap-only requestId + rateLimiters + automatic cookie clear via refreshToken
            const rateCalls: string[] = [];
            const onConfirmSuccess = vi.fn();
            const cookieApp = express();
            cookieApp.use(express.json());
            cookieApp.use((req, _res, next) => {
                setRequestId(req, "weakmap-reset-id");
                next();
            });
            cookieApp.use(
                "/password-reset",
                createPasswordResetRouter({
                    service: enabledService,
                    refreshToken: {
                        ttlDays: 7,
                        transport: "cookie",
                        cookie: {
                            name: "reset_rt",
                            path: "/api/auth",
                            secure: false,
                            sameSite: "strict",
                        },
                    },
                    onConfirmSuccess,
                    rateLimiters: {
                        request: (_req, _res, next) => {
                            rateCalls.push("request");
                            next();
                        },
                        confirm: (_req, _res, next) => {
                            rateCalls.push("confirm");
                            next();
                        },
                    },
                }),
            );
            cookieApp.use(createErrorHandler());

            const resetReqRes = await request(cookieApp).post("/password-reset/request").send({ userId: alice.userId });
            expect(resetReqRes.status).toBe(200);
            expect(resetReqRes.body.meta.requestId).toBe("weakmap-reset-id");

            const latestMessage = mailProvider.sentMessages[mailProvider.sentMessages.length - 1];
            const token = extractTokenFromHtml(latestMessage.html);

            const confirmRes = await request(cookieApp)
                .post("/password-reset/confirm")
                .send({ token, newPassword: "UpdatedPassword1!" });
            expect(confirmRes.status).toBe(200);
            expect(confirmRes.body.meta.requestId).toBe("weakmap-reset-id");
            expect(rateCalls).toEqual(["request", "confirm"]);
            expect(onConfirmSuccess).toHaveBeenCalledTimes(1);

            const setCookies = confirmRes.headers["set-cookie"];
            let cookieList: string[] = [];
            if (Array.isArray(setCookies)) {
                cookieList = setCookies;
            } else if (typeof setCookies === "string") {
                cookieList = [setCookies];
            }
            expect(cookieList).toHaveLength(1);
            expect(cookieList[0]).toContain("reset_rt=;");
            expect(cookieList[0]).toContain("Path=/api/auth");

            // Verify requestIdMiddleware & createErrorHandler({ errorMappers: [createMongooseErrorMapper()] })
            const errApp = express();
            errApp.use(requestIdMiddleware);
            errApp.get("/mongo-dup", () => {
                throw Object.assign(new Error("E11000"), { code: 11000, keyPattern: { tokenHash: 1 } });
            });
            errApp.use(createErrorHandler({ errorMappers: [createMongooseErrorMapper()] }));

            const dupRes = await request(errApp).get("/mongo-dup").set("x-request-id", "req-map-1");
            expect(dupRes.status).toBe(409);
            expect(dupRes.body.error).toMatchObject({
                code: ErrorCode.CONFLICT,
                details: { fields: ["tokenHash"] },
            });
            expect(dupRes.body.meta.requestId).toBe("req-map-1");
        });
    });

    describe("createMongoosePasswordResetTokenStore (custom Connection DI)", () => {
        let mongoServer: MongoMemoryServer;
        let customConnection: Connection;

        beforeAll(async () => {
            mongoServer = await MongoMemoryServer.create();
            customConnection = await mongoose.createConnection(mongoServer.getUri()).asPromise();
        });

        afterAll(async () => {
            await customConnection.close();
            await mongoServer.stop();
        });

        beforeEach(async () => {
            await customConnection.dropDatabase();
        });

        it("isolates model on injected Connection, accepts custom string userId, enforces indexes, and consumes atomically", async () => {
            const store = createMongoosePasswordResetTokenStore({
                connection: customConnection,
                collectionName: "custom_reset_tokens",
                modelName: "CustomPasswordResetToken",
            });

            // Does not pollute global mongoose.models
            expect(mongoose.models.CustomPasswordResetToken).toBeUndefined();
            expect(customConnection.models.CustomPasswordResetToken).toBeDefined();

            // Ensure indexes exist (TTL, unique tokenHash, compound userId+usedAt)
            await customConnection.models.CustomPasswordResetToken.syncIndexes();
            const indexes = await customConnection.collection("custom_reset_tokens").indexes();
            const ttlIndex = indexes.find((idx) => idx.key?.expiresAt === 1 && idx.expireAfterSeconds === 0);
            const uniqueTokenIndex = indexes.find((idx) => idx.key?.tokenHash === 1 && idx.unique === true);
            const userUsedIndex = indexes.find((idx) => idx.key?.userId === 1 && idx.key?.usedAt === 1);
            expect(ttlIndex).toBeDefined();
            expect(uniqueTokenIndex).toBeDefined();
            expect(userUsedIndex).toBeDefined();

            // Works with non-ObjectId string userId
            const future = new Date(Date.now() + 60_000);
            const created1 = await store.create({
                userId: "custom-string-user-id-001",
                tokenHash: sha256Hex("token-1"),
                expiresAt: future,
            });
            expect(created1.userId).toBe("custom-string-user-id-001");
            expect(created1.usedAt).toBeNull();

            // Invalidate prior unused tokens for this user
            await store.invalidateUnusedByUserId("custom-string-user-id-001", new Date());
            expect(await store.consumeValidByTokenHash(sha256Hex("token-1"), new Date())).toBeNull();

            // Expired token cannot be consumed
            await store.create({
                userId: "custom-string-user-id-001",
                tokenHash: sha256Hex("token-expired"),
                expiresAt: new Date(Date.now() - 1000),
            });
            expect(await store.consumeValidByTokenHash(sha256Hex("token-expired"), new Date())).toBeNull();

            // Valid token atomic single-use under concurrency
            await store.create({
                userId: "custom-string-user-id-001",
                tokenHash: sha256Hex("token-race"),
                expiresAt: future,
            });

            const now = new Date();
            const [r1, r2] = await Promise.all([
                store.consumeValidByTokenHash(sha256Hex("token-race"), now),
                store.consumeValidByTokenHash(sha256Hex("token-race"), now),
            ]);

            const winners = [r1, r2].filter((item) => item !== null);
            expect(winners).toHaveLength(1);
            expect(winners[0]!.userId).toBe("custom-string-user-id-001");
            expect(winners[0]!.usedAt).not.toBeNull();

            // Replay returns null
            expect(await store.consumeValidByTokenHash(sha256Hex("token-race"), new Date())).toBeNull();
        });
    });
});
