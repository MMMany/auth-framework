import { PassThrough } from "node:stream";
import mongoose from "mongoose";
import request from "supertest";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { createApp } from "../../examples/reference-app/src/app.js";
import { loadEnv, type AppEnv } from "../../examples/reference-app/src/config/env.js";
import { createLogger } from "../../examples/reference-app/src/logger/winston-logger.js";
import { createMailProvider } from "../../examples/reference-app/src/mail/create-mail-provider.js";
import { PERMISSION_CATALOG } from "../../examples/reference-app/src/permissions/catalog.js";
import { initPermissionSnapshot } from "../../examples/reference-app/src/scripts/permissions-init.js";
import { seedInitialRoles } from "../../examples/reference-app/src/scripts/seed-roles.js";
import { createReferenceRepositories } from "../../examples/reference-app/src/users/reference-user.js";
import { AppError, ErrorCode, hashPassword, sha256Hex } from "../../src/core/index.js";
import type { MongooseRefreshTokenStore } from "../../src/mongoose/index.js";
import {
    ConsoleMailProvider,
    HttpMailApiProvider,
    buildDefaultPasswordResetEmail as buildPasswordResetEmail,
    escapeHtml,
    type MailMessage,
    type MailProvider,
} from "../../src/password-reset/index.js";
import { createPasswordResetTokenModel } from "../../src/password-reset/mongoose.js";
import { clearMemoryMongo, startMemoryMongo, stopMemoryMongo } from "../setup/mongo-memory.js";

const {
    models: { UserModel },
} = createReferenceRepositories();
const PasswordResetTokenModel = createPasswordResetTokenModel();

function makeTestEnv(overrides: Record<string, string | undefined> = {}): AppEnv {
    return loadEnv({
        NODE_ENV: "test",
        PORT: "3000",
        MONGODB_URI: "mongodb://localhost:27017/auth_test",
        JWT_ACCESS_SECRET: "s".repeat(32),
        JWT_ACCESS_EXPIRES_IN: "15m",
        REFRESH_TOKEN_TTL_DAYS: "7",
        REFRESH_TOKEN_TRANSPORT: "body",
        REFRESH_TOKEN_COOKIE_NAME: "refresh_token",
        COOKIE_SECURE: "false",
        COOKIE_SAME_SITE: "lax",
        ENABLE_EMAIL_PASSWORD_RESET: "true",
        MAIL_FIXED_DOMAIN: "corp.internal",
        MAIL_PROVIDER: "console",
        MAIL_FROM: "no-reply@corp.internal",
        PASSWORD_RESET_URL_BASE: "https://portal.corp.internal/reset-password",
        PASSWORD_RESET_TOKEN_TTL_MIN: "30",
        ENABLE_SWAGGER: "true",
        ...overrides,
    });
}

function getSetCookies(res: request.Response): string[] {
    const header = res.headers["set-cookie"];
    if (!header) {
        return [];
    }
    return Array.isArray(header) ? header : [header];
}

function extractTokenFromHtml(html: string): string {
    const match = html.match(/token=([A-Za-z0-9_-]+)/);
    if (!match?.[1]) {
        throw new Error(`Reset token not found in email HTML: ${html}`);
    }
    return match[1];
}

async function createUser(
    overrides: {
        userId?: string;
        password?: string;
        org?: string;
        partname?: string;
        status?: "PENDING" | "ACTIVE" | "REJECTED";
        deletedAt?: Date | null;
        roleIds?: mongoose.Types.ObjectId[];
    } = {},
) {
    const passwordHash = await hashPassword(overrides.password ?? "InitialPass123");
    return UserModel.create({
        userId: overrides.userId ?? "jdoe",
        org: overrides.org ?? "ENG",
        partname: overrides.partname ?? "Platform",
        passwordHash,
        status: overrides.status ?? "ACTIVE",
        roleIds: overrides.roleIds ?? [],
        tokenVersion: 0,
        deletedAt: overrides.deletedAt ?? null,
    });
}

describe("Email password reset & MailProvider abstraction", () => {
    let store: MongooseRefreshTokenStore;
    let sentMessages: MailMessage[];
    let mockMailProvider: MailProvider;
    let sendSpy: ReturnType<typeof vi.fn<(message: MailMessage) => Promise<void>>>;

    beforeAll(async () => {
        await startMemoryMongo();
    });

    beforeEach(async () => {
        await clearMemoryMongo();
        await initPermissionSnapshot(PERMISSION_CATALOG);
        await seedInitialRoles();

        store = createReferenceRepositories().refreshTokenStore;
        sentMessages = [];
        sendSpy = vi.fn(async (message: MailMessage) => {
            sentMessages.push(message);
        });
        mockMailProvider = { send: sendSpy };
    });

    afterAll(async () => {
        await stopMemoryMongo();
    });

    describe("Feature toggle disabled (Review Focus #4)", () => {
        it("returns 403 FEATURE_DISABLED on both request and confirm when ENABLE_EMAIL_PASSWORD_RESET=false without DB writes or mail", async () => {
            await createUser({ userId: "jdoe", status: "ACTIVE" });

            const disabledEnv = makeTestEnv({ ENABLE_EMAIL_PASSWORD_RESET: "false" });
            const disabledApp = createApp({
                env: disabledEnv,
                refreshTokenStore: store,
                mailProvider: mockMailProvider,
            });

            const reqRes = await request(disabledApp)
                .post("/api/v1/auth/password-reset/request")
                .send({ userId: "jdoe" });
            expect(reqRes.status).toBe(403);
            expect(reqRes.body).toMatchObject({
                success: false,
                error: { code: ErrorCode.FEATURE_DISABLED },
            });

            const confirmRes = await request(disabledApp)
                .post("/api/v1/auth/password-reset/confirm")
                .send({ token: "any-token", newPassword: "NewPassword123" });
            expect(confirmRes.status).toBe(403);
            expect(confirmRes.body).toMatchObject({
                success: false,
                error: { code: ErrorCode.FEATURE_DISABLED },
            });

            expect(sendSpy).not.toHaveBeenCalled();
            expect(await PasswordResetTokenModel.countDocuments()).toBe(0);
        });
    });

    describe("Happy path, dynamic email derivation, one-time use, and session invalidation", () => {
        it("derives recipient `${userId}@${MAIL_FIXED_DOMAIN}`, sends HTML reset link, resets password once, invalidates all existing sessions, and allows new login", async () => {
            await createUser({ userId: "jdoe", password: "OldPassword123", status: "ACTIVE" });

            const env = makeTestEnv({
                ENABLE_EMAIL_PASSWORD_RESET: "true",
                MAIL_FIXED_DOMAIN: "corp.internal",
                PASSWORD_RESET_URL_BASE: "https://portal.corp.internal/reset-password",
            });
            const app = createApp({
                env,
                refreshTokenStore: store,
                mailProvider: mockMailProvider,
            });

            // Login before password reset to obtain active Access + Refresh tokens
            const loginBefore = await request(app).post("/api/v1/auth/login").send({
                userId: "jdoe",
                password: "OldPassword123",
            });
            expect(loginBefore.status).toBe(200);
            const oldAccessToken: string = loginBefore.body.data.accessToken;
            const oldRefreshToken: string = loginBefore.body.data.refreshToken;

            // Request password reset (with mixed case / whitespace to verify normalization)
            const resetReqRes = await request(app)
                .post("/api/v1/auth/password-reset/request")
                .send({ userId: "  JDoe  " });
            expect(resetReqRes.status).toBe(200);
            expect(resetReqRes.body.success).toBe(true);

            expect(sendSpy).toHaveBeenCalledTimes(1);
            const sent = sentMessages[0];
            expect(sent).toBeDefined();
            expect(sent.to).toBe("jdoe@corp.internal");
            expect(sent.subject.length).toBeGreaterThan(0);
            expect(sent.html).toContain("https://portal.corp.internal/reset-password?token=");
            expect(sent.html).toContain("jdoe");

            const rawToken = extractTokenFromHtml(sent.html);
            const storedDoc = await PasswordResetTokenModel.findOne({
                tokenHash: sha256Hex(rawToken),
            }).lean();
            expect(storedDoc).not.toBeNull();
            expect(storedDoc?.usedAt).toBeNull();

            // Confirm password reset
            const confirmRes = await request(app)
                .post("/api/v1/auth/password-reset/confirm")
                .send({ token: rawToken, newPassword: "NewPassword456" });
            expect(confirmRes.status).toBe(200);
            expect(confirmRes.body.success).toBe(true);

            // Old access token must fail immediately (tokenVersion bumped)
            const meWithOldAccess = await request(app)
                .get("/api/v1/users/me")
                .set("Authorization", `Bearer ${oldAccessToken}`);
            expect(meWithOldAccess.status).toBe(401);

            // Old refresh token must fail (all refresh tokens revoked)
            const refreshWithOld = await request(app)
                .post("/api/v1/auth/refresh")
                .send({ refreshToken: oldRefreshToken });
            expect(refreshWithOld.status).toBe(401);

            // Old password fails login, new password succeeds
            const loginOldPass = await request(app).post("/api/v1/auth/login").send({
                userId: "jdoe",
                password: "OldPassword123",
            });
            expect(loginOldPass.status).toBe(401);

            const loginNewPass = await request(app).post("/api/v1/auth/login").send({
                userId: "jdoe",
                password: "NewPassword456",
            });
            expect(loginNewPass.status).toBe(200);
            expect(loginNewPass.body.data.accessToken).toBeTypeOf("string");

            // Reusing the same token must fail with 400 PASSWORD_RESET_TOKEN_INVALID
            const reuseRes = await request(app)
                .post("/api/v1/auth/password-reset/confirm")
                .send({ token: rawToken, newPassword: "AnotherPassword789" });
            expect(reuseRes.status).toBe(400);
            expect(reuseRes.body).toMatchObject({
                success: false,
                error: { code: ErrorCode.PASSWORD_RESET_TOKEN_INVALID },
            });
        });

        it("rejects unknown and expired reset tokens with 400 PASSWORD_RESET_TOKEN_INVALID", async () => {
            const user = await createUser({ userId: "expire.user", status: "ACTIVE" });
            const env = makeTestEnv({ ENABLE_EMAIL_PASSWORD_RESET: "true" });
            const app = createApp({
                env,
                refreshTokenStore: store,
                mailProvider: mockMailProvider,
            });

            const unknownRes = await request(app)
                .post("/api/v1/auth/password-reset/confirm")
                .send({ token: "unknown-reset-token", newPassword: "NewPassword123" });
            expect(unknownRes.status).toBe(400);
            expect(unknownRes.body.error.code).toBe(ErrorCode.PASSWORD_RESET_TOKEN_INVALID);

            // Create an expired token directly
            const expiredRawToken = "expired-token-value-12345";
            await PasswordResetTokenModel.create({
                userId: user._id.toString(),
                tokenHash: sha256Hex(expiredRawToken),
                usedAt: null,
                expiresAt: new Date(Date.now() - 10_000),
            });

            const expiredRes = await request(app)
                .post("/api/v1/auth/password-reset/confirm")
                .send({ token: expiredRawToken, newPassword: "NewPassword123" });
            expect(expiredRes.status).toBe(400);
            expect(expiredRes.body.error.code).toBe(ErrorCode.PASSWORD_RESET_TOKEN_INVALID);

            // Token issued before user was soft-deleted must also be rejected
            await request(app).post("/api/v1/auth/password-reset/request").send({ userId: "expire.user" });
            const issuedBeforeDelete = extractTokenFromHtml(sentMessages[0].html);
            await UserModel.updateOne({ _id: user._id }, { $set: { deletedAt: new Date() } });

            const deletedUserConfirm = await request(app)
                .post("/api/v1/auth/password-reset/confirm")
                .send({ token: issuedBeforeDelete, newPassword: "NewPassword123" });
            expect(deletedUserConfirm.status).toBe(400);
            expect(deletedUserConfirm.body.error.code).toBe(ErrorCode.PASSWORD_RESET_TOKEN_INVALID);
        });

        it("invalidates previous unused tokens when a new reset is requested and prevents concurrent double-use atomically", async () => {
            await createUser({ userId: "multi.reset", status: "ACTIVE" });
            const env = makeTestEnv({ ENABLE_EMAIL_PASSWORD_RESET: "true" });
            const app = createApp({
                env,
                refreshTokenStore: store,
                mailProvider: mockMailProvider,
            });

            // First request
            const req1 = await request(app).post("/api/v1/auth/password-reset/request").send({ userId: "multi.reset" });
            expect(req1.status).toBe(200);
            const token1 = extractTokenFromHtml(sentMessages[0].html);

            // Second request invalidates token1
            const req2 = await request(app).post("/api/v1/auth/password-reset/request").send({ userId: "multi.reset" });
            expect(req2.status).toBe(200);
            const token2 = extractTokenFromHtml(sentMessages[1].html);
            expect(token2).not.toBe(token1);

            const useOldTokenRes = await request(app)
                .post("/api/v1/auth/password-reset/confirm")
                .send({ token: token1, newPassword: "NewPassword123" });
            expect(useOldTokenRes.status).toBe(400);
            expect(useOldTokenRes.body.error.code).toBe(ErrorCode.PASSWORD_RESET_TOKEN_INVALID);

            // Concurrent confirm calls with token2: exactly one succeeds (200) and one fails (400)
            const [resA, resB] = await Promise.all([
                request(app)
                    .post("/api/v1/auth/password-reset/confirm")
                    .send({ token: token2, newPassword: "ConcurrentPass1" }),
                request(app)
                    .post("/api/v1/auth/password-reset/confirm")
                    .send({ token: token2, newPassword: "ConcurrentPass2" }),
            ]);

            const statuses = [resA.status, resB.status].sort((a, b) => a - b);
            expect(statuses).toEqual([200, 400]);
            const failedRes = resA.status === 400 ? resA : resB;
            expect(failedRes.body.error.code).toBe(ErrorCode.PASSWORD_RESET_TOKEN_INVALID);
        });

        it("clears refresh cookie in cookie transport mode when password reset is confirmed", async () => {
            await createUser({ userId: "cookie.reset", status: "ACTIVE" });
            const cookieEnv = makeTestEnv({
                ENABLE_EMAIL_PASSWORD_RESET: "true",
                REFRESH_TOKEN_TRANSPORT: "cookie",
                REFRESH_TOKEN_COOKIE_NAME: "corp_rt",
            });
            const cookieApp = createApp({
                env: cookieEnv,
                refreshTokenStore: store,
                mailProvider: mockMailProvider,
            });

            await request(cookieApp).post("/api/v1/auth/password-reset/request").send({ userId: "cookie.reset" });
            const token = extractTokenFromHtml(sentMessages[0].html);

            const confirmRes = await request(cookieApp)
                .post("/api/v1/auth/password-reset/confirm")
                .send({ token, newPassword: "NewCookiePass123" });
            expect(confirmRes.status).toBe(200);
            const cleared = getSetCookies(confirmRes).find((c) => c.startsWith("corp_rt="));
            expect(cleared).toBeDefined();
            expect(cleared).toContain("Path=/api/v1/auth");
            expect(cleared).toMatch(/Expires=Thu, 01 Jan 1970 00:00:00 GMT|Max-Age=0/);
        });
    });

    describe("Account enumeration protection (Review Focus #4)", () => {
        it("returns the exact same 200 OK payload without sending mail or storing tokens for non-existent, PENDING, REJECTED, and soft-deleted accounts", async () => {
            await createUser({ userId: "active.user", status: "ACTIVE" });
            await createUser({ userId: "pending.user", status: "PENDING" });
            await createUser({ userId: "rejected.user", status: "REJECTED" });
            await createUser({
                userId: "deleted.user",
                status: "ACTIVE",
                deletedAt: new Date(),
            });

            const env = makeTestEnv({ ENABLE_EMAIL_PASSWORD_RESET: "true" });
            const app = createApp({
                env,
                refreshTokenStore: store,
                mailProvider: mockMailProvider,
            });

            // Non-eligible accounts first
            const nonEligibleIds = ["ghost.user", "pending.user", "rejected.user", "deleted.user"];
            const nonEligibleResponses = [];
            for (const userId of nonEligibleIds) {
                const res = await request(app).post("/api/v1/auth/password-reset/request").send({ userId });
                expect(res.status).toBe(200);
                nonEligibleResponses.push(res.body);
            }

            expect(sendSpy).toHaveBeenCalledTimes(0);
            expect(await PasswordResetTokenModel.countDocuments()).toBe(0);

            // Eligible ACTIVE account
            const activeRes = await request(app)
                .post("/api/v1/auth/password-reset/request")
                .send({ userId: "active.user" });
            expect(activeRes.status).toBe(200);
            expect(sendSpy).toHaveBeenCalledTimes(1);
            expect(await PasswordResetTokenModel.countDocuments()).toBe(1);

            // Verify identical response shape & data payload (ignoring per-request requestId)
            for (const body of nonEligibleResponses) {
                expect({ success: body.success, data: body.data }).toEqual({
                    success: activeRes.body.success,
                    data: activeRes.body.data,
                });
            }
        });
    });

    describe("Email template, MailProvider implementations & OpenAPI", () => {
        it("HTML-escapes special characters in buildPasswordResetEmail and escapeHtml", () => {
            expect(escapeHtml(`<script>alert("x" & 'y')</script>`)).toBe(
                "&lt;script&gt;alert(&quot;x&quot; &amp; &#39;y&#39;)&lt;/script&gt;",
            );

            const rendered = buildPasswordResetEmail({
                userId: "bad<script>user",
                resetUrl: 'https://portal.corp.internal/reset?token=abc&mode="fast"',
                expiresInMinutes: 30,
            });

            expect(rendered.subject.length).toBeGreaterThan(0);
            expect(rendered.html).toContain("bad&lt;script&gt;user");
            expect(rendered.html).not.toContain("<script>");
            expect(rendered.html).toContain("https://portal.corp.internal/reset?token=abc&amp;mode=&quot;fast&quot;");
            expect(rendered.html).toContain("30");
        });

        it('ConsoleMailProvider logs via logger.child("mail") without using console.log', async () => {
            const stream = new PassThrough();
            let output = "";
            stream.on("data", (chunk: Buffer) => {
                output += chunk.toString("utf8");
            });

            const logger = createLogger({
                nodeEnv: "production",
                logLevel: "info",
                stream,
            });
            const consoleLogSpy = vi.spyOn(console, "log").mockImplementation(() => undefined);

            try {
                const provider = new ConsoleMailProvider(logger);
                await provider.send({
                    to: "jdoe@corp.internal",
                    subject: "Password Reset",
                    html: "<p>Reset link</p>",
                });

                expect(consoleLogSpy).not.toHaveBeenCalled();
                expect(output).toContain("[I][mail]");
                expect(output).toContain("jdoe@corp.internal");
                expect(output).toContain("Password Reset");
            } finally {
                consoleLogSpy.mockRestore();
            }
        });

        it("HttpMailApiProvider sends POST JSON payload with optional Bearer token and throws AppError(502) on non-2xx", async () => {
            const logger = createLogger({ nodeEnv: "test" });
            const fetchMock = vi
                .fn<typeof globalThis.fetch>()
                .mockResolvedValue(new Response(JSON.stringify({ queued: true }), { status: 202 }));

            const provider = new HttpMailApiProvider({
                apiUrl: "https://mail-api.corp.internal/v1/send",
                apiKey: "secret-api-key",
                from: "no-reply@corp.internal",
                logger,
                fetchImpl: fetchMock,
            });

            await provider.send({
                to: "jdoe@corp.internal",
                subject: "Reset your password",
                html: "<p>Click here</p>",
            });

            expect(fetchMock).toHaveBeenCalledTimes(1);
            const [calledUrl, calledInit] = fetchMock.mock.calls[0];
            expect(calledUrl).toBe("https://mail-api.corp.internal/v1/send");
            expect(calledInit?.method).toBe("POST");
            expect(calledInit?.headers).toEqual({
                "Content-Type": "application/json",
                Authorization: "Bearer secret-api-key",
            });
            expect(JSON.parse(String(calledInit?.body))).toEqual({
                from: "no-reply@corp.internal",
                to: "jdoe@corp.internal",
                subject: "Reset your password",
                html: "<p>Click here</p>",
            });

            // Without API key -> omits Authorization header
            const noKeyFetch = vi.fn<typeof globalThis.fetch>().mockResolvedValue(new Response("", { status: 200 }));
            const providerNoKey = new HttpMailApiProvider({
                apiUrl: "https://mail-api.corp.internal/v1/send",
                from: "no-reply@corp.internal",
                logger,
                fetchImpl: noKeyFetch,
            });
            await providerNoKey.send({
                to: "jdoe@corp.internal",
                subject: "Subj",
                html: "<p>Body</p>",
            });
            expect(noKeyFetch.mock.calls[0][1]?.headers).toEqual({
                "Content-Type": "application/json",
            });

            // Non-2xx response -> throws AppError(502)
            const failFetch = vi
                .fn<typeof globalThis.fetch>()
                .mockResolvedValue(new Response("Upstream gateway error", { status: 503 }));
            const failingProvider = new HttpMailApiProvider({
                apiUrl: "https://mail-api.corp.internal/v1/send",
                from: "no-reply@corp.internal",
                logger,
                fetchImpl: failFetch,
            });

            await expect(
                failingProvider.send({
                    to: "jdoe@corp.internal",
                    subject: "Subj",
                    html: "<p>Body</p>",
                }),
            ).rejects.toSatisfy((err: unknown) => err instanceof AppError && err.statusCode === 502);
        });

        it("createMailProvider selects ConsoleMailProvider or HttpMailApiProvider from env", () => {
            const logger = createLogger({ nodeEnv: "test" });
            const consoleEnv = makeTestEnv({ MAIL_PROVIDER: "console" });
            expect(createMailProvider(consoleEnv, logger)).toBeInstanceOf(ConsoleMailProvider);

            const httpEnv = makeTestEnv({
                MAIL_PROVIDER: "http-api",
                MAIL_API_URL: "https://mail-api.corp.internal/v1/send",
                MAIL_API_KEY: "test-key",
            });
            expect(createMailProvider(httpEnv, logger)).toBeInstanceOf(HttpMailApiProvider);
        });

        it("registers password-reset paths in OpenAPI document", async () => {
            const env = makeTestEnv();
            const app = createApp({ env, refreshTokenStore: store, mailProvider: mockMailProvider });
            const res = await request(app).get("/api-docs.json");

            expect(res.status).toBe(200);
            expect(res.body.paths["/api/v1/auth/password-reset/request"]?.post).toBeDefined();
            expect(res.body.paths["/api/v1/auth/password-reset/confirm"]?.post).toBeDefined();
        });
    });
});
