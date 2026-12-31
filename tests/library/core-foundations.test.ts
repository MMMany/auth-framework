import jwt from "jsonwebtoken";
import { describe, expect, it } from "vitest";
import {
    DEFAULT_PASSWORD_POLICY,
    DEFAULT_SYSTEM_ROLE_CODES,
    DEFAULT_USER_ID_REGEX,
    createDefaultPasswordSchema,
    createDefaultUserIdSchema,
} from "../../src/core/config/defaults.js";
import type {
    AuthPolicyConfig,
    JwtConfig,
    RefreshCookieConfig,
    RefreshTokenConfig,
    SystemRoleCodesConfig,
} from "../../src/core/config/types.js";
import { AppError, ErrorCode } from "../../src/core/errors/app-error.js";
import { DEFAULT_AUTH_PERMISSIONS } from "../../src/core/rbac/default-permissions.js";
import { noopLogger, type AuthLogger } from "../../src/core/logger/logger.js";
import { redactSensitiveData } from "../../src/core/logger/redact.js";
import { generateRandomToken, sha256Hex } from "../../src/core/security/hash.js";
import {
    signAccessToken,
    verifyAccessToken,
    type AccessTokenPayload,
    type VerifiedAccessToken,
} from "../../src/core/security/jwt.js";
import { DUMMY_PASSWORD_HASH, hashPassword, verifyPassword } from "../../src/core/security/password.js";

describe("core foundations", () => {
    describe("AppError and ErrorCode", () => {
        it("constructs operational AppError preserving statusCode, code, message, details, and all core ErrorCodes", () => {
            const err = new AppError(403, ErrorCode.ROLE_SYSTEM_PROTECTED, "System role cannot be deleted", {
                roleCode: "SUPER_ADMIN",
            });
            expect(err).toBeInstanceOf(Error);
            expect(err).toBeInstanceOf(AppError);
            expect(err.name).toBe("AppError");
            expect(err.statusCode).toBe(403);
            expect(err.code).toBe("ROLE_SYSTEM_PROTECTED");
            expect(err.message).toBe("System role cannot be deleted");
            expect(err.details).toEqual({ roleCode: "SUPER_ADMIN" });
            expect(err.isOperational).toBe(true);
            expect(Object.keys(ErrorCode)).toHaveLength(29);
            expect(ErrorCode.NOT_IMPLEMENTED).toBe("NOT_IMPLEMENTED");
            expect(ErrorCode.AUTH_TOKEN_REUSE_DETECTED).toBe("AUTH_TOKEN_REUSE_DETECTED");
            expect(ErrorCode.USER_SELF_ROLE_LOCKOUT).toBe("USER_SELF_ROLE_LOCKOUT");
            expect(ErrorCode.PERMISSION_INVALID_KEYS).toBe("PERMISSION_INVALID_KEYS");

            // Dead error codes removed
            const codeRecord = ErrorCode as Record<string, string>;
            expect(codeRecord.AUTH_ACCOUNT_REJECTED).toBeUndefined();
            expect(codeRecord.AUTH_REFRESH_TOKEN_INVALID).toBeUndefined();
            expect(codeRecord.AUTH_REFRESH_TOKEN_EXPIRED).toBeUndefined();
            expect(codeRecord.PASSWORD_CURRENT_INVALID).toBeUndefined();
            expect(codeRecord.ROLE_ALREADY_EXISTS).toBeUndefined();
        });

        it("keeps DEFAULT_AUTH_PERMISSIONS descriptions neutral without host-specific org/partname fields", () => {
            for (const item of DEFAULT_AUTH_PERMISSIONS) {
                expect(item.description).not.toMatch(/org|partname/i);
            }
            const usersUpdate = DEFAULT_AUTH_PERMISSIONS.find((item) => item.key === "users:update");
            expect(usersUpdate?.description).toBe("사용자 프로필 정보 수정");
        });
    });

    describe("AuthLogger and noopLogger", () => {
        it("supports all log methods and child() without throwing", () => {
            const logger: AuthLogger = noopLogger;
            const child = logger.child("auth");
            expect(() => {
                logger.debug("debug", { k: 1 });
                logger.info("info");
                logger.warn("warn", { k: 2 });
                logger.error("error", new Error("boom"));
                child.info("child ok");
                child.child("nested").debug("nested ok");
            }).not.toThrow();
        });
    });

    describe("redactSensitiveData", () => {
        it("redacts sensitive keys recursively case-insensitively and guards circular references", () => {
            const created = new Date("2026-12-30T00:00:00.000Z");
            const pattern = /^auth-/i;
            const err = new Error("boom");
            const shared = { tag: "shared", secret: "hidden" };

            const circular: Record<string, unknown> = {
                userId: "alice",
                password: "secret",
                NewPassword: "new-secret",
                currentPassword: "cur-secret",
                passwordHash: "scrypt$...",
                accessToken: "at",
                TOKEN: "tok",
                Authorization: "Bearer xyz",
                cookie: "rt=123",
                secret: "s",
                apiKey: "k",
                created,
                pattern,
                err,
                nested: { refreshToken: "rt", safe: "ok" },
                list: [{ password: "p1" }, shared],
                sharedAgain: shared,
            };
            circular.self = circular;

            const redacted = redactSensitiveData(circular) as Record<string, unknown>;
            expect(redacted.userId).toBe("alice");
            expect(redacted.password).toBe("[REDACTED]");
            expect(redacted.NewPassword).toBe("[REDACTED]");
            expect(redacted.currentPassword).toBe("[REDACTED]");
            expect(redacted.passwordHash).toBe("[REDACTED]");
            expect(redacted.accessToken).toBe("[REDACTED]");
            expect(redacted.TOKEN).toBe("[REDACTED]");
            expect(redacted.Authorization).toBe("[REDACTED]");
            expect(redacted.cookie).toBe("[REDACTED]");
            expect(redacted.secret).toBe("[REDACTED]");
            expect(redacted.apiKey).toBe("[REDACTED]");
            expect(redacted.created).toBe(created);
            expect(redacted.pattern).toBe(pattern);
            expect(redacted.err).toBe(err);
            expect((redacted.nested as Record<string, unknown>).refreshToken).toBe("[REDACTED]");
            expect((redacted.nested as Record<string, unknown>).safe).toBe("ok");
            expect(redacted.self).toBe("[Circular]");

            const list = redacted.list as Array<Record<string, unknown>>;
            expect(list[0].password).toBe("[REDACTED]");
            expect(list[1]).toEqual({ tag: "shared", secret: "[REDACTED]" });
            expect(redacted.sharedAgain).toEqual({ tag: "shared", secret: "[REDACTED]" });
        });
    });

    describe("config types and defaults", () => {
        it("exports default system role codes, userId schema, and password schema preserving existing policy", () => {
            const roleCodes: SystemRoleCodesConfig = { ...DEFAULT_SYSTEM_ROLE_CODES };
            expect(roleCodes).toEqual({ superAdmin: "SUPER_ADMIN", defaultUser: "USER" });
            expect(DEFAULT_USER_ID_REGEX).toEqual(/^[a-z0-9._-]{3,64}$/);
            expect(DEFAULT_PASSWORD_POLICY.minLength).toBe(8);
            expect(DEFAULT_PASSWORD_POLICY.maxLength).toBe(128);

            const userIdSchema = createDefaultUserIdSchema();
            expect(userIdSchema.parse("  Jane.Doe_01  ")).toBe("jane.doe_01");
            expect(userIdSchema.safeParse("ab").success).toBe(false);
            expect(userIdSchema.safeParse("bad@email.com").success).toBe(false);

            const passwordSchema = createDefaultPasswordSchema();
            expect(passwordSchema.safeParse("Password123").success).toBe(true);
            expect(passwordSchema.safeParse("Abcd1234!").success).toBe(true);
            expect(passwordSchema.safeParse("Short1a").success).toBe(false);
            expect(passwordSchema.safeParse("onlyletters").success).toBe(false);
            expect(passwordSchema.safeParse("12345678").success).toBe(false);
            expect(passwordSchema.safeParse(`a1${"x".repeat(127)}`).success).toBe(false);

            const cookieConfig: RefreshCookieConfig = {
                name: "refresh_token",
                path: "/api/v1/auth",
                secure: true,
                sameSite: "lax",
            };
            const refreshConfig: RefreshTokenConfig = {
                ttlDays: 14,
                transport: "cookie",
                cookie: cookieConfig,
            };
            const policy: AuthPolicyConfig<"users:read"> = {
                systemRoleCodes: { defaultUser: "MEMBER" },
                routePermissions: { usersRead: "users:read" },
                userIdSchema,
                passwordSchema,
            };
            expect(refreshConfig.transport).toBe("cookie");
            expect(policy.systemRoleCodes?.defaultUser).toBe("MEMBER");
        });
    });

    describe("security utilities (hash, password, jwt)", () => {
        it("computes deterministic sha256Hex and URL-safe random tokens", () => {
            const digest = sha256Hex("abc");
            expect(digest).toBe(sha256Hex("abc"));
            expect(digest).toMatch(/^[0-9a-f]{64}$/);
            expect(digest).not.toBe(sha256Hex("abcd"));

            const token1 = generateRandomToken(32);
            const token2 = generateRandomToken(32);
            expect(token1).not.toBe(token2);
            expect(token1).toMatch(/^[A-Za-z0-9_-]+$/);
        });

        it("hashes and verifies passwords with scrypt and provides DUMMY_PASSWORD_HASH", async () => {
            const hash = await hashPassword("Abcd1234!");
            expect(hash).toMatch(/^scrypt\$16384\$8\$1\$[0-9a-f]{32}\$[0-9a-f]{128}$/);
            expect(await verifyPassword("Abcd1234!", hash)).toBe(true);
            expect(await verifyPassword("Wrong1234!", hash)).toBe(false);
            expect(await verifyPassword("Abcd1234!", "malformed")).toBe(false);
            expect(DUMMY_PASSWORD_HASH).toMatch(/^scrypt\$16384\$8\$1\$[0-9a-f]{32}\$[0-9a-f]{128}$/);
            expect(await verifyPassword("anything123", DUMMY_PASSWORD_HASH)).toBe(false);
        });

        it("signs and verifies access token with narrow JwtConfig (no AppEnv)", () => {
            const config: JwtConfig = { accessSecret: "x".repeat(32), accessExpiresIn: "15m" };
            const payload: AccessTokenPayload = { sub: "u1", userId: "alice", tv: 2 };
            const token = signAccessToken(payload, config);
            const verified: VerifiedAccessToken = verifyAccessToken(token, config);
            expect(verified).toEqual({ sub: "u1", userId: "alice", tv: 2, type: "access" });
        });

        it("rejects blank JwtConfig.accessSecret or accessExpiresIn synchronously with 500 INTERNAL_SERVER_ERROR", () => {
            try {
                signAccessToken({ sub: "u1", userId: "alice", tv: 0 }, { accessSecret: "   ", accessExpiresIn: "15m" });
                expect.fail("Expected signAccessToken to throw for blank accessSecret");
            } catch (err) {
                expect(err).toBeInstanceOf(AppError);
                expect((err as AppError).statusCode).toBe(500);
                expect((err as AppError).code).toBe(ErrorCode.INTERNAL_SERVER_ERROR);
            }

            try {
                verifyAccessToken("some.jwt.token", { accessSecret: "", accessExpiresIn: "15m" });
                expect.fail("Expected verifyAccessToken to throw for blank accessSecret");
            } catch (err) {
                expect(err).toBeInstanceOf(AppError);
                expect((err as AppError).statusCode).toBe(500);
                expect((err as AppError).code).toBe(ErrorCode.INTERNAL_SERVER_ERROR);
            }

            try {
                signAccessToken(
                    { sub: "u1", userId: "alice", tv: 0 },
                    { accessSecret: "x".repeat(32), accessExpiresIn: "  " },
                );
                expect.fail("Expected signAccessToken to throw for blank accessExpiresIn");
            } catch (err) {
                expect(err).toBeInstanceOf(AppError);
                expect((err as AppError).statusCode).toBe(500);
                expect((err as AppError).code).toBe(ErrorCode.INTERNAL_SERVER_ERROR);
            }
        });

        it("maps TokenExpiredError to 401 AUTH_TOKEN_EXPIRED and invalid tokens to 401 AUTH_TOKEN_INVALID", () => {
            const config: JwtConfig = { accessSecret: "s".repeat(32), accessExpiresIn: "15m" };

            const expiredToken = jwt.sign({ sub: "u1", userId: "alice", tv: 0, type: "access" }, config.accessSecret, {
                algorithm: "HS256",
                expiresIn: -10,
            });
            try {
                verifyAccessToken(expiredToken, config);
                expect.fail("Expected expired token to fail");
            } catch (err) {
                expect(err).toBeInstanceOf(AppError);
                expect((err as AppError).statusCode).toBe(401);
                expect((err as AppError).code).toBe(ErrorCode.AUTH_TOKEN_EXPIRED);
            }

            try {
                verifyAccessToken("not-a-jwt", config);
                expect.fail("Expected malformed token to fail");
            } catch (err) {
                expect(err).toBeInstanceOf(AppError);
                expect((err as AppError).statusCode).toBe(401);
                expect((err as AppError).code).toBe(ErrorCode.AUTH_TOKEN_INVALID);
            }

            const wrongPayloadToken = jwt.sign(
                { sub: "u1", userId: "alice", tv: 0, type: "refresh" },
                config.accessSecret,
                { algorithm: "HS256", expiresIn: "5m" },
            );
            try {
                verifyAccessToken(wrongPayloadToken, config);
                expect.fail("Expected non-access token payload to fail");
            } catch (err) {
                expect(err).toBeInstanceOf(AppError);
                expect((err as AppError).statusCode).toBe(401);
                expect((err as AppError).code).toBe(ErrorCode.AUTH_TOKEN_INVALID);
            }
        });
    });
});
