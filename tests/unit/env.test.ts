import { describe, it, expect } from "vitest";
import { loadEnv } from "../../examples/reference-app/src/config/env.js";

const BASE_REQUIRED_ENV = {
    MONGODB_URI: "mongodb://localhost:27017/auth_test",
    JWT_ACCESS_SECRET: "a".repeat(32),
    MAIL_FIXED_DOMAIN: "corp.internal",
};

describe("loadEnv", () => {
    it("parses valid required env including stage NODE_ENV and LOG_LEVEL defaults", () => {
        const env = loadEnv({
            ...BASE_REQUIRED_ENV,
            NODE_ENV: "stage",
            PORT: "3000",
        });

        expect(env.NODE_ENV).toBe("stage");
        expect(env.PORT).toBe(3000);
        expect(env.LOG_LEVEL).toBeUndefined();
        expect(env.JWT_ACCESS_EXPIRES_IN).toBe("15m");
        expect(env.REFRESH_TOKEN_TTL_DAYS).toBe(7);
        expect(env.REFRESH_TOKEN_TRANSPORT).toBe("body");
        expect(env.REFRESH_TOKEN_COOKIE_NAME).toBe("refresh_token");
        expect(env.COOKIE_SECURE).toBe(false);
        expect(env.COOKIE_SAME_SITE).toBe("lax");
        expect(env.ENABLE_EMAIL_PASSWORD_RESET).toBe(false);
        expect(env.MAIL_PROVIDER).toBe("console");
        expect(env.MAIL_FROM).toBe("no-reply@corp.internal");
        expect(env.PASSWORD_RESET_URL_BASE).toBe("http://localhost:3000/reset-password");
        expect(env.PASSWORD_RESET_TOKEN_TTL_MIN).toBe(30);
        expect(env.ENABLE_SWAGGER).toBe(true);
    });

    it("supports all 4 NODE_ENV tiers and parses boolean string flags accurately", () => {
        for (const tier of ["development", "test", "stage", "production"] as const) {
            const env = loadEnv({
                ...BASE_REQUIRED_ENV,
                NODE_ENV: tier,
                LOG_LEVEL: "warn",
                COOKIE_SECURE: "true",
                ENABLE_EMAIL_PASSWORD_RESET: "false",
                ENABLE_SWAGGER: "false",
            });

            expect(env.NODE_ENV).toBe(tier);
            expect(env.LOG_LEVEL).toBe("warn");
            expect(env.COOKIE_SECURE).toBe(true);
            expect(env.ENABLE_EMAIL_PASSWORD_RESET).toBe(false);
            expect(env.ENABLE_SWAGGER).toBe(false);
        }
    });

    it("rejects missing JWT_ACCESS_SECRET or short secret (< 32 chars)", () => {
        expect(() =>
            loadEnv({
                MONGODB_URI: "mongodb://localhost/x",
                JWT_ACCESS_SECRET: "short",
                MAIL_FIXED_DOMAIN: "corp.internal",
            }),
        ).toThrow();

        expect(() =>
            loadEnv({
                MONGODB_URI: "mongodb://localhost/x",
                MAIL_FIXED_DOMAIN: "corp.internal",
            }),
        ).toThrow();
    });

    it("requires MAIL_API_URL when MAIL_PROVIDER=http-api and ENABLE_EMAIL_PASSWORD_RESET=true", () => {
        expect(() =>
            loadEnv({
                ...BASE_REQUIRED_ENV,
                ENABLE_EMAIL_PASSWORD_RESET: "true",
                MAIL_PROVIDER: "http-api",
            }),
        ).toThrow();

        const validHttpMailEnv = loadEnv({
            ...BASE_REQUIRED_ENV,
            ENABLE_EMAIL_PASSWORD_RESET: "true",
            MAIL_PROVIDER: "http-api",
            MAIL_API_URL: "https://mail.corp.internal/api/send",
            MAIL_API_KEY: "api-key-value",
        });
        expect(validHttpMailEnv.MAIL_API_URL).toBe("https://mail.corp.internal/api/send");
        expect(validHttpMailEnv.MAIL_API_KEY).toBe("api-key-value");
    });

    it("rejects invalid NODE_ENV or LOG_LEVEL values", () => {
        expect(() =>
            loadEnv({
                ...BASE_REQUIRED_ENV,
                NODE_ENV: "staging",
            }),
        ).toThrow();

        expect(() =>
            loadEnv({
                ...BASE_REQUIRED_ENV,
                LOG_LEVEL: "verbose",
            }),
        ).toThrow();
    });
});
