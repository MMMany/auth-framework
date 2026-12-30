import { z } from "zod";

const emptyToUndefined = (value: unknown): unknown => {
    if (typeof value === "string" && value.trim() === "") {
        return undefined;
    }
    return value;
};

const booleanFromEnv = (defaultValue: boolean) =>
    z.preprocess((value) => {
        if (value === undefined || value === null) {
            return defaultValue;
        }
        if (typeof value === "boolean") {
            return value;
        }
        if (typeof value === "string") {
            const normalized = value.trim().toLowerCase();
            if (normalized === "") {
                return defaultValue;
            }
            if (normalized === "true" || normalized === "1") {
                return true;
            }
            if (normalized === "false" || normalized === "0") {
                return false;
            }
        }
        return value;
    }, z.boolean());

const envSchema = z
    .object({
        NODE_ENV: z.enum(["development", "test", "stage", "production"]).default("development"),
        PORT: z.coerce.number().int().min(1).max(65535).default(3000),
        LOG_LEVEL: z.preprocess(emptyToUndefined, z.enum(["error", "warn", "info", "debug", "silent"]).optional()),
        MONGODB_URI: z.string().min(1, "MONGODB_URI is required"),
        JWT_ACCESS_SECRET: z.string().min(32, "JWT_ACCESS_SECRET must be at least 32 characters long"),
        JWT_ACCESS_EXPIRES_IN: z.string().min(1).default("15m"),
        REFRESH_TOKEN_TTL_DAYS: z.coerce.number().int().positive().default(7),
        REFRESH_TOKEN_TRANSPORT: z.enum(["body", "cookie"]).default("body"),
        REFRESH_TOKEN_COOKIE_NAME: z.string().min(1).default("refresh_token"),
        COOKIE_SECURE: booleanFromEnv(false),
        COOKIE_SAME_SITE: z.enum(["strict", "lax", "none"]).default("lax"),
        ENABLE_EMAIL_PASSWORD_RESET: booleanFromEnv(false),
        MAIL_FIXED_DOMAIN: z.string().min(1, "MAIL_FIXED_DOMAIN is required"),
        MAIL_PROVIDER: z.enum(["console", "http-api"]).default("console"),
        MAIL_API_URL: z.preprocess(emptyToUndefined, z.string().url().optional()),
        MAIL_API_KEY: z.preprocess(emptyToUndefined, z.string().min(1).optional()),
        MAIL_FROM: z.string().min(1).default("no-reply@corp.internal"),
        PASSWORD_RESET_URL_BASE: z.string().url().default("http://localhost:3000/reset-password"),
        PASSWORD_RESET_TOKEN_TTL_MIN: z.coerce.number().int().positive().default(30),
        ENABLE_SWAGGER: booleanFromEnv(true),
    })
    .superRefine((data, ctx) => {
        if (data.ENABLE_EMAIL_PASSWORD_RESET && data.MAIL_PROVIDER === "http-api" && !data.MAIL_API_URL) {
            ctx.addIssue({
                code: "custom",
                path: ["MAIL_API_URL"],
                message: "MAIL_API_URL is required when ENABLE_EMAIL_PASSWORD_RESET=true and MAIL_PROVIDER=http-api",
            });
        }
    });

export type AppEnv = z.infer<typeof envSchema>;

export function loadEnv(raw: NodeJS.ProcessEnv = process.env): AppEnv {
    return envSchema.parse(raw);
}
