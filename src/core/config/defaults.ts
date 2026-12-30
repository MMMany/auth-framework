import { z } from "zod";
import type { SystemRoleCodesConfig } from "./types.js";

export const DEFAULT_SYSTEM_ROLE_CODES: Readonly<SystemRoleCodesConfig> = Object.freeze({
    superAdmin: "SUPER_ADMIN",
    defaultUser: "USER",
});

export const DEFAULT_USER_ID_REGEX = /^[a-z0-9._-]{3,64}$/;

export const DEFAULT_PASSWORD_POLICY = Object.freeze({
    minLength: 8,
    maxLength: 128,
    letterRegex: /[A-Za-z]/,
    digitRegex: /\d/,
});

export function createDefaultUserIdSchema(): z.ZodType<string> {
    return z
        .string()
        .trim()
        .toLowerCase()
        .regex(
            DEFAULT_USER_ID_REGEX,
            "userId must be 3-64 characters containing only lowercase letters, numbers, dots, underscores, or hyphens",
        );
}

export function createDefaultPasswordSchema(): z.ZodType<string> {
    return z
        .string()
        .min(
            DEFAULT_PASSWORD_POLICY.minLength,
            `Password must be at least ${DEFAULT_PASSWORD_POLICY.minLength} characters long`,
        )
        .max(
            DEFAULT_PASSWORD_POLICY.maxLength,
            `Password must be at most ${DEFAULT_PASSWORD_POLICY.maxLength} characters long`,
        )
        .regex(DEFAULT_PASSWORD_POLICY.letterRegex, "Password must contain at least one letter")
        .regex(DEFAULT_PASSWORD_POLICY.digitRegex, "Password must contain at least one digit");
}
