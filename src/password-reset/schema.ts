import { z } from "zod";
import { createDefaultPasswordSchema } from "../core/config/defaults.js";

export interface PasswordResetRequestSchemaOptions {
    userIdSchema?: z.ZodType<string>;
}

export function createPasswordResetRequestBodySchema(options?: PasswordResetRequestSchemaOptions): z.ZodObject<{
    userId: z.ZodType<string>;
}> {
    return z.object({
        userId: options?.userIdSchema ?? z.string().trim().toLowerCase().min(1, "userId is required"),
    });
}

export function createPasswordResetConfirmBodySchema(passwordSchema?: z.ZodType<string>): z.ZodObject<{
    token: z.ZodType<string>;
    newPassword: z.ZodType<string>;
}> {
    return z.object({
        token: z.string().trim().min(1, "token is required"),
        newPassword: passwordSchema ?? createDefaultPasswordSchema(),
    });
}

export const PasswordResetRequestBodySchema = createPasswordResetRequestBodySchema();
export const PasswordResetConfirmBodySchema = createPasswordResetConfirmBodySchema();

export type PasswordResetRequestBody = z.infer<typeof PasswordResetRequestBodySchema>;
export type PasswordResetConfirmBody = z.infer<typeof PasswordResetConfirmBodySchema>;
