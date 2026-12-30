import { z } from "zod";
import { createDefaultPasswordSchema, createDefaultUserIdSchema } from "../config/defaults.js";

export interface SignupSchemaOptions<TExtraShape extends z.ZodRawShape = Record<never, never>> {
    userIdSchema?: z.ZodType<string>;
    passwordSchema?: z.ZodType<string>;
    extraShape?: TExtraShape;
}

export interface LoginSchemaOptions {
    userIdSchema?: z.ZodType<string>;
    passwordSchema?: z.ZodType<string>;
}

export function createSignupBodySchema(options?: {
    userIdSchema?: z.ZodType<string>;
    passwordSchema?: z.ZodType<string>;
}): z.ZodObject<{
    userId: z.ZodType<string>;
    password: z.ZodType<string>;
}>;
export function createSignupBodySchema<TExtraShape extends z.ZodRawShape>(options: {
    userIdSchema?: z.ZodType<string>;
    passwordSchema?: z.ZodType<string>;
    extraShape: TExtraShape;
}): z.ZodObject<
    {
        userId: z.ZodType<string>;
        password: z.ZodType<string>;
    } & TExtraShape
>;
export function createSignupBodySchema<TExtraShape extends z.ZodRawShape>(options?: SignupSchemaOptions<TExtraShape>) {
    const baseShape = {
        userId: options?.userIdSchema ?? createDefaultUserIdSchema(),
        password: options?.passwordSchema ?? createDefaultPasswordSchema(),
    };

    if (options?.extraShape) {
        return z.object({
            ...baseShape,
            ...options.extraShape,
        });
    }

    return z.object(baseShape);
}

export function createLoginBodySchema(options?: LoginSchemaOptions): z.ZodObject<{
    userId: z.ZodType<string>;
    password: z.ZodType<string>;
}> {
    return z.object({
        userId: options?.userIdSchema ?? z.string().trim().toLowerCase().min(1, "userId is required"),
        password: options?.passwordSchema ?? z.string().min(1, "password is required"),
    });
}

export const BaseSignupBodySchema = createSignupBodySchema();
export const LoginBodySchema = createLoginBodySchema();

export const RefreshBodySchema = z.object({
    refreshToken: z.string().min(1).optional(),
});

export const LogoutBodySchema = z.object({
    refreshToken: z.string().min(1).optional(),
});

export type BaseSignupBody = z.infer<typeof BaseSignupBodySchema>;
export type LoginBody = z.infer<typeof LoginBodySchema>;
export type RefreshBody = z.infer<typeof RefreshBodySchema>;
export type LogoutBody = z.infer<typeof LogoutBodySchema>;
