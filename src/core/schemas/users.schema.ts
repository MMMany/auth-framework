import { z } from "zod";
import { createDefaultPasswordSchema } from "../config/defaults.js";
import type { BaseListUsersQuery } from "../ports/user.repository.js";
import { PaginationQuerySchema, QueryBooleanSchema, StringIdParamSchema, StringIdSchema } from "./common.schema.js";

export interface ChangePasswordSchemaOptions {
    passwordSchema?: z.ZodType<string>;
}

export function createChangePasswordBodySchema(options?: ChangePasswordSchemaOptions): z.ZodObject<{
    currentPassword: z.ZodString;
    newPassword: z.ZodType<string>;
}> {
    return z.object({
        currentPassword: z.string().min(1, "currentPassword is required"),
        newPassword: options?.passwordSchema ?? createDefaultPasswordSchema(),
    });
}

export const UserStatusSchema = z.enum(["PENDING", "ACTIVE", "REJECTED"]);

export const ChangePasswordBodySchema = createChangePasswordBodySchema();

export const UserIdParamSchema = StringIdParamSchema;

export const UserRoleParamSchema = z.object({
    id: StringIdSchema,
    roleId: StringIdSchema,
});

export const BaseListUsersQuerySchema = PaginationQuerySchema.extend({
    status: UserStatusSchema.optional(),
    search: z.string().trim().min(1).max(100).optional(),
    includeDeleted: QueryBooleanSchema,
});

export const ApprovalBodySchema = z
    .object({
        decision: z.enum(["APPROVE", "REJECT"]),
        reason: z.string().trim().min(1).max(500).optional(),
        roleIds: z.array(StringIdSchema).optional(),
    })
    .superRefine((data, ctx) => {
        if (data.decision === "REJECT" && data.roleIds !== undefined) {
            ctx.addIssue({
                code: "custom",
                path: ["roleIds"],
                message: "roleIds can only be specified when decision is APPROVE",
            });
        }
    });

export const AssignRolesBodySchema = z.object({
    roleIds: z.array(StringIdSchema).min(1, "At least one roleId is required"),
});

export type ChangePasswordBody = z.infer<typeof ChangePasswordBodySchema>;
export type UserIdParam = z.infer<typeof UserIdParamSchema>;
export type UserRoleParam = z.infer<typeof UserRoleParamSchema>;
export type { BaseListUsersQuery };
export type ApprovalBody = z.infer<typeof ApprovalBodySchema>;
export type AssignRolesBody = z.infer<typeof AssignRolesBodySchema>;
