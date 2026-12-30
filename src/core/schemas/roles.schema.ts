import { z } from "zod";
import { PaginationQuerySchema, QueryBooleanSchema, StringIdParamSchema } from "./common.schema.js";

export const ROLE_CODE_REGEX = /^[A-Z0-9_]{2,64}$/;

export const RoleCodeSchema = z
    .string()
    .trim()
    .toUpperCase()
    .regex(
        ROLE_CODE_REGEX,
        "Role code must be 2-64 characters containing only uppercase letters, digits, or underscores",
    );

export const RoleIdParamSchema = StringIdParamSchema;

export const ListRolesQuerySchema = PaginationQuerySchema.extend({
    includeDeleted: QueryBooleanSchema,
});

export const CreateRoleBodySchema = z.object({
    code: RoleCodeSchema,
    name: z.string().trim().min(1, "name is required").max(100),
    description: z.string().trim().max(500).default(""),
    permissionKeys: z.array(z.string().trim().min(1)).default([]),
});

export const UpdateRoleBodySchema = z
    .object({
        name: z.string().trim().min(1, "name cannot be empty").max(100).optional(),
        description: z.string().trim().max(500).optional(),
        permissionKeys: z.array(z.string().trim().min(1)).optional(),
    })
    .refine((data) => data.name !== undefined || data.description !== undefined || data.permissionKeys !== undefined, {
        message: "At least one of name, description, or permissionKeys must be provided",
    });

export const DeleteRoleQuerySchema = z.object({
    force: QueryBooleanSchema,
});

export type RoleIdParam = z.infer<typeof RoleIdParamSchema>;
export type ListRolesQuery = z.infer<typeof ListRolesQuerySchema>;
export type CreateRoleBody = z.infer<typeof CreateRoleBodySchema>;
export type UpdateRoleBody = z.infer<typeof UpdateRoleBodySchema>;
export type DeleteRoleQuery = z.infer<typeof DeleteRoleQuerySchema>;
