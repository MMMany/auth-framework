import { z } from "zod";

export const QueryBooleanSchema = z
    .enum(["true", "false"])
    .default("false")
    .transform((value) => value === "true");

export const PaginationQuerySchema = z.object({
    page: z.coerce.number().int().min(1).default(1),
    limit: z.coerce.number().int().min(1).max(100).default(20),
});

export const StringIdSchema = z.string().trim().min(1, "id is required").max(128);

export const StringIdParamSchema = z.object({
    id: StringIdSchema,
});

export type PaginationQuery = z.infer<typeof PaginationQuerySchema>;
export type StringIdParam = z.infer<typeof StringIdParamSchema>;
