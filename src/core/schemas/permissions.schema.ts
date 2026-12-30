import { z } from "zod";
import { PaginationQuerySchema } from "./common.schema.js";

export const ListPermissionSnapshotsQuerySchema = PaginationQuerySchema;

export type ListPermissionSnapshotsQuery = z.infer<typeof ListPermissionSnapshotsQuerySchema>;
