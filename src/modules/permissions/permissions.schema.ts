import { z } from 'zod';
import { openApiRegistry } from '../../shared/openapi/registry.js';

export const ListPermissionSnapshotsQuerySchema = z
  .object({
    page: z.coerce.number().int().min(1).default(1),
    limit: z.coerce.number().int().min(1).max(100).default(20),
  })
  .openapi('ListPermissionSnapshotsQuery');

export type ListPermissionSnapshotsQuery = z.infer<typeof ListPermissionSnapshotsQuerySchema>;

const ResponseMetaSchema = z.object({
  requestId: z.string().optional(),
});

const PaginatedResponseMetaSchema = ResponseMetaSchema.extend({
  page: z.number().int(),
  limit: z.number().int(),
  total: z.number().int(),
  totalPages: z.number().int(),
});

const ErrorEnvelopeSchema = z.object({
  success: z.literal(false),
  error: z.object({
    code: z.string(),
    message: z.string(),
    details: z.unknown().optional(),
  }),
  meta: ResponseMetaSchema,
});

const PermissionItemSchema = z
  .object({
    key: z.string(),
    resource: z.string(),
    action: z.string(),
    description: z.string(),
    category: z.string(),
  })
  .openapi('PermissionItem');

const PermissionSnapshotDetailSchema = z
  .object({
    version: z.number().int(),
    checksum: z.string(),
    note: z.string(),
    createdAt: z.string(),
    permissions: z.array(PermissionItemSchema),
  })
  .openapi('PermissionSnapshotDetail');

const LatestPermissionsResponseSchema = z
  .object({
    success: z.literal(true),
    data: PermissionSnapshotDetailSchema,
    meta: ResponseMetaSchema,
  })
  .openapi('LatestPermissionsResponse');

const PermissionSnapshotListResponseSchema = z
  .object({
    success: z.literal(true),
    data: z.array(PermissionSnapshotDetailSchema),
    meta: PaginatedResponseMetaSchema,
  })
  .openapi('PermissionSnapshotListResponse');

openApiRegistry.registerPath({
  method: 'get',
  path: '/api/v1/permissions',
  tags: ['Permissions (Admin)'],
  summary: 'Get latest DB permission snapshot',
  description:
    'Returns the latest append-only permission snapshot stored in MongoDB. Requires `permissions:read`.',
  security: [{ BearerAuth: [] }],
  responses: {
    200: {
      description: 'Latest permission snapshot',
      content: {
        'application/json': {
          schema: LatestPermissionsResponseSchema,
        },
      },
    },
    401: {
      description: 'Unauthorized',
      content: {
        'application/json': {
          schema: ErrorEnvelopeSchema,
        },
      },
    },
    403: {
      description: 'Forbidden',
      content: {
        'application/json': {
          schema: ErrorEnvelopeSchema,
        },
      },
    },
    404: {
      description: 'Permission snapshot not found',
      content: {
        'application/json': {
          schema: ErrorEnvelopeSchema,
        },
      },
    },
  },
});

openApiRegistry.registerPath({
  method: 'get',
  path: '/api/v1/permissions/snapshots',
  tags: ['Permissions (Admin)'],
  summary: 'List permission snapshot history',
  description:
    'Returns paginated permission snapshots sorted by version descending. Requires `permissions:read`.',
  security: [{ BearerAuth: [] }],
  request: {
    query: ListPermissionSnapshotsQuerySchema,
  },
  responses: {
    200: {
      description: 'Paginated permission snapshot history',
      content: {
        'application/json': {
          schema: PermissionSnapshotListResponseSchema,
        },
      },
    },
    400: {
      description: 'Validation failed',
      content: {
        'application/json': {
          schema: ErrorEnvelopeSchema,
        },
      },
    },
    401: {
      description: 'Unauthorized',
      content: {
        'application/json': {
          schema: ErrorEnvelopeSchema,
        },
      },
    },
    403: {
      description: 'Forbidden',
      content: {
        'application/json': {
          schema: ErrorEnvelopeSchema,
        },
      },
    },
  },
});
