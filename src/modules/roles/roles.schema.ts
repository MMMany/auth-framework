import { z } from 'zod';
import { openApiRegistry } from '../../shared/openapi/registry.js';
import { ObjectIdSchema } from '../users/users.schema.js';

export const ROLE_CODE_REGEX = /^[A-Z0-9_]{2,64}$/;

export const RoleCodeSchema = z
  .string()
  .trim()
  .toUpperCase()
  .regex(
    ROLE_CODE_REGEX,
    'Role code must be 2-64 characters containing only uppercase letters, digits, or underscores',
  );

const QueryBooleanSchema = z
  .enum(['true', 'false'])
  .default('false')
  .transform((value) => value === 'true')
  .openapi({ type: 'boolean', default: false });

export const RoleIdParamSchema = z
  .object({
    id: ObjectIdSchema,
  })
  .openapi('RoleIdParam');

export const ListRolesQuerySchema = z
  .object({
    page: z.coerce.number().int().min(1).default(1),
    limit: z.coerce.number().int().min(1).max(100).default(20),
    includeDeleted: QueryBooleanSchema,
  })
  .openapi('ListRolesQuery');

export const CreateRoleBodySchema = z
  .object({
    code: RoleCodeSchema,
    name: z.string().trim().min(1, 'name is required').max(100),
    description: z.string().trim().max(500).default(''),
    permissionKeys: z.array(z.string().trim().min(1)).default([]),
  })
  .openapi('CreateRoleRequest');

export const UpdateRoleBodySchema = z
  .object({
    name: z.string().trim().min(1, 'name cannot be empty').max(100).optional(),
    description: z.string().trim().max(500).optional(),
    permissionKeys: z.array(z.string().trim().min(1)).optional(),
  })
  .refine(
    (data) =>
      data.name !== undefined ||
      data.description !== undefined ||
      data.permissionKeys !== undefined,
    {
      message: 'At least one of name, description, or permissionKeys must be provided',
    },
  )
  .openapi('UpdateRoleRequest');

export const DeleteRoleQuerySchema = z
  .object({
    force: QueryBooleanSchema,
  })
  .openapi('DeleteRoleQuery');

export type RoleIdParam = z.infer<typeof RoleIdParamSchema>;
export type ListRolesQuery = z.infer<typeof ListRolesQuerySchema>;
export type CreateRoleBody = z.infer<typeof CreateRoleBodySchema>;
export type UpdateRoleBody = z.infer<typeof UpdateRoleBodySchema>;
export type DeleteRoleQuery = z.infer<typeof DeleteRoleQuerySchema>;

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

const RoleDetailSchema = z
  .object({
    id: z.string(),
    code: z.string(),
    name: z.string(),
    description: z.string(),
    permissionKeys: z.array(z.string()),
    isSystem: z.boolean(),
    deletedAt: z.string().nullable(),
    deletedBy: z.string().nullable(),
    createdAt: z.string(),
    updatedAt: z.string(),
  })
  .openapi('RoleDetail');

const RoleListResponseSchema = z
  .object({
    success: z.literal(true),
    data: z.array(RoleDetailSchema),
    meta: PaginatedResponseMetaSchema,
  })
  .openapi('RoleListResponse');

const RoleDetailResponseSchema = z
  .object({
    success: z.literal(true),
    data: RoleDetailSchema,
    meta: ResponseMetaSchema,
  })
  .openapi('RoleDetailResponse');

const SoftDeleteRoleResponseSchema = z
  .object({
    success: z.literal(true),
    data: z.object({
      id: z.string(),
      code: z.string(),
      deleted: z.literal(true),
      deletedAt: z.string(),
      deletedBy: z.string(),
    }),
    meta: ResponseMetaSchema,
  })
  .openapi('SoftDeleteRoleResponse');

openApiRegistry.registerPath({
  method: 'get',
  path: '/api/v1/roles',
  tags: ['Roles (Admin)'],
  summary: 'List roles with pagination',
  description:
    'Returns paginated roles with optional `includeDeleted` filter. Requires `roles:read`.',
  security: [{ BearerAuth: [] }],
  request: {
    query: ListRolesQuerySchema,
  },
  responses: {
    200: {
      description: 'Paginated role list',
      content: {
        'application/json': {
          schema: RoleListResponseSchema,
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

openApiRegistry.registerPath({
  method: 'get',
  path: '/api/v1/roles/{id}',
  tags: ['Roles (Admin)'],
  summary: 'Get role detail by ID',
  description: 'Returns role metadata and assigned permission keys. Requires `roles:read`.',
  security: [{ BearerAuth: [] }],
  request: {
    params: RoleIdParamSchema,
  },
  responses: {
    200: {
      description: 'Role detail',
      content: {
        'application/json': {
          schema: RoleDetailResponseSchema,
        },
      },
    },
    400: {
      description: 'Invalid ObjectId',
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
    404: {
      description: 'Role not found',
      content: {
        'application/json': {
          schema: ErrorEnvelopeSchema,
        },
      },
    },
  },
});

openApiRegistry.registerPath({
  method: 'post',
  path: '/api/v1/roles',
  tags: ['Roles (Admin)'],
  summary: 'Create a custom role',
  description:
    'Creates a non-system role after validating `permissionKeys` strictly against the latest DB permission snapshot. Requires `roles:create`.',
  security: [{ BearerAuth: [] }],
  request: {
    body: {
      required: true,
      content: {
        'application/json': {
          schema: CreateRoleBodySchema,
        },
      },
    },
  },
  responses: {
    201: {
      description: 'Role created',
      content: {
        'application/json': {
          schema: RoleDetailResponseSchema,
        },
      },
    },
    400: {
      description: 'Validation failed or invalid permission keys',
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
    404: {
      description: 'Permission snapshot not found',
      content: {
        'application/json': {
          schema: ErrorEnvelopeSchema,
        },
      },
    },
    409: {
      description: 'Role code already exists',
      content: {
        'application/json': {
          schema: ErrorEnvelopeSchema,
        },
      },
    },
  },
});

openApiRegistry.registerPath({
  method: 'patch',
  path: '/api/v1/roles/{id}',
  tags: ['Roles (Admin)'],
  summary: 'Update a role',
  description:
    'Updates name, description, and/or permissionKeys (validated against the latest DB permission snapshot) of an active role. Requires `roles:update`.',
  security: [{ BearerAuth: [] }],
  request: {
    params: RoleIdParamSchema,
    body: {
      required: true,
      content: {
        'application/json': {
          schema: UpdateRoleBodySchema,
        },
      },
    },
  },
  responses: {
    200: {
      description: 'Role updated',
      content: {
        'application/json': {
          schema: RoleDetailResponseSchema,
        },
      },
    },
    400: {
      description: 'Validation failed or invalid permission keys',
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
    404: {
      description: 'Role or permission snapshot not found',
      content: {
        'application/json': {
          schema: ErrorEnvelopeSchema,
        },
      },
    },
  },
});

openApiRegistry.registerPath({
  method: 'delete',
  path: '/api/v1/roles/{id}',
  tags: ['Roles (Admin)'],
  summary: 'Soft delete a role',
  description:
    'Soft deletes a non-system role. Blocks deleting system roles (403) and roles assigned to active users unless `force=true` (409). Requires `roles:delete`.',
  security: [{ BearerAuth: [] }],
  request: {
    params: RoleIdParamSchema,
    query: DeleteRoleQuerySchema,
  },
  responses: {
    200: {
      description: 'Role soft deleted',
      content: {
        'application/json': {
          schema: SoftDeleteRoleResponseSchema,
        },
      },
    },
    400: {
      description: 'Invalid ObjectId or query parameter',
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
      description: 'Forbidden or system role protected',
      content: {
        'application/json': {
          schema: ErrorEnvelopeSchema,
        },
      },
    },
    404: {
      description: 'Role not found',
      content: {
        'application/json': {
          schema: ErrorEnvelopeSchema,
        },
      },
    },
    409: {
      description: 'Role is in use by active users',
      content: {
        'application/json': {
          schema: ErrorEnvelopeSchema,
        },
      },
    },
  },
});
