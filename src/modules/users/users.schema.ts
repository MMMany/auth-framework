import { z } from 'zod';
import { openApiRegistry } from '../../shared/openapi/registry.js';
import { PasswordSchema } from '../auth/auth.schema.js';

export const OBJECT_ID_REGEX = /^[0-9a-fA-F]{24}$/;

export const ObjectIdSchema = z
  .string()
  .regex(OBJECT_ID_REGEX, 'Must be a valid 24-character hexadecimal ObjectId');

export const ChangeMyPasswordBodySchema = z
  .object({
    currentPassword: z.string().min(1, 'currentPassword is required'),
    newPassword: PasswordSchema,
  })
  .openapi('ChangeMyPasswordRequest');

export const UserIdParamSchema = z
  .object({
    id: ObjectIdSchema,
  })
  .openapi('UserIdParam');

export const UserRoleParamSchema = z
  .object({
    id: ObjectIdSchema,
    roleId: ObjectIdSchema,
  })
  .openapi('UserRoleParam');

const QueryBooleanSchema = z
  .enum(['true', 'false'])
  .default('false')
  .transform((value) => value === 'true')
  .openapi({ type: 'boolean', default: false });

export const ListUsersQuerySchema = z
  .object({
    page: z.coerce.number().int().min(1).default(1),
    limit: z.coerce.number().int().min(1).max(100).default(20),
    status: z.enum(['PENDING', 'ACTIVE', 'REJECTED']).optional(),
    org: z.string().trim().min(1).max(100).optional(),
    partname: z.string().trim().min(1).max(100).optional(),
    search: z.string().trim().min(1).max(100).optional(),
    includeDeleted: QueryBooleanSchema,
  })
  .openapi('ListUsersQuery');

export const ApprovalBodySchema = z
  .object({
    decision: z.enum(['APPROVE', 'REJECT']),
    reason: z.string().trim().min(1).max(500).optional(),
    roleIds: z.array(ObjectIdSchema).optional(),
  })
  .superRefine((data, ctx) => {
    if (data.decision === 'REJECT' && data.roleIds !== undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['roleIds'],
        message: 'roleIds can only be specified when decision is APPROVE',
      });
    }
  })
  .openapi('UserApprovalRequest');

export const UpdateUserBodySchema = z
  .object({
    org: z.string().trim().min(1, 'org cannot be empty').max(100).optional(),
    partname: z.string().trim().min(1, 'partname cannot be empty').max(100).optional(),
  })
  .refine((data) => data.org !== undefined || data.partname !== undefined, {
    message: 'At least one of org or partname must be provided',
  })
  .openapi('UpdateUserRequest');

export const AssignRolesBodySchema = z
  .object({
    roleIds: z.array(ObjectIdSchema).min(1, 'At least one roleId is required'),
  })
  .openapi('AssignUserRolesRequest');

export type ChangeMyPasswordBody = z.infer<typeof ChangeMyPasswordBodySchema>;
export type UserIdParam = z.infer<typeof UserIdParamSchema>;
export type UserRoleParam = z.infer<typeof UserRoleParamSchema>;
export type ListUsersQuery = z.infer<typeof ListUsersQuerySchema>;
export type ApprovalBody = z.infer<typeof ApprovalBodySchema>;
export type UpdateUserBody = z.infer<typeof UpdateUserBodySchema>;
export type AssignRolesBody = z.infer<typeof AssignRolesBodySchema>;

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

const UserProfileSchema = z
  .object({
    id: z.string(),
    userId: z.string(),
    org: z.string(),
    partname: z.string(),
    status: z.enum(['PENDING', 'ACTIVE', 'REJECTED']),
    roles: z.array(z.string()),
    permissions: z.array(z.string()),
    createdAt: z.string(),
    updatedAt: z.string(),
  })
  .openapi('UserProfile');

const AdminUserRoleSummarySchema = z
  .object({
    id: z.string(),
    code: z.string(),
    name: z.string(),
    isSystem: z.boolean(),
  })
  .openapi('AdminUserRoleSummary');

const AdminUserDetailSchema = z
  .object({
    id: z.string(),
    userId: z.string(),
    org: z.string(),
    partname: z.string(),
    status: z.enum(['PENDING', 'ACTIVE', 'REJECTED']),
    rejectedReason: z.string().nullable(),
    approvedBy: z.string().nullable(),
    approvedAt: z.string().nullable(),
    roleIds: z.array(z.string()),
    roles: z.array(AdminUserRoleSummarySchema),
    deletedAt: z.string().nullable(),
    deletedBy: z.string().nullable(),
    createdAt: z.string(),
    updatedAt: z.string(),
  })
  .openapi('AdminUserDetail');

const MyProfileResponseSchema = z
  .object({
    success: z.literal(true),
    data: UserProfileSchema,
    meta: ResponseMetaSchema,
  })
  .openapi('MyProfileResponse');

const ChangeMyPasswordResponseSchema = z
  .object({
    success: z.literal(true),
    data: z.object({
      passwordChanged: z.literal(true),
    }),
    meta: ResponseMetaSchema,
  })
  .openapi('ChangeMyPasswordResponse');

const AdminUserListResponseSchema = z
  .object({
    success: z.literal(true),
    data: z.array(AdminUserDetailSchema),
    meta: PaginatedResponseMetaSchema,
  })
  .openapi('AdminUserListResponse');

const AdminUserDetailResponseSchema = z
  .object({
    success: z.literal(true),
    data: AdminUserDetailSchema,
    meta: ResponseMetaSchema,
  })
  .openapi('AdminUserDetailResponse');

const SoftDeleteUserResponseSchema = z
  .object({
    success: z.literal(true),
    data: z.object({
      id: z.string(),
      userId: z.string(),
      deleted: z.literal(true),
      deletedAt: z.string(),
      deletedBy: z.string(),
    }),
    meta: ResponseMetaSchema,
  })
  .openapi('SoftDeleteUserResponse');

// Self-service OpenAPI registrations
openApiRegistry.registerPath({
  method: 'get',
  path: '/api/v1/users/me',
  tags: ['Users (Self-Service)'],
  summary: 'Get authenticated user profile',
  description:
    'Returns the authenticated user profile including active roles and effective permissions.',
  security: [{ BearerAuth: [] }],
  responses: {
    200: {
      description: 'User profile',
      content: {
        'application/json': {
          schema: MyProfileResponseSchema,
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
  },
});

openApiRegistry.registerPath({
  method: 'patch',
  path: '/api/v1/users/me/password',
  tags: ['Users (Self-Service)'],
  summary: 'Change own password',
  description:
    'Updates the authenticated user password, increments tokenVersion, and revokes all refresh tokens.',
  security: [{ BearerAuth: [] }],
  request: {
    body: {
      required: true,
      content: {
        'application/json': {
          schema: ChangeMyPasswordBodySchema,
        },
      },
    },
  },
  responses: {
    200: {
      description: 'Password changed',
      content: {
        'application/json': {
          schema: ChangeMyPasswordResponseSchema,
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
      description: 'Unauthorized or invalid current password',
      content: {
        'application/json': {
          schema: ErrorEnvelopeSchema,
        },
      },
    },
  },
});

// Admin user management OpenAPI registrations
openApiRegistry.registerPath({
  method: 'get',
  path: '/api/v1/users',
  tags: ['Users (Admin)'],
  summary: 'List users with pagination and filters',
  description:
    'Returns paginated users filtered by status, org, partname, search query, and includeDeleted flag. Requires `users:read`.',
  security: [{ BearerAuth: [] }],
  request: {
    query: ListUsersQuerySchema,
  },
  responses: {
    200: {
      description: 'Paginated user list',
      content: {
        'application/json': {
          schema: AdminUserListResponseSchema,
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
  path: '/api/v1/users/{id}',
  tags: ['Users (Admin)'],
  summary: 'Get user detail by ID',
  description:
    'Returns detailed user metadata with resolved active roles. Requires `users:read`.',
  security: [{ BearerAuth: [] }],
  request: {
    params: UserIdParamSchema,
  },
  responses: {
    200: {
      description: 'User detail',
      content: {
        'application/json': {
          schema: AdminUserDetailResponseSchema,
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
      description: 'User not found',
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
  path: '/api/v1/users/{id}/approval',
  tags: ['Users (Admin)'],
  summary: 'Approve or reject user registration',
  description:
    'Transitions PENDING/REJECTED users to ACTIVE (assigning default USER role if roleIds omitted) or PENDING users to REJECTED. Requires `users:approve`.',
  security: [{ BearerAuth: [] }],
  request: {
    params: UserIdParamSchema,
    body: {
      required: true,
      content: {
        'application/json': {
          schema: ApprovalBodySchema,
        },
      },
    },
  },
  responses: {
    200: {
      description: 'User approval status updated',
      content: {
        'application/json': {
          schema: AdminUserDetailResponseSchema,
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
    404: {
      description: 'User or role not found',
      content: {
        'application/json': {
          schema: ErrorEnvelopeSchema,
        },
      },
    },
    409: {
      description: 'Invalid status transition',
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
  path: '/api/v1/users/{id}',
  tags: ['Users (Admin)'],
  summary: 'Update user organization or partname',
  description: 'Updates `org` and/or `partname` for an active (non-deleted) user. Requires `users:update`.',
  security: [{ BearerAuth: [] }],
  request: {
    params: UserIdParamSchema,
    body: {
      required: true,
      content: {
        'application/json': {
          schema: UpdateUserBodySchema,
        },
      },
    },
  },
  responses: {
    200: {
      description: 'User updated',
      content: {
        'application/json': {
          schema: AdminUserDetailResponseSchema,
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
    404: {
      description: 'User not found',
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
  path: '/api/v1/users/{id}',
  tags: ['Users (Admin)'],
  summary: 'Soft delete a user',
  description:
    'Soft deletes a user, increments tokenVersion, and revokes all refresh tokens for immediate session invalidation. Blocks self-deletion. Requires `users:delete`.',
  security: [{ BearerAuth: [] }],
  request: {
    params: UserIdParamSchema,
  },
  responses: {
    200: {
      description: 'User soft deleted',
      content: {
        'application/json': {
          schema: SoftDeleteUserResponseSchema,
        },
      },
    },
    400: {
      description: 'Invalid ObjectId or self-deletion forbidden',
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
      description: 'User not found',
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
  path: '/api/v1/users/{id}/roles',
  tags: ['Users (Admin)'],
  summary: 'Assign roles to a user',
  description:
    'Adds one or more active roles to a non-deleted user with deduplication. Effective immediately on existing Access Tokens. Requires `users:roles:assign`.',
  security: [{ BearerAuth: [] }],
  request: {
    params: UserIdParamSchema,
    body: {
      required: true,
      content: {
        'application/json': {
          schema: AssignRolesBodySchema,
        },
      },
    },
  },
  responses: {
    200: {
      description: 'Roles assigned',
      content: {
        'application/json': {
          schema: AdminUserDetailResponseSchema,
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
    404: {
      description: 'User or role not found',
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
  path: '/api/v1/users/{id}/roles/{roleId}',
  tags: ['Users (Admin)'],
  summary: 'Revoke a role from a user',
  description:
    'Removes a role from a non-deleted user. Effective immediately on existing Access Tokens. Blocks self-revocation of SUPER_ADMIN. Requires `users:roles:assign`.',
  security: [{ BearerAuth: [] }],
  request: {
    params: UserRoleParamSchema,
  },
  responses: {
    200: {
      description: 'Role revoked',
      content: {
        'application/json': {
          schema: AdminUserDetailResponseSchema,
        },
      },
    },
    400: {
      description: 'Invalid ObjectId or self SUPER_ADMIN lockout blocked',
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
      description: 'User or role not found',
      content: {
        'application/json': {
          schema: ErrorEnvelopeSchema,
        },
      },
    },
  },
});
