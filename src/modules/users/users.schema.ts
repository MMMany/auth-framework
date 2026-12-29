import { z } from 'zod';
import { openApiRegistry } from '../../shared/openapi/registry.js';
import { PasswordSchema } from '../auth/auth.schema.js';

export const ChangeMyPasswordBodySchema = z
  .object({
    currentPassword: z.string().min(1, 'currentPassword is required'),
    newPassword: PasswordSchema,
  })
  .openapi('ChangeMyPasswordRequest');

export type ChangeMyPasswordBody = z.infer<typeof ChangeMyPasswordBodySchema>;

const ResponseMetaSchema = z.object({
  requestId: z.string().optional(),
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
