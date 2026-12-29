import { z } from 'zod';
import { openApiRegistry } from '../../shared/openapi/registry.js';

export const USER_ID_REGEX = /^[a-z0-9._-]{3,64}$/;

export const PASSWORD_POLICY = {
  minLength: 8,
  maxLength: 128,
  letterRegex: /[A-Za-z]/,
  digitRegex: /\d/,
} as const;

export const UserIdSchema = z
  .string()
  .trim()
  .toLowerCase()
  .regex(
    USER_ID_REGEX,
    'userId must be 3-64 characters containing only lowercase letters, numbers, dots, underscores, or hyphens',
  );

export const PasswordSchema = z
  .string()
  .min(
    PASSWORD_POLICY.minLength,
    `Password must be at least ${PASSWORD_POLICY.minLength} characters long`,
  )
  .max(
    PASSWORD_POLICY.maxLength,
    `Password must be at most ${PASSWORD_POLICY.maxLength} characters long`,
  )
  .regex(PASSWORD_POLICY.letterRegex, 'Password must contain at least one letter')
  .regex(PASSWORD_POLICY.digitRegex, 'Password must contain at least one digit');

export const SignupBodySchema = z
  .object({
    userId: UserIdSchema,
    password: PasswordSchema,
    org: z.string().trim().min(1, 'org is required').max(100),
    partname: z.string().trim().min(1, 'partname is required').max(100),
  })
  .openapi('SignupRequest');

export const LoginBodySchema = z
  .object({
    userId: z.string().trim().toLowerCase().min(1, 'userId is required'),
    password: z.string().min(1, 'password is required'),
  })
  .openapi('LoginRequest');

export const RefreshBodySchema = z
  .object({
    refreshToken: z.string().min(1).optional(),
  })
  .openapi('RefreshRequest');

export const LogoutBodySchema = z
  .object({
    refreshToken: z.string().min(1).optional(),
  })
  .openapi('LogoutRequest');

export const PasswordResetRequestBodySchema = z
  .object({
    userId: z.string().trim().toLowerCase().min(1, 'userId is required'),
  })
  .openapi('PasswordResetRequest');

export const PasswordResetConfirmBodySchema = z
  .object({
    token: z.string().trim().min(1, 'token is required'),
    newPassword: PasswordSchema,
  })
  .openapi('PasswordResetConfirmRequest');

export type SignupBody = z.infer<typeof SignupBodySchema>;
export type LoginBody = z.infer<typeof LoginBodySchema>;
export type RefreshBody = z.infer<typeof RefreshBodySchema>;
export type LogoutBody = z.infer<typeof LogoutBodySchema>;
export type PasswordResetRequestBody = z.infer<typeof PasswordResetRequestBodySchema>;
export type PasswordResetConfirmBody = z.infer<typeof PasswordResetConfirmBodySchema>;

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

const SignupUserSummarySchema = z
  .object({
    id: z.string(),
    userId: z.string(),
    org: z.string(),
    partname: z.string(),
    status: z.enum(['PENDING', 'ACTIVE', 'REJECTED']),
    createdAt: z.string(),
    updatedAt: z.string(),
  })
  .openapi('SignupUserSummary');

const AuthUserSummarySchema = z
  .object({
    id: z.string(),
    userId: z.string(),
    org: z.string(),
    partname: z.string(),
    status: z.enum(['PENDING', 'ACTIVE', 'REJECTED']),
    roles: z.array(z.string()),
    permissions: z.array(z.string()),
  })
  .openapi('AuthUserSummary');

const AuthSessionResponseSchema = z
  .object({
    success: z.literal(true),
    data: z.object({
      accessToken: z.string(),
      refreshToken: z.string().optional(),
      user: AuthUserSummarySchema,
    }),
    meta: ResponseMetaSchema,
  })
  .openapi('AuthSessionResponse');

const SignupResponseSchema = z
  .object({
    success: z.literal(true),
    data: SignupUserSummarySchema,
    meta: ResponseMetaSchema,
  })
  .openapi('SignupResponse');

const LogoutResponseSchema = z
  .object({
    success: z.literal(true),
    data: z.object({
      loggedOut: z.literal(true),
    }),
    meta: ResponseMetaSchema,
  })
  .openapi('LogoutResponse');

const LogoutAllResponseSchema = z
  .object({
    success: z.literal(true),
    data: z.object({
      loggedOutAll: z.literal(true),
    }),
    meta: ResponseMetaSchema,
  })
  .openapi('LogoutAllResponse');

const PasswordResetRequestResponseSchema = z
  .object({
    success: z.literal(true),
    data: z.object({
      message: z.string(),
    }),
    meta: ResponseMetaSchema,
  })
  .openapi('PasswordResetRequestResponse');

const PasswordResetConfirmResponseSchema = z
  .object({
    success: z.literal(true),
    data: z.object({
      reset: z.literal(true),
    }),
    meta: ResponseMetaSchema,
  })
  .openapi('PasswordResetConfirmResponse');

openApiRegistry.registerPath({
  method: 'post',
  path: '/api/v1/auth/signup',
  tags: ['Auth'],
  summary: 'Request user registration',
  description: 'Creates a PENDING user account awaiting administrator approval.',
  request: {
    body: {
      required: true,
      content: {
        'application/json': {
          schema: SignupBodySchema,
        },
      },
    },
  },
  responses: {
    201: {
      description: 'User registration requested',
      content: {
        'application/json': {
          schema: SignupResponseSchema,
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
    409: {
      description: 'Duplicate userId',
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
  path: '/api/v1/auth/login',
  tags: ['Auth'],
  summary: 'Login with userId and password',
  description:
    'Authenticates an ACTIVE user and issues an Access Token and a Refresh Token (via body or HttpOnly cookie depending on server configuration).',
  request: {
    body: {
      required: true,
      content: {
        'application/json': {
          schema: LoginBodySchema,
        },
      },
    },
  },
  responses: {
    200: {
      description: 'Login succeeded',
      content: {
        'application/json': {
          schema: AuthSessionResponseSchema,
        },
      },
    },
    401: {
      description: 'Invalid credentials',
      content: {
        'application/json': {
          schema: ErrorEnvelopeSchema,
        },
      },
    },
    403: {
      description: 'Account is not active',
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
  path: '/api/v1/auth/refresh',
  tags: ['Auth'],
  summary: 'Rotate refresh token and issue new access token',
  description:
    'Validates and rotates the Refresh Token from request body or HttpOnly cookie. Replaying a rotated token revokes the entire token family.',
  request: {
    body: {
      required: false,
      content: {
        'application/json': {
          schema: RefreshBodySchema,
        },
      },
    },
  },
  responses: {
    200: {
      description: 'Tokens refreshed',
      content: {
        'application/json': {
          schema: AuthSessionResponseSchema,
        },
      },
    },
    401: {
      description: 'Invalid, expired, inactive, or reused refresh token',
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
  path: '/api/v1/auth/logout',
  tags: ['Auth'],
  summary: 'Logout current device session',
  description:
    'Idempotently revokes the provided Refresh Token (body or cookie) without requiring a valid Access Token.',
  request: {
    body: {
      required: false,
      content: {
        'application/json': {
          schema: LogoutBodySchema,
        },
      },
    },
  },
  responses: {
    200: {
      description: 'Logged out current device',
      content: {
        'application/json': {
          schema: LogoutResponseSchema,
        },
      },
    },
  },
});

openApiRegistry.registerPath({
  method: 'post',
  path: '/api/v1/auth/logout-all',
  tags: ['Auth'],
  summary: 'Logout all sessions across all devices',
  description:
    'Increments tokenVersion to immediately invalidate all Access Tokens and revokes all Refresh Tokens for the authenticated user.',
  security: [{ BearerAuth: [] }],
  responses: {
    200: {
      description: 'Logged out all devices',
      content: {
        'application/json': {
          schema: LogoutAllResponseSchema,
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
  method: 'post',
  path: '/api/v1/auth/password-reset/request',
  tags: ['Auth'],
  summary: 'Request password reset email',
  description:
    'Dispatches a one-time password reset link to `${userId}@${MAIL_FIXED_DOMAIN}` if an ACTIVE account exists. Returns an identical 200 OK response regardless of account status to prevent account enumeration.',
  request: {
    body: {
      required: true,
      content: {
        'application/json': {
          schema: PasswordResetRequestBodySchema,
        },
      },
    },
  },
  responses: {
    200: {
      description: 'Password reset request accepted',
      content: {
        'application/json': {
          schema: PasswordResetRequestResponseSchema,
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
    403: {
      description: 'Email password reset feature is disabled',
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
  path: '/api/v1/auth/password-reset/confirm',
  tags: ['Auth'],
  summary: 'Confirm password reset with one-time token',
  description:
    'Validates and consumes the one-time password reset token, updates the password, increments tokenVersion, and revokes all active Refresh Tokens.',
  request: {
    body: {
      required: true,
      content: {
        'application/json': {
          schema: PasswordResetConfirmBodySchema,
        },
      },
    },
  },
  responses: {
    200: {
      description: 'Password successfully reset',
      content: {
        'application/json': {
          schema: PasswordResetConfirmResponseSchema,
        },
      },
    },
    400: {
      description: 'Validation failed or invalid/expired reset token',
      content: {
        'application/json': {
          schema: ErrorEnvelopeSchema,
        },
      },
    },
    403: {
      description: 'Email password reset feature is disabled',
      content: {
        'application/json': {
          schema: ErrorEnvelopeSchema,
        },
      },
    },
  },
});
