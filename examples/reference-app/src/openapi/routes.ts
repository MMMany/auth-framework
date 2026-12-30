import { z } from "zod";
import { DEFAULT_PASSWORD_POLICY, DEFAULT_USER_ID_REGEX, ROLE_CODE_REGEX } from "../../../../src/core/index.js";
import { openApiRegistry } from "./registry.js";

const OBJECT_ID_REGEX = /^[0-9a-fA-F]{24}$/;

const ObjectIdSchema = z.string().regex(OBJECT_ID_REGEX, "Must be a valid 24-character hexadecimal ObjectId");

const UserIdSchema = z
    .string()
    .trim()
    .toLowerCase()
    .regex(
        DEFAULT_USER_ID_REGEX,
        "userId must be 3-64 characters containing only lowercase letters, numbers, dots, underscores, or hyphens",
    );

const PasswordSchema = z
    .string()
    .min(
        DEFAULT_PASSWORD_POLICY.minLength,
        `Password must be at least ${DEFAULT_PASSWORD_POLICY.minLength} characters long`,
    )
    .max(
        DEFAULT_PASSWORD_POLICY.maxLength,
        `Password must be at most ${DEFAULT_PASSWORD_POLICY.maxLength} characters long`,
    )
    .regex(DEFAULT_PASSWORD_POLICY.letterRegex, "Password must contain at least one letter")
    .regex(DEFAULT_PASSWORD_POLICY.digitRegex, "Password must contain at least one digit");

const RoleCodeSchema = z
    .string()
    .trim()
    .toUpperCase()
    .regex(
        ROLE_CODE_REGEX,
        "Role code must be 2-64 characters containing only uppercase letters, digits, or underscores",
    );

const QueryBooleanSchema = z
    .enum(["true", "false"])
    .default("false")
    .transform((value) => value === "true")
    .openapi({ type: "boolean", default: false });

const ResponseMetaSchema = z.object({
    requestId: z.string().optional(),
    timestamp: z.string().optional(),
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

// ---------------------------------------------------------------------------
// Auth Schemas & Routes (7 operations)
// ---------------------------------------------------------------------------

const SignupBodySchema = z
    .object({
        userId: UserIdSchema,
        password: PasswordSchema,
        org: z.string().trim().min(1, "org is required").max(100),
        partname: z.string().trim().min(1, "partname is required").max(100),
    })
    .openapi("SignupRequest");

const LoginBodySchema = z
    .object({
        userId: z.string().trim().toLowerCase().min(1, "userId is required"),
        password: z.string().min(1, "password is required"),
    })
    .openapi("LoginRequest");

const RefreshBodySchema = z
    .object({
        refreshToken: z.string().min(1).optional(),
    })
    .openapi("RefreshRequest");

const LogoutBodySchema = z
    .object({
        refreshToken: z.string().min(1).optional(),
    })
    .openapi("LogoutRequest");

const PasswordResetRequestBodySchema = z
    .object({
        userId: z.string().trim().toLowerCase().min(1, "userId is required"),
    })
    .openapi("PasswordResetRequest");

const PasswordResetConfirmBodySchema = z
    .object({
        token: z.string().trim().min(1, "token is required"),
        newPassword: PasswordSchema,
    })
    .openapi("PasswordResetConfirmRequest");

const SignupUserSummarySchema = z
    .object({
        id: z.string(),
        userId: z.string(),
        org: z.string(),
        partname: z.string(),
        status: z.enum(["PENDING", "ACTIVE", "REJECTED"]),
        createdAt: z.string(),
        updatedAt: z.string(),
    })
    .openapi("SignupUserSummary");

const AuthUserSummarySchema = z
    .object({
        id: z.string(),
        userId: z.string(),
        org: z.string(),
        partname: z.string(),
        status: z.enum(["PENDING", "ACTIVE", "REJECTED"]),
        roles: z.array(z.string()),
        permissions: z.array(z.string()),
    })
    .openapi("AuthUserSummary");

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
    .openapi("AuthSessionResponse");

const SignupResponseSchema = z
    .object({
        success: z.literal(true),
        data: SignupUserSummarySchema,
        meta: ResponseMetaSchema,
    })
    .openapi("SignupResponse");

const LogoutResponseSchema = z
    .object({
        success: z.literal(true),
        data: z.object({
            loggedOut: z.literal(true),
        }),
        meta: ResponseMetaSchema,
    })
    .openapi("LogoutResponse");

const LogoutAllResponseSchema = z
    .object({
        success: z.literal(true),
        data: z.object({
            loggedOutAll: z.literal(true),
        }),
        meta: ResponseMetaSchema,
    })
    .openapi("LogoutAllResponse");

const PasswordResetRequestResponseSchema = z
    .object({
        success: z.literal(true),
        data: z.object({
            message: z.string(),
        }),
        meta: ResponseMetaSchema,
    })
    .openapi("PasswordResetRequestResponse");

const PasswordResetConfirmResponseSchema = z
    .object({
        success: z.literal(true),
        data: z.object({
            reset: z.literal(true),
        }),
        meta: ResponseMetaSchema,
    })
    .openapi("PasswordResetConfirmResponse");

// ---------------------------------------------------------------------------
// Users Schemas (Self-Service 2 + Admin 7 = 9 operations)
// ---------------------------------------------------------------------------

const ChangeMyPasswordBodySchema = z
    .object({
        currentPassword: z.string().min(1, "currentPassword is required"),
        newPassword: PasswordSchema,
    })
    .openapi("ChangeMyPasswordRequest");

const UserIdParamSchema = z
    .object({
        id: ObjectIdSchema,
    })
    .openapi("UserIdParam");

const UserRoleParamSchema = z
    .object({
        id: ObjectIdSchema,
        roleId: ObjectIdSchema,
    })
    .openapi("UserRoleParam");

const ListUsersQuerySchema = z
    .object({
        page: z.coerce.number().int().min(1).default(1),
        limit: z.coerce.number().int().min(1).max(100).default(20),
        status: z.enum(["PENDING", "ACTIVE", "REJECTED"]).optional(),
        org: z.string().trim().min(1).max(100).optional(),
        partname: z.string().trim().min(1).max(100).optional(),
        search: z.string().trim().min(1).max(100).optional(),
        includeDeleted: QueryBooleanSchema,
    })
    .openapi("ListUsersQuery");

const ApprovalBodySchema = z
    .object({
        decision: z.enum(["APPROVE", "REJECT"]),
        reason: z.string().trim().min(1).max(500).optional(),
        roleIds: z.array(ObjectIdSchema).optional(),
    })
    .openapi("UserApprovalRequest");

const UpdateUserBodySchema = z
    .object({
        org: z.string().trim().min(1, "org cannot be empty").max(100).optional(),
        partname: z.string().trim().min(1, "partname cannot be empty").max(100).optional(),
    })
    .openapi("UpdateUserRequest");

const AssignRolesBodySchema = z
    .object({
        roleIds: z.array(ObjectIdSchema).min(1, "At least one roleId is required"),
    })
    .openapi("AssignUserRolesRequest");

const UserProfileSchema = z
    .object({
        id: z.string(),
        userId: z.string(),
        org: z.string(),
        partname: z.string(),
        status: z.enum(["PENDING", "ACTIVE", "REJECTED"]),
        roles: z.array(z.string()),
        permissions: z.array(z.string()),
        createdAt: z.string(),
        updatedAt: z.string(),
    })
    .openapi("UserProfile");

const AdminUserRoleSummarySchema = z
    .object({
        id: z.string(),
        code: z.string(),
        name: z.string(),
        isSystem: z.boolean(),
    })
    .openapi("AdminUserRoleSummary");

const AdminUserDetailSchema = z
    .object({
        id: z.string(),
        userId: z.string(),
        org: z.string(),
        partname: z.string(),
        status: z.enum(["PENDING", "ACTIVE", "REJECTED"]),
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
    .openapi("AdminUserDetail");

const MyProfileResponseSchema = z
    .object({
        success: z.literal(true),
        data: UserProfileSchema,
        meta: ResponseMetaSchema,
    })
    .openapi("MyProfileResponse");

const ChangeMyPasswordResponseSchema = z
    .object({
        success: z.literal(true),
        data: z.object({
            passwordChanged: z.literal(true),
        }),
        meta: ResponseMetaSchema,
    })
    .openapi("ChangeMyPasswordResponse");

const AdminUserListResponseSchema = z
    .object({
        success: z.literal(true),
        data: z.array(AdminUserDetailSchema),
        meta: PaginatedResponseMetaSchema,
    })
    .openapi("AdminUserListResponse");

const AdminUserDetailResponseSchema = z
    .object({
        success: z.literal(true),
        data: AdminUserDetailSchema,
        meta: ResponseMetaSchema,
    })
    .openapi("AdminUserDetailResponse");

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
    .openapi("SoftDeleteUserResponse");

// ---------------------------------------------------------------------------
// Roles Schemas (5 operations)
// ---------------------------------------------------------------------------

const RoleIdParamSchema = z
    .object({
        id: ObjectIdSchema,
    })
    .openapi("RoleIdParam");

const ListRolesQuerySchema = z
    .object({
        page: z.coerce.number().int().min(1).default(1),
        limit: z.coerce.number().int().min(1).max(100).default(20),
        includeDeleted: QueryBooleanSchema,
    })
    .openapi("ListRolesQuery");

const CreateRoleBodySchema = z
    .object({
        code: RoleCodeSchema,
        name: z.string().trim().min(1, "name is required").max(100),
        description: z.string().trim().max(500).default(""),
        permissionKeys: z.array(z.string().trim().min(1)).default([]),
    })
    .openapi("CreateRoleRequest");

const UpdateRoleBodySchema = z
    .object({
        name: z.string().trim().min(1, "name cannot be empty").max(100).optional(),
        description: z.string().trim().max(500).optional(),
        permissionKeys: z.array(z.string().trim().min(1)).optional(),
    })
    .openapi("UpdateRoleRequest");

const DeleteRoleQuerySchema = z
    .object({
        force: QueryBooleanSchema,
    })
    .openapi("DeleteRoleQuery");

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
    .openapi("RoleDetail");

const RoleListResponseSchema = z
    .object({
        success: z.literal(true),
        data: z.array(RoleDetailSchema),
        meta: PaginatedResponseMetaSchema,
    })
    .openapi("RoleListResponse");

const RoleDetailResponseSchema = z
    .object({
        success: z.literal(true),
        data: RoleDetailSchema,
        meta: ResponseMetaSchema,
    })
    .openapi("RoleDetailResponse");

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
    .openapi("SoftDeleteRoleResponse");

// ---------------------------------------------------------------------------
// Permissions Schemas (2 operations)
// ---------------------------------------------------------------------------

const ListPermissionSnapshotsQuerySchema = z
    .object({
        page: z.coerce.number().int().min(1).default(1),
        limit: z.coerce.number().int().min(1).max(100).default(20),
    })
    .openapi("ListPermissionSnapshotsQuery");

const PermissionItemSchema = z
    .object({
        key: z.string(),
        resource: z.string(),
        action: z.string(),
        description: z.string(),
        category: z.string(),
    })
    .openapi("PermissionItem");

const PermissionSnapshotDetailSchema = z
    .object({
        version: z.number().int(),
        checksum: z.string(),
        note: z.string(),
        createdAt: z.string(),
        permissions: z.array(PermissionItemSchema),
    })
    .openapi("PermissionSnapshotDetail");

const LatestPermissionsResponseSchema = z
    .object({
        success: z.literal(true),
        data: PermissionSnapshotDetailSchema,
        meta: ResponseMetaSchema,
    })
    .openapi("LatestPermissionsResponse");

const PermissionSnapshotListResponseSchema = z
    .object({
        success: z.literal(true),
        data: z.array(PermissionSnapshotDetailSchema),
        meta: PaginatedResponseMetaSchema,
    })
    .openapi("PermissionSnapshotListResponse");

// ---------------------------------------------------------------------------
// Register all 23 business operations (idempotent, executed once on import)
// ---------------------------------------------------------------------------

let registered = false;

export function registerReferenceAppOpenApiRoutes(): void {
    if (registered) {
        return;
    }
    registered = true;

    // Auth (7)
    openApiRegistry.registerPath({
        method: "post",
        path: "/api/v1/auth/signup",
        tags: ["Auth"],
        summary: "Request user registration",
        description: "Creates a PENDING user account awaiting administrator approval.",
        request: {
            body: {
                required: true,
                content: { "application/json": { schema: SignupBodySchema } },
            },
        },
        responses: {
            201: {
                description: "User registration requested",
                content: { "application/json": { schema: SignupResponseSchema } },
            },
            400: {
                description: "Validation failed",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            409: {
                description: "Duplicate userId",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
        },
    });

    openApiRegistry.registerPath({
        method: "post",
        path: "/api/v1/auth/login",
        tags: ["Auth"],
        summary: "Login with userId and password",
        description:
            "Authenticates an ACTIVE user and issues an Access Token and a Refresh Token (via body or HttpOnly cookie depending on server configuration).",
        request: {
            body: {
                required: true,
                content: { "application/json": { schema: LoginBodySchema } },
            },
        },
        responses: {
            200: {
                description: "Login succeeded",
                content: { "application/json": { schema: AuthSessionResponseSchema } },
            },
            401: {
                description: "Invalid credentials",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            403: {
                description: "Account is not active",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
        },
    });

    openApiRegistry.registerPath({
        method: "post",
        path: "/api/v1/auth/refresh",
        tags: ["Auth"],
        summary: "Rotate refresh token and issue new access token",
        description:
            "Validates and rotates the Refresh Token from request body or HttpOnly cookie. Replaying a rotated token revokes the entire token family.",
        request: {
            body: {
                required: false,
                content: { "application/json": { schema: RefreshBodySchema } },
            },
        },
        responses: {
            200: {
                description: "Tokens refreshed",
                content: { "application/json": { schema: AuthSessionResponseSchema } },
            },
            401: {
                description: "Invalid, expired, inactive, or reused refresh token",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
        },
    });

    openApiRegistry.registerPath({
        method: "post",
        path: "/api/v1/auth/logout",
        tags: ["Auth"],
        summary: "Logout current device session",
        description:
            "Idempotently revokes the provided Refresh Token (body or cookie) without requiring a valid Access Token.",
        request: {
            body: {
                required: false,
                content: { "application/json": { schema: LogoutBodySchema } },
            },
        },
        responses: {
            200: {
                description: "Logged out current device",
                content: { "application/json": { schema: LogoutResponseSchema } },
            },
        },
    });

    openApiRegistry.registerPath({
        method: "post",
        path: "/api/v1/auth/logout-all",
        tags: ["Auth"],
        summary: "Logout all sessions across all devices",
        description:
            "Increments tokenVersion to immediately invalidate all Access Tokens and revokes all Refresh Tokens for the authenticated user.",
        security: [{ BearerAuth: [] }],
        responses: {
            200: {
                description: "Logged out all devices",
                content: { "application/json": { schema: LogoutAllResponseSchema } },
            },
            401: {
                description: "Unauthorized",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
        },
    });

    openApiRegistry.registerPath({
        method: "post",
        path: "/api/v1/auth/password-reset/request",
        tags: ["Auth"],
        summary: "Request password reset email",
        description:
            "Dispatches a one-time password reset link to `${userId}@${MAIL_FIXED_DOMAIN}` if an ACTIVE account exists. Returns an identical 200 OK response regardless of account status to prevent account enumeration.",
        request: {
            body: {
                required: true,
                content: { "application/json": { schema: PasswordResetRequestBodySchema } },
            },
        },
        responses: {
            200: {
                description: "Password reset request accepted",
                content: { "application/json": { schema: PasswordResetRequestResponseSchema } },
            },
            400: {
                description: "Validation failed",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            403: {
                description: "Email password reset feature is disabled",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
        },
    });

    openApiRegistry.registerPath({
        method: "post",
        path: "/api/v1/auth/password-reset/confirm",
        tags: ["Auth"],
        summary: "Confirm password reset with one-time token",
        description:
            "Validates and consumes the one-time password reset token, updates the password, increments tokenVersion, and revokes all active Refresh Tokens.",
        request: {
            body: {
                required: true,
                content: { "application/json": { schema: PasswordResetConfirmBodySchema } },
            },
        },
        responses: {
            200: {
                description: "Password successfully reset",
                content: { "application/json": { schema: PasswordResetConfirmResponseSchema } },
            },
            400: {
                description: "Validation failed or invalid/expired reset token",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            403: {
                description: "Email password reset feature is disabled",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
        },
    });

    // Users Self-Service (2)
    openApiRegistry.registerPath({
        method: "get",
        path: "/api/v1/users/me",
        tags: ["Users (Self-Service)"],
        summary: "Get authenticated user profile",
        description: "Returns the authenticated user profile including active roles and effective permissions.",
        security: [{ BearerAuth: [] }],
        responses: {
            200: {
                description: "User profile",
                content: { "application/json": { schema: MyProfileResponseSchema } },
            },
            401: {
                description: "Unauthorized",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
        },
    });

    openApiRegistry.registerPath({
        method: "patch",
        path: "/api/v1/users/me/password",
        tags: ["Users (Self-Service)"],
        summary: "Change own password",
        description:
            "Updates the authenticated user password, increments tokenVersion, and revokes all refresh tokens.",
        security: [{ BearerAuth: [] }],
        request: {
            body: {
                required: true,
                content: { "application/json": { schema: ChangeMyPasswordBodySchema } },
            },
        },
        responses: {
            200: {
                description: "Password changed",
                content: { "application/json": { schema: ChangeMyPasswordResponseSchema } },
            },
            400: {
                description: "Validation failed",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            401: {
                description: "Unauthorized or invalid current password",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
        },
    });

    // Users Admin (7)
    openApiRegistry.registerPath({
        method: "get",
        path: "/api/v1/users",
        tags: ["Users (Admin)"],
        summary: "List users with pagination and filters",
        description:
            "Returns paginated users filtered by status, org, partname, search query, and includeDeleted flag. Requires `users:read`.",
        security: [{ BearerAuth: [] }],
        request: { query: ListUsersQuerySchema },
        responses: {
            200: {
                description: "Paginated user list",
                content: { "application/json": { schema: AdminUserListResponseSchema } },
            },
            400: {
                description: "Validation failed",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            401: {
                description: "Unauthorized",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            403: {
                description: "Forbidden",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
        },
    });

    openApiRegistry.registerPath({
        method: "get",
        path: "/api/v1/users/{id}",
        tags: ["Users (Admin)"],
        summary: "Get user detail by ID",
        description: "Returns detailed user metadata with resolved active roles. Requires `users:read`.",
        security: [{ BearerAuth: [] }],
        request: { params: UserIdParamSchema },
        responses: {
            200: {
                description: "User detail",
                content: { "application/json": { schema: AdminUserDetailResponseSchema } },
            },
            400: {
                description: "Invalid ObjectId",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            401: {
                description: "Unauthorized",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            403: {
                description: "Forbidden",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            404: {
                description: "User not found",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
        },
    });

    openApiRegistry.registerPath({
        method: "patch",
        path: "/api/v1/users/{id}/approval",
        tags: ["Users (Admin)"],
        summary: "Approve or reject user registration",
        description:
            "Transitions PENDING/REJECTED users to ACTIVE (assigning default USER role if roleIds omitted) or PENDING users to REJECTED. Requires `users:approve`.",
        security: [{ BearerAuth: [] }],
        request: {
            params: UserIdParamSchema,
            body: {
                required: true,
                content: { "application/json": { schema: ApprovalBodySchema } },
            },
        },
        responses: {
            200: {
                description: "User approval status updated",
                content: { "application/json": { schema: AdminUserDetailResponseSchema } },
            },
            400: {
                description: "Validation failed",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            401: {
                description: "Unauthorized",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            403: {
                description: "Forbidden",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            404: {
                description: "User or role not found",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            409: {
                description: "Invalid status transition",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
        },
    });

    openApiRegistry.registerPath({
        method: "patch",
        path: "/api/v1/users/{id}",
        tags: ["Users (Admin)"],
        summary: "Update user organization or partname",
        description: "Updates `org` and/or `partname` for an active (non-deleted) user. Requires `users:update`.",
        security: [{ BearerAuth: [] }],
        request: {
            params: UserIdParamSchema,
            body: {
                required: true,
                content: { "application/json": { schema: UpdateUserBodySchema } },
            },
        },
        responses: {
            200: {
                description: "User updated",
                content: { "application/json": { schema: AdminUserDetailResponseSchema } },
            },
            400: {
                description: "Validation failed",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            401: {
                description: "Unauthorized",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            403: {
                description: "Forbidden",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            404: {
                description: "User not found",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
        },
    });

    openApiRegistry.registerPath({
        method: "delete",
        path: "/api/v1/users/{id}",
        tags: ["Users (Admin)"],
        summary: "Soft delete a user",
        description:
            "Soft deletes a user, increments tokenVersion, and revokes all refresh tokens for immediate session invalidation. Blocks self-deletion. Requires `users:delete`.",
        security: [{ BearerAuth: [] }],
        request: { params: UserIdParamSchema },
        responses: {
            200: {
                description: "User soft deleted",
                content: { "application/json": { schema: SoftDeleteUserResponseSchema } },
            },
            400: {
                description: "Invalid ObjectId or self-deletion forbidden",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            401: {
                description: "Unauthorized",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            403: {
                description: "Forbidden",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            404: {
                description: "User not found",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
        },
    });

    openApiRegistry.registerPath({
        method: "post",
        path: "/api/v1/users/{id}/roles",
        tags: ["Users (Admin)"],
        summary: "Assign roles to a user",
        description:
            "Adds one or more active roles to a non-deleted user with deduplication. Effective immediately on existing Access Tokens. Requires `users:roles:assign`.",
        security: [{ BearerAuth: [] }],
        request: {
            params: UserIdParamSchema,
            body: {
                required: true,
                content: { "application/json": { schema: AssignRolesBodySchema } },
            },
        },
        responses: {
            200: {
                description: "Roles assigned",
                content: { "application/json": { schema: AdminUserDetailResponseSchema } },
            },
            400: {
                description: "Validation failed",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            401: {
                description: "Unauthorized",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            403: {
                description: "Forbidden",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            404: {
                description: "User or role not found",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
        },
    });

    openApiRegistry.registerPath({
        method: "delete",
        path: "/api/v1/users/{id}/roles/{roleId}",
        tags: ["Users (Admin)"],
        summary: "Revoke a role from a user",
        description:
            "Removes a role from a non-deleted user. Effective immediately on existing Access Tokens. Blocks self-revocation of SUPER_ADMIN. Requires `users:roles:assign`.",
        security: [{ BearerAuth: [] }],
        request: { params: UserRoleParamSchema },
        responses: {
            200: {
                description: "Role revoked",
                content: { "application/json": { schema: AdminUserDetailResponseSchema } },
            },
            400: {
                description: "Invalid ObjectId or self SUPER_ADMIN lockout blocked",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            401: {
                description: "Unauthorized",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            403: {
                description: "Forbidden",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            404: {
                description: "User or role not found",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
        },
    });

    // Roles Admin (5)
    openApiRegistry.registerPath({
        method: "get",
        path: "/api/v1/roles",
        tags: ["Roles (Admin)"],
        summary: "List roles with pagination",
        description: "Returns paginated roles with optional `includeDeleted` filter. Requires `roles:read`.",
        security: [{ BearerAuth: [] }],
        request: { query: ListRolesQuerySchema },
        responses: {
            200: {
                description: "Paginated role list",
                content: { "application/json": { schema: RoleListResponseSchema } },
            },
            400: {
                description: "Validation failed",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            401: {
                description: "Unauthorized",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            403: {
                description: "Forbidden",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
        },
    });

    openApiRegistry.registerPath({
        method: "get",
        path: "/api/v1/roles/{id}",
        tags: ["Roles (Admin)"],
        summary: "Get role detail by ID",
        description: "Returns role metadata and assigned permission keys. Requires `roles:read`.",
        security: [{ BearerAuth: [] }],
        request: { params: RoleIdParamSchema },
        responses: {
            200: {
                description: "Role detail",
                content: { "application/json": { schema: RoleDetailResponseSchema } },
            },
            400: {
                description: "Invalid ObjectId",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            401: {
                description: "Unauthorized",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            403: {
                description: "Forbidden",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            404: {
                description: "Role not found",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
        },
    });

    openApiRegistry.registerPath({
        method: "post",
        path: "/api/v1/roles",
        tags: ["Roles (Admin)"],
        summary: "Create a custom role",
        description:
            "Creates a non-system role after validating `permissionKeys` strictly against the latest DB permission snapshot. Requires `roles:create`.",
        security: [{ BearerAuth: [] }],
        request: {
            body: {
                required: true,
                content: { "application/json": { schema: CreateRoleBodySchema } },
            },
        },
        responses: {
            201: {
                description: "Role created",
                content: { "application/json": { schema: RoleDetailResponseSchema } },
            },
            400: {
                description: "Validation failed or invalid permission keys",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            401: {
                description: "Unauthorized",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            403: {
                description: "Forbidden",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            404: {
                description: "Permission snapshot not found",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            409: {
                description: "Role code already exists",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
        },
    });

    openApiRegistry.registerPath({
        method: "patch",
        path: "/api/v1/roles/{id}",
        tags: ["Roles (Admin)"],
        summary: "Update a role",
        description:
            "Updates name, description, and/or permissionKeys (validated against the latest DB permission snapshot) of an active role. Requires `roles:update`.",
        security: [{ BearerAuth: [] }],
        request: {
            params: RoleIdParamSchema,
            body: {
                required: true,
                content: { "application/json": { schema: UpdateRoleBodySchema } },
            },
        },
        responses: {
            200: {
                description: "Role updated",
                content: { "application/json": { schema: RoleDetailResponseSchema } },
            },
            400: {
                description: "Validation failed or invalid permission keys",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            401: {
                description: "Unauthorized",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            403: {
                description: "Forbidden",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            404: {
                description: "Role or permission snapshot not found",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
        },
    });

    openApiRegistry.registerPath({
        method: "delete",
        path: "/api/v1/roles/{id}",
        tags: ["Roles (Admin)"],
        summary: "Soft delete a role",
        description:
            "Soft deletes a non-system role. Blocks deleting system roles (403) and roles assigned to active users unless `force=true` (409). Requires `roles:delete`.",
        security: [{ BearerAuth: [] }],
        request: {
            params: RoleIdParamSchema,
            query: DeleteRoleQuerySchema,
        },
        responses: {
            200: {
                description: "Role soft deleted",
                content: { "application/json": { schema: SoftDeleteRoleResponseSchema } },
            },
            400: {
                description: "Invalid ObjectId or query parameter",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            401: {
                description: "Unauthorized",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            403: {
                description: "Forbidden or system role protected",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            404: {
                description: "Role not found",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            409: {
                description: "Role is in use by active users",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
        },
    });

    // Permissions Admin (2)
    openApiRegistry.registerPath({
        method: "get",
        path: "/api/v1/permissions",
        tags: ["Permissions (Admin)"],
        summary: "Get latest DB permission snapshot",
        description:
            "Returns the latest append-only permission snapshot stored in MongoDB. Requires `permissions:read`.",
        security: [{ BearerAuth: [] }],
        responses: {
            200: {
                description: "Latest permission snapshot",
                content: { "application/json": { schema: LatestPermissionsResponseSchema } },
            },
            401: {
                description: "Unauthorized",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            403: {
                description: "Forbidden",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            404: {
                description: "Permission snapshot not found",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
        },
    });

    openApiRegistry.registerPath({
        method: "get",
        path: "/api/v1/permissions/snapshots",
        tags: ["Permissions (Admin)"],
        summary: "List permission snapshot history",
        description:
            "Returns paginated permission snapshots sorted by version descending. Requires `permissions:read`.",
        security: [{ BearerAuth: [] }],
        request: { query: ListPermissionSnapshotsQuerySchema },
        responses: {
            200: {
                description: "Paginated permission snapshot history",
                content: { "application/json": { schema: PermissionSnapshotListResponseSchema } },
            },
            400: {
                description: "Validation failed",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            401: {
                description: "Unauthorized",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
            403: {
                description: "Forbidden",
                content: { "application/json": { schema: ErrorEnvelopeSchema } },
            },
        },
    });
}

registerReferenceAppOpenApiRoutes();
