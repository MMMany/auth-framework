import { Schema } from "mongoose";
import type { PermissionItem } from "../core/ports/permission-snapshot.repository.js";
import type { DefaultUserDoc, PermissionSnapshotDoc, RefreshTokenDoc, RoleDoc } from "./types.js";

export const DEFAULT_COLLECTION_NAMES = {
    users: "users",
    roles: "roles",
    permissionSnapshots: "permission_snapshots",
    refreshTokens: "refresh_tokens",
} as const;

export const DEFAULT_MODEL_NAMES = {
    user: "User",
    role: "Role",
    permissionSnapshot: "PermissionSnapshot",
    refreshToken: "RefreshToken",
} as const;

export interface DefaultUserSchemaOptions {
    collectionName?: string;
    userModelName?: string;
    roleModelName?: string;
}

export interface RoleSchemaOptions {
    collectionName?: string;
    userModelName?: string;
}

export interface CollectionSchemaOptions {
    collectionName?: string;
}

export function createDefaultUserSchema(options?: DefaultUserSchemaOptions): Schema<DefaultUserDoc> {
    const collectionName = options?.collectionName ?? DEFAULT_COLLECTION_NAMES.users;
    const userModelName = options?.userModelName ?? DEFAULT_MODEL_NAMES.user;
    const roleModelName = options?.roleModelName ?? DEFAULT_MODEL_NAMES.role;

    const schema = new Schema<DefaultUserDoc>(
        {
            userId: {
                type: String,
                required: true,
                lowercase: true,
                trim: true,
                match: /^[a-z0-9._-]{3,64}$/,
            },
            org: {
                type: String,
                required: true,
                trim: true,
                minlength: 1,
                maxlength: 100,
            },
            partname: {
                type: String,
                required: true,
                trim: true,
                minlength: 1,
                maxlength: 100,
            },
            passwordHash: {
                type: String,
                required: true,
            },
            status: {
                type: String,
                enum: ["PENDING", "ACTIVE", "REJECTED"],
                default: "PENDING",
                required: true,
            },
            rejectedReason: {
                type: String,
                default: null,
            },
            approvedBy: {
                type: Schema.Types.ObjectId,
                ref: userModelName,
                default: null,
            },
            approvedAt: {
                type: Date,
                default: null,
            },
            roleIds: {
                type: [{ type: Schema.Types.ObjectId, ref: roleModelName }],
                default: [],
            },
            tokenVersion: {
                type: Number,
                default: 0,
                required: true,
            },
            deletedAt: {
                type: Date,
                default: null,
            },
            deletedBy: {
                type: Schema.Types.ObjectId,
                ref: userModelName,
                default: null,
            },
        },
        {
            collection: collectionName,
            timestamps: true,
        },
    );

    schema.index({ userId: 1 }, { unique: true });
    schema.index({ org: 1, partname: 1 });
    schema.index({ status: 1, deletedAt: 1 });
    schema.index({ roleIds: 1, deletedAt: 1 });

    return schema;
}

export function createRoleSchema(options?: RoleSchemaOptions): Schema<RoleDoc> {
    const collectionName = options?.collectionName ?? DEFAULT_COLLECTION_NAMES.roles;
    const userModelName = options?.userModelName ?? DEFAULT_MODEL_NAMES.user;

    const schema = new Schema<RoleDoc>(
        {
            code: {
                type: String,
                required: true,
                uppercase: true,
                trim: true,
                match: /^[A-Z0-9_]{2,64}$/,
            },
            name: {
                type: String,
                required: true,
                trim: true,
                minlength: 1,
                maxlength: 100,
            },
            description: {
                type: String,
                default: "",
            },
            permissionKeys: {
                type: [String],
                default: [],
            },
            isSystem: {
                type: Boolean,
                default: false,
                required: true,
            },
            deletedAt: {
                type: Date,
                default: null,
            },
            deletedBy: {
                type: Schema.Types.ObjectId,
                ref: userModelName,
                default: null,
            },
        },
        {
            collection: collectionName,
            timestamps: true,
        },
    );

    schema.index({ code: 1 }, { unique: true });
    schema.index({ deletedAt: 1 });

    return schema;
}

export function createPermissionSnapshotSchema(options?: CollectionSchemaOptions): Schema<PermissionSnapshotDoc> {
    const collectionName = options?.collectionName ?? DEFAULT_COLLECTION_NAMES.permissionSnapshots;

    const permissionItemSchema = new Schema<PermissionItem>(
        {
            key: { type: String, required: true, trim: true },
            resource: { type: String, required: true, trim: true },
            action: { type: String, required: true, trim: true },
            description: { type: String, required: true, trim: true },
            category: { type: String, required: true, trim: true },
        },
        { _id: false },
    );

    const schema = new Schema<PermissionSnapshotDoc>(
        {
            version: {
                type: Number,
                required: true,
                min: 1,
            },
            checksum: {
                type: String,
                required: true,
                trim: true,
            },
            permissions: {
                type: [permissionItemSchema],
                required: true,
                default: [],
            },
            note: {
                type: String,
                default: "",
            },
        },
        {
            collection: collectionName,
            timestamps: { createdAt: true, updatedAt: false },
        },
    );

    schema.index({ version: -1 }, { unique: true });
    schema.index({ checksum: 1 }, { unique: true });

    return schema;
}

export function createRefreshTokenSchema(options?: CollectionSchemaOptions): Schema<RefreshTokenDoc> {
    const collectionName = options?.collectionName ?? DEFAULT_COLLECTION_NAMES.refreshTokens;

    const schema = new Schema<RefreshTokenDoc>(
        {
            tokenId: {
                type: String,
                required: true,
            },
            userId: {
                type: String,
                required: true,
            },
            familyId: {
                type: String,
                required: true,
            },
            tokenHash: {
                type: String,
                required: true,
            },
            revokedAt: {
                type: Date,
                default: null,
            },
            replacedByTokenId: {
                type: String,
                default: null,
            },
            userAgent: {
                type: String,
                default: null,
            },
            ip: {
                type: String,
                default: null,
            },
            expiresAt: {
                type: Date,
                required: true,
            },
        },
        {
            collection: collectionName,
            timestamps: { createdAt: true, updatedAt: false },
        },
    );

    schema.index({ tokenId: 1 }, { unique: true });
    schema.index({ tokenHash: 1 }, { unique: true });
    schema.index({ userId: 1, revokedAt: 1 });
    schema.index({ familyId: 1, revokedAt: 1 });
    schema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

    return schema;
}
