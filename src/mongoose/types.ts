import { Types, type Connection, type Model } from "mongoose";
import { AppError, ErrorCode } from "../core/errors/app-error.js";
import type { PermissionItem } from "../core/ports/permission-snapshot.repository.js";
import type { CoreUser, UserStatus } from "../core/ports/user.repository.js";

export type DefaultUser = CoreUser & {
    org: string;
    partname: string;
};

export interface DefaultUserCreateExtra {
    org: string;
    partname: string;
}

export interface DefaultUserUpdateExtra {
    org?: string;
    partname?: string;
}

export interface DefaultUserListFilter {
    org?: string;
    partname?: string;
}

export interface DefaultUserDoc {
    userId: string;
    org: string;
    partname: string;
    passwordHash: string;
    status: UserStatus;
    rejectedReason: string | null;
    approvedBy: Types.ObjectId | null;
    approvedAt: Date | null;
    roleIds: Types.ObjectId[];
    tokenVersion: number;
    deletedAt: Date | null;
    deletedBy: Types.ObjectId | null;
    createdAt: Date;
    updatedAt: Date;
}

export interface RoleDoc {
    code: string;
    name: string;
    description: string;
    permissionKeys: string[];
    isSystem: boolean;
    deletedAt: Date | null;
    deletedBy: Types.ObjectId | null;
    createdAt: Date;
    updatedAt: Date;
}

export interface PermissionSnapshotDoc {
    version: number;
    checksum: string;
    permissions: PermissionItem[];
    note: string;
    createdAt: Date;
}

export interface RefreshTokenDoc {
    tokenId: string;
    userId: string;
    familyId: string;
    tokenHash: string;
    revokedAt: Date | null;
    replacedByTokenId: string | null;
    userAgent: string | null;
    ip: string | null;
    expiresAt: Date;
    createdAt: Date;
}

export interface MongooseCollectionNames {
    users?: string;
    roles?: string;
    permissionSnapshots?: string;
    refreshTokens?: string;
}

export interface MongooseModelNames {
    user?: string;
    role?: string;
    permissionSnapshot?: string;
    refreshToken?: string;
}

export interface MongooseAdapterOptions {
    connection?: Connection;
    collectionPrefix?: string;
    modelPrefix?: string;
    collections?: MongooseCollectionNames;
    modelNames?: MongooseModelNames;
}

export interface MongooseModels {
    UserModel: Model<DefaultUserDoc>;
    RoleModel: Model<RoleDoc>;
    PermissionSnapshotModel: Model<PermissionSnapshotDoc>;
    RefreshTokenModel: Model<RefreshTokenDoc>;
}

const HEX_OBJECT_ID_REGEX = /^[a-fA-F0-9]{24}$/;

export function parseObjectId(id: string): Types.ObjectId | null {
    if (!HEX_OBJECT_ID_REGEX.test(id)) {
        return null;
    }
    return new Types.ObjectId(id);
}

export function requireObjectId(id: string, fieldName: string): Types.ObjectId {
    const parsed = parseObjectId(id);
    if (!parsed) {
        throw new AppError(400, ErrorCode.INVALID_ID, `Invalid ObjectId for '${fieldName}'`);
    }
    return parsed;
}

export function isMongoDuplicateKeyError(error: unknown): boolean {
    if (typeof error !== "object" || error === null) {
        return false;
    }
    return (error as { code?: unknown }).code === 11000;
}
