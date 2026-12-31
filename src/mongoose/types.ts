import { Types, type Connection, type Model, type Schema, type SchemaDefinition } from "mongoose";
import { AppError, ErrorCode } from "../core/errors/app-error.js";
import type { PermissionItem } from "../core/ports/permission-snapshot.repository.js";
import type { BaseListUsersQuery, CoreUser, UserStatus } from "../core/ports/user.repository.js";

export interface CoreUserDoc {
    userId: string;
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

export type LeanCoreUserDoc<TDoc extends CoreUserDoc = CoreUserDoc> = TDoc & {
    _id: Types.ObjectId;
};

export type ExtraUserSchemaDefinition<TDoc extends CoreUserDoc = CoreUserDoc> = keyof Omit<
    TDoc,
    keyof CoreUserDoc
> extends never
    ? SchemaDefinition
    : SchemaDefinition<Omit<TDoc, keyof CoreUserDoc>, TDoc>;

export interface CoreUserSchemaOptions<TDoc extends CoreUserDoc = CoreUserDoc> {
    collectionName?: string;
    userModelName?: string;
    roleModelName?: string;
    extraFields?: ExtraUserSchemaDefinition<TDoc>;
    configureSchema?: (schema: Schema<TDoc>) => void;
}

export interface MongooseUserRepositoryOptions<
    TUser extends CoreUser = CoreUser,
    TCreateExtra = Record<never, never>,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
    TDoc extends CoreUserDoc = CoreUserDoc,
> {
    toDomainExtra?: (doc: LeanCoreUserDoc<TDoc>) => Omit<TUser, keyof CoreUser>;
    toCreateDocExtra?: (input: TCreateExtra) => Record<string, unknown>;
    toUpdateFields?: (input: TUpdateExtra) => Record<string, unknown>;
    buildListFilter?: (
        query: BaseListUsersQuery & TListFilter,
        baseFilter: Record<string, unknown>,
    ) => Record<string, unknown>;
    searchFields?: readonly string[];
}

export interface MongooseUserExtension<
    TUser extends CoreUser = CoreUser,
    TCreateExtra = Record<never, never>,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
    TDoc extends CoreUserDoc = CoreUserDoc,
> extends MongooseUserRepositoryOptions<TUser, TCreateExtra, TUpdateExtra, TListFilter, TDoc> {
    extraFields?: ExtraUserSchemaDefinition<TDoc>;
    configureSchema?: (schema: Schema<TDoc>) => void;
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

export interface MongooseRefreshTokenStoreOptions {
    /**
     * When true, `rotate()` executes revoke + create inside a MongoDB transaction
     * (`model.db.startSession()` + `session.withTransaction()`).
     * Requires a MongoDB replica set or sharded cluster.
     * Defaults to `false` for standalone MongoDB compatibility.
     */
    useTransaction?: boolean;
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

export interface MongooseModelsOptions<TDoc extends CoreUserDoc = CoreUserDoc> {
    connection?: Connection;
    collectionPrefix?: string;
    modelPrefix?: string;
    collections?: MongooseCollectionNames;
    modelNames?: MongooseModelNames;
    userSchema?: Schema<TDoc>;
    userSchemaOptions?: Pick<CoreUserSchemaOptions<TDoc>, "extraFields" | "configureSchema">;
    userExtension?: Pick<CoreUserSchemaOptions<TDoc>, "extraFields" | "configureSchema">;
}

export interface MongooseAdapterOptions<
    TUser extends CoreUser = CoreUser,
    TCreateExtra = Record<never, never>,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
    TDoc extends CoreUserDoc = CoreUserDoc,
> extends Omit<MongooseModelsOptions<TDoc>, "userExtension"> {
    userExtension?: MongooseUserExtension<TUser, TCreateExtra, TUpdateExtra, TListFilter, TDoc>;
    refreshTokenStoreOptions?: MongooseRefreshTokenStoreOptions;
}

export interface MongooseModels<TDoc extends CoreUserDoc = CoreUserDoc> {
    UserModel: Model<TDoc>;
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
