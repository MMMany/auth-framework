import mongoose, { type Model } from "mongoose";
import {
    createDefaultUserSchema,
    createPermissionSnapshotSchema,
    createRefreshTokenSchema,
    createRoleSchema,
    DEFAULT_COLLECTION_NAMES,
    DEFAULT_MODEL_NAMES,
} from "./schemas.js";
import type {
    DefaultUserDoc,
    MongooseAdapterOptions,
    MongooseModels,
    PermissionSnapshotDoc,
    RefreshTokenDoc,
    RoleDoc,
} from "./types.js";

export function createMongooseModels(options?: MongooseAdapterOptions): MongooseModels {
    const connection = options?.connection ?? mongoose.connection;
    const collectionPrefix = options?.collectionPrefix ?? "";
    const modelPrefix = options?.modelPrefix ?? "";

    const usersCollection = options?.collections?.users ?? `${collectionPrefix}${DEFAULT_COLLECTION_NAMES.users}`;
    const rolesCollection = options?.collections?.roles ?? `${collectionPrefix}${DEFAULT_COLLECTION_NAMES.roles}`;
    const permissionSnapshotsCollection =
        options?.collections?.permissionSnapshots ??
        `${collectionPrefix}${DEFAULT_COLLECTION_NAMES.permissionSnapshots}`;
    const refreshTokensCollection =
        options?.collections?.refreshTokens ?? `${collectionPrefix}${DEFAULT_COLLECTION_NAMES.refreshTokens}`;

    const userModelName = options?.modelNames?.user ?? `${modelPrefix}${DEFAULT_MODEL_NAMES.user}`;
    const roleModelName = options?.modelNames?.role ?? `${modelPrefix}${DEFAULT_MODEL_NAMES.role}`;
    const permissionSnapshotModelName =
        options?.modelNames?.permissionSnapshot ?? `${modelPrefix}${DEFAULT_MODEL_NAMES.permissionSnapshot}`;
    const refreshTokenModelName =
        options?.modelNames?.refreshToken ?? `${modelPrefix}${DEFAULT_MODEL_NAMES.refreshToken}`;

    const UserModel =
        (connection.models[userModelName] as Model<DefaultUserDoc> | undefined) ??
        connection.model<DefaultUserDoc>(
            userModelName,
            createDefaultUserSchema({
                collectionName: usersCollection,
                userModelName,
                roleModelName,
            }),
            usersCollection,
        );

    const RoleModel =
        (connection.models[roleModelName] as Model<RoleDoc> | undefined) ??
        connection.model<RoleDoc>(
            roleModelName,
            createRoleSchema({
                collectionName: rolesCollection,
                userModelName,
            }),
            rolesCollection,
        );

    const PermissionSnapshotModel =
        (connection.models[permissionSnapshotModelName] as Model<PermissionSnapshotDoc> | undefined) ??
        connection.model<PermissionSnapshotDoc>(
            permissionSnapshotModelName,
            createPermissionSnapshotSchema({
                collectionName: permissionSnapshotsCollection,
            }),
            permissionSnapshotsCollection,
        );

    const RefreshTokenModel =
        (connection.models[refreshTokenModelName] as Model<RefreshTokenDoc> | undefined) ??
        connection.model<RefreshTokenDoc>(
            refreshTokenModelName,
            createRefreshTokenSchema({
                collectionName: refreshTokensCollection,
            }),
            refreshTokensCollection,
        );

    return {
        UserModel,
        RoleModel,
        PermissionSnapshotModel,
        RefreshTokenModel,
    };
}
