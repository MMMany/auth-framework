import mongoose, { type Model, type Schema } from "mongoose";
import {
    createCoreUserSchema,
    createPermissionSnapshotSchema,
    createRefreshTokenSchema,
    createRoleSchema,
    DEFAULT_COLLECTION_NAMES,
    DEFAULT_MODEL_NAMES,
} from "./schemas.js";
import type {
    CoreUserDoc,
    ExtraUserSchemaDefinition,
    MongooseModels,
    MongooseModelsOptions,
    PermissionSnapshotDoc,
    RefreshTokenDoc,
    RoleDoc,
} from "./types.js";

function mergeExtraFields<TDoc extends CoreUserDoc>(
    primary?: ExtraUserSchemaDefinition<TDoc>,
    secondary?: ExtraUserSchemaDefinition<TDoc>,
): ExtraUserSchemaDefinition<TDoc> | undefined {
    if (primary && secondary) {
        return { ...secondary, ...primary } as ExtraUserSchemaDefinition<TDoc>;
    }
    return primary ?? secondary;
}

function resolveUserSchema<TDoc extends CoreUserDoc>(
    options: MongooseModelsOptions<TDoc> | undefined,
    collectionName: string,
    userModelName: string,
    roleModelName: string,
): Schema<TDoc> {
    if (options?.userSchema) {
        return options.userSchema;
    }

    const extraFields = mergeExtraFields(options?.userSchemaOptions?.extraFields, options?.userExtension?.extraFields);
    const schemaOptionConfigure = options?.userSchemaOptions?.configureSchema;
    const extensionConfigure = options?.userExtension?.configureSchema;

    const configureSchema =
        schemaOptionConfigure || extensionConfigure
            ? (schema: Schema<TDoc>) => {
                  extensionConfigure?.(schema);
                  schemaOptionConfigure?.(schema);
              }
            : undefined;

    return createCoreUserSchema<TDoc>({
        collectionName,
        userModelName,
        roleModelName,
        ...(extraFields !== undefined ? { extraFields } : {}),
        ...(configureSchema !== undefined ? { configureSchema } : {}),
    });
}

export function createMongooseModels<TDoc extends CoreUserDoc = CoreUserDoc>(
    options?: MongooseModelsOptions<TDoc>,
): MongooseModels<TDoc> {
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
        (connection.models[userModelName] as Model<TDoc> | undefined) ??
        connection.model<TDoc>(
            userModelName,
            resolveUserSchema(options, usersCollection, userModelName, roleModelName),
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
