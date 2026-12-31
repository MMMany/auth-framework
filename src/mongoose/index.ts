import type { CoreUser } from "../core/ports/user.repository.js";
import { createMongooseModels } from "./models.js";
import { MongoosePermissionSnapshotRepository } from "./permission-snapshot.repository.js";
import { MongooseRefreshTokenStore } from "./refresh-token.store.js";
import { MongooseRoleRepository } from "./role.repository.js";
import type { CoreUserDoc, MongooseAdapterOptions, MongooseModels } from "./types.js";
import { createMongooseUserRepository, MongooseUserRepository } from "./user.repository.js";

export interface MongooseRepositories<
    TUser extends CoreUser = CoreUser,
    TCreateExtra = Record<never, never>,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
    TDoc extends CoreUserDoc = CoreUserDoc,
> {
    models: MongooseModels<TDoc>;
    users: MongooseUserRepository<TUser, TCreateExtra, TUpdateExtra, TListFilter, TDoc>;
    roles: MongooseRoleRepository;
    permissionSnapshots: MongoosePermissionSnapshotRepository;
    refreshTokenStore: MongooseRefreshTokenStore;
}

export function createMongooseRepositories<
    TUser extends CoreUser = CoreUser,
    TCreateExtra = Record<never, never>,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
    TDoc extends CoreUserDoc = CoreUserDoc,
>(
    options?: MongooseAdapterOptions<TUser, TCreateExtra, TUpdateExtra, TListFilter, TDoc>,
): MongooseRepositories<TUser, TCreateExtra, TUpdateExtra, TListFilter, TDoc> {
    const models = createMongooseModels<TDoc>(options);

    return {
        models,
        users: createMongooseUserRepository<TUser, TCreateExtra, TUpdateExtra, TListFilter, TDoc>(
            models.UserModel,
            options?.userExtension,
        ),
        roles: new MongooseRoleRepository(models.RoleModel),
        permissionSnapshots: new MongoosePermissionSnapshotRepository(models.PermissionSnapshotModel),
        refreshTokenStore: new MongooseRefreshTokenStore(models.RefreshTokenModel, options?.refreshTokenStoreOptions),
    };
}

export { createMongooseErrorMapper } from "./error-mapper.js";
export { createMongooseModels } from "./models.js";
export { MongoosePermissionSnapshotRepository } from "./permission-snapshot.repository.js";
export { MongooseRefreshTokenStore } from "./refresh-token.store.js";
export { MongooseRoleRepository } from "./role.repository.js";
export {
    createCoreUserSchema,
    createPermissionSnapshotSchema,
    createRefreshTokenSchema,
    createRoleSchema,
    DEFAULT_COLLECTION_NAMES,
    DEFAULT_MODEL_NAMES,
    type CollectionSchemaOptions,
    type RoleSchemaOptions,
} from "./schemas.js";
export type {
    CoreUserDoc,
    CoreUserSchemaOptions,
    ExtraUserSchemaDefinition,
    LeanCoreUserDoc,
    MongooseAdapterOptions,
    MongooseCollectionNames,
    MongooseModelNames,
    MongooseModels,
    MongooseModelsOptions,
    MongooseRefreshTokenStoreOptions,
    MongooseUserExtension,
    MongooseUserRepositoryOptions,
    PermissionSnapshotDoc,
    RefreshTokenDoc,
    RoleDoc,
} from "./types.js";
export { createMongooseUserRepository, MongooseUserRepository } from "./user.repository.js";
export {
    MongoosePasswordResetTokenStore,
    createMongoosePasswordResetTokenStore,
    createPasswordResetTokenModel,
    createPasswordResetTokenSchema,
    type MongoosePasswordResetTokenStoreOptions,
    type PasswordResetTokenDoc,
} from "../password-reset/mongoose.js";
