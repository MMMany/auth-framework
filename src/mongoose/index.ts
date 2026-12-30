import { createMongooseModels } from "./models.js";
import { MongoosePermissionSnapshotRepository } from "./permission-snapshot.repository.js";
import { MongooseRefreshTokenStore } from "./refresh-token.store.js";
import { MongooseRoleRepository } from "./role.repository.js";
import type { MongooseAdapterOptions, MongooseModels } from "./types.js";
import { createDefaultMongooseUserRepository, DefaultMongooseUserRepository } from "./user.repository.js";

export interface MongooseRepositories {
    models: MongooseModels;
    users: DefaultMongooseUserRepository;
    roles: MongooseRoleRepository;
    permissionSnapshots: MongoosePermissionSnapshotRepository;
    refreshTokenStore: MongooseRefreshTokenStore;
}

export function createMongooseRepositories(options?: MongooseAdapterOptions): MongooseRepositories {
    const models = createMongooseModels(options);

    return {
        models,
        users: createDefaultMongooseUserRepository(models.UserModel),
        roles: new MongooseRoleRepository(models.RoleModel),
        permissionSnapshots: new MongoosePermissionSnapshotRepository(models.PermissionSnapshotModel),
        refreshTokenStore: new MongooseRefreshTokenStore(models.RefreshTokenModel),
    };
}

export { createMongooseModels } from "./models.js";
export { MongoosePermissionSnapshotRepository } from "./permission-snapshot.repository.js";
export { MongooseRefreshTokenStore } from "./refresh-token.store.js";
export { MongooseRoleRepository } from "./role.repository.js";
export {
    createDefaultUserSchema,
    createPermissionSnapshotSchema,
    createRefreshTokenSchema,
    createRoleSchema,
    DEFAULT_COLLECTION_NAMES,
    DEFAULT_MODEL_NAMES,
    type CollectionSchemaOptions,
    type DefaultUserSchemaOptions,
    type RoleSchemaOptions,
} from "./schemas.js";
export type {
    DefaultUser,
    DefaultUserCreateExtra,
    DefaultUserDoc,
    DefaultUserListFilter,
    DefaultUserUpdateExtra,
    MongooseAdapterOptions,
    MongooseCollectionNames,
    MongooseModelNames,
    MongooseModels,
    PermissionSnapshotDoc,
    RefreshTokenDoc,
    RoleDoc,
} from "./types.js";
export { createDefaultMongooseUserRepository, DefaultMongooseUserRepository } from "./user.repository.js";
export {
    MongoosePasswordResetTokenStore,
    createMongoosePasswordResetTokenStore,
    createPasswordResetTokenModel,
    createPasswordResetTokenSchema,
    type MongoosePasswordResetTokenStoreOptions,
    type PasswordResetTokenDoc,
} from "../password-reset/mongoose.js";
