import type { CoreUser } from "../ports/user.repository.js";
import {
    InMemoryPasswordResetTokenStore,
    type InMemoryPasswordResetTokenStoreOptions,
} from "./in-memory-password-reset-token.store.js";
import {
    InMemoryPermissionSnapshotRepository,
    type InMemoryPermissionSnapshotRepositoryOptions,
} from "./in-memory-permission-snapshot.repository.js";
import { InMemoryRefreshTokenStore } from "./in-memory-refresh-token.store.js";
import { InMemoryRoleRepository, type InMemoryRoleRepositoryOptions } from "./in-memory-role.repository.js";
import { InMemoryUserRepository, type InMemoryUserRepositoryOptions } from "./in-memory-user.repository.js";

export {
    InMemoryPasswordResetTokenStore,
    InMemoryPermissionSnapshotRepository,
    InMemoryRefreshTokenStore,
    InMemoryRoleRepository,
    InMemoryUserRepository,
    type InMemoryPasswordResetTokenStoreOptions,
    type InMemoryPermissionSnapshotRepositoryOptions,
    type InMemoryRoleRepositoryOptions,
    type InMemoryUserRepositoryOptions,
};

export interface InMemoryRepositories<
    TUser extends CoreUser = CoreUser,
    TCreateExtra = Record<never, never>,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
> {
    users: InMemoryUserRepository<TUser, TCreateExtra, TUpdateExtra, TListFilter>;
    roles: InMemoryRoleRepository;
    permissionSnapshots: InMemoryPermissionSnapshotRepository;
    refreshTokenStore: InMemoryRefreshTokenStore;
    passwordResetTokenStore: InMemoryPasswordResetTokenStore;
}

export function createInMemoryRepositories<
    TUser extends CoreUser = CoreUser,
    TCreateExtra = Record<never, never>,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
>(
    options?: InMemoryUserRepositoryOptions<TUser, TUpdateExtra, TListFilter>,
): InMemoryRepositories<TUser, TCreateExtra, TUpdateExtra, TListFilter> {
    return {
        users: new InMemoryUserRepository<TUser, TCreateExtra, TUpdateExtra, TListFilter>(options),
        roles: new InMemoryRoleRepository(),
        permissionSnapshots: new InMemoryPermissionSnapshotRepository(),
        refreshTokenStore: new InMemoryRefreshTokenStore(),
        passwordResetTokenStore: new InMemoryPasswordResetTokenStore(),
    };
}
