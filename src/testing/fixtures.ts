import type { JwtConfig } from "../core/config/types.js";
import { noopLogger } from "../core/logger/logger.js";
import type { CoreUser } from "../core/ports/user.repository.js";
import { signAccessToken } from "../core/security/jwt.js";
import type { MailMessage, MailProvider } from "../password-reset/port.js";
import { InMemoryPasswordResetTokenStore } from "./in-memory-password-reset-token.store.js";
import { InMemoryPermissionSnapshotRepository } from "./in-memory-permission-snapshot.repository.js";
import { InMemoryRefreshTokenStore } from "./in-memory-refresh-token.store.js";
import { InMemoryRoleRepository } from "./in-memory-role.repository.js";
import { InMemoryUserRepository, type InMemoryUserRepositoryOptions } from "./in-memory-user.repository.js";

export { noopLogger };

export class MockMailProvider implements MailProvider {
    public readonly sentMessages: MailMessage[] = [];

    async send(message: MailMessage): Promise<void> {
        this.sentMessages.push({
            to: message.to,
            subject: message.subject,
            html: message.html,
        });
    }

    clear(): void {
        this.sentMessages.length = 0;
    }
}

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

export function createTestAccessToken(
    user: Pick<CoreUser, "id" | "userId" | "tokenVersion">,
    jwtConfig: JwtConfig,
): string {
    return signAccessToken(
        {
            sub: user.id,
            userId: user.userId,
            tv: user.tokenVersion,
        },
        jwtConfig,
    );
}
