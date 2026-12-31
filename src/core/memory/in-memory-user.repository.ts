import { randomUUID } from "node:crypto";
import { AppError, ErrorCode } from "../errors/app-error.js";
import type {
    ApproveUserInput,
    BaseListUsersQuery,
    CoreUser,
    CreateCoreUserInput,
    RejectUserInput,
    SoftDeleteUserInput,
    UpdatePasswordOptions,
    UserRepository,
} from "../ports/user.repository.js";

export interface InMemoryUserRepositoryOptions<
    TUser extends CoreUser = CoreUser,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
> {
    filterMatcher?: (user: TUser, filter: BaseListUsersQuery & TListFilter) => boolean;
    searchMatcher?: (user: TUser, search: string) => boolean;
    applyUpdate?: (user: TUser, input: TUpdateExtra) => TUser;
    idGenerator?: () => string;
}

interface StoredUserEntry<TUser extends CoreUser> {
    user: TUser;
    seq: number;
}

function normalizeUserId(userId: string): string {
    return userId.trim().toLowerCase();
}

function cloneUser<TUser extends CoreUser>(user: TUser): TUser {
    return {
        ...user,
        roleIds: [...user.roleIds],
        approvedAt: user.approvedAt ? new Date(user.approvedAt.getTime()) : null,
        deletedAt: user.deletedAt ? new Date(user.deletedAt.getTime()) : null,
        createdAt: new Date(user.createdAt.getTime()),
        updatedAt: new Date(user.updatedAt.getTime()),
    };
}

export class InMemoryUserRepository<
    TUser extends CoreUser = CoreUser,
    TCreateExtra = Record<never, never>,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
> implements UserRepository<TUser, TCreateExtra, TUpdateExtra, TListFilter> {
    private readonly byId = new Map<string, StoredUserEntry<TUser>>();
    private readonly idByUserId = new Map<string, string>();
    private readonly filterMatcher?: (user: TUser, filter: BaseListUsersQuery & TListFilter) => boolean;
    private readonly searchMatcher?: (user: TUser, search: string) => boolean;
    private readonly applyUpdate?: (user: TUser, input: TUpdateExtra) => TUser;
    private readonly idGenerator: () => string;
    private nextSeq = 0;

    constructor(options?: InMemoryUserRepositoryOptions<TUser, TUpdateExtra, TListFilter>) {
        this.filterMatcher = options?.filterMatcher;
        this.searchMatcher = options?.searchMatcher;
        this.applyUpdate = options?.applyUpdate;
        this.idGenerator = options?.idGenerator ?? (() => randomUUID());
    }

    clear(): void {
        this.byId.clear();
        this.idByUserId.clear();
        this.nextSeq = 0;
    }

    async existsByUserId(userId: string): Promise<boolean> {
        return this.idByUserId.has(normalizeUserId(userId));
    }

    async findById(id: string): Promise<TUser | null> {
        const entry = this.byId.get(id);
        return entry ? cloneUser(entry.user) : null;
    }

    async findActiveById(id: string): Promise<TUser | null> {
        const entry = this.byId.get(id);
        if (!entry || entry.user.deletedAt !== null) {
            return null;
        }
        return cloneUser(entry.user);
    }

    async findByUserId(userId: string): Promise<TUser | null> {
        const id = this.idByUserId.get(normalizeUserId(userId));
        if (!id) {
            return null;
        }
        const entry = this.byId.get(id);
        return entry ? cloneUser(entry.user) : null;
    }

    async findActiveByUserId(userId: string): Promise<TUser | null> {
        const id = this.idByUserId.get(normalizeUserId(userId));
        if (!id) {
            return null;
        }
        const entry = this.byId.get(id);
        if (!entry || entry.user.deletedAt !== null || entry.user.status !== "ACTIVE") {
            return null;
        }
        return cloneUser(entry.user);
    }

    async create(input: CreateCoreUserInput & TCreateExtra): Promise<TUser> {
        const normalizedUserId = normalizeUserId(input.userId);
        if (this.idByUserId.has(normalizedUserId)) {
            throw new AppError(409, ErrorCode.USER_ALREADY_EXISTS, "User already exists");
        }

        const now = new Date();
        const id = this.idGenerator();
        const record = {
            ...input,
            id,
            userId: normalizedUserId,
            passwordHash: input.passwordHash,
            status: input.status,
            rejectedReason: input.rejectedReason ?? null,
            approvedBy: input.approvedBy ?? null,
            approvedAt: input.approvedAt ? new Date(input.approvedAt.getTime()) : null,
            roleIds: Array.from(new Set(input.roleIds)),
            tokenVersion: 0,
            deletedAt: null,
            deletedBy: null,
            createdAt: now,
            updatedAt: new Date(now.getTime()),
        } as unknown as TUser;

        const stored = cloneUser(record);
        this.byId.set(id, { user: stored, seq: ++this.nextSeq });
        this.idByUserId.set(normalizedUserId, id);

        return cloneUser(stored);
    }

    async incrementTokenVersion(id: string): Promise<boolean> {
        const entry = this.byId.get(id);
        if (!entry || entry.user.deletedAt !== null) {
            return false;
        }

        entry.user.tokenVersion += 1;
        entry.user.updatedAt = new Date();
        return true;
    }

    async updatePasswordAndIncrementTokenVersion(
        id: string,
        passwordHash: string,
        options?: UpdatePasswordOptions,
    ): Promise<TUser | null> {
        const entry = this.byId.get(id);
        if (!entry || entry.user.deletedAt !== null) {
            return null;
        }

        if (options?.requireActive && entry.user.status !== "ACTIVE") {
            return null;
        }

        entry.user.passwordHash = passwordHash;
        entry.user.tokenVersion += 1;
        entry.user.updatedAt = new Date();
        return cloneUser(entry.user);
    }

    async approve(id: string, input: ApproveUserInput): Promise<TUser | null> {
        const entry = this.byId.get(id);
        if (!entry || entry.user.deletedAt !== null || entry.user.status === "ACTIVE") {
            return null;
        }
        if (input.expectedStatus !== undefined && entry.user.status !== input.expectedStatus) {
            return null;
        }

        entry.user.status = "ACTIVE";
        entry.user.rejectedReason = null;
        entry.user.approvedBy = input.approvedBy;
        entry.user.approvedAt = new Date(input.approvedAt.getTime());
        entry.user.roleIds = Array.from(new Set(input.roleIds));
        entry.user.updatedAt = new Date();
        return cloneUser(entry.user);
    }

    async reject(id: string, input: RejectUserInput): Promise<TUser | null> {
        const entry = this.byId.get(id);
        if (!entry || entry.user.deletedAt !== null || entry.user.status !== "PENDING") {
            return null;
        }

        entry.user.status = "REJECTED";
        entry.user.rejectedReason = input.reason;
        entry.user.approvedBy = input.approvedBy;
        entry.user.approvedAt = new Date(input.approvedAt.getTime());
        entry.user.updatedAt = new Date();
        return cloneUser(entry.user);
    }

    async addRoles(id: string, roleIds: readonly string[]): Promise<TUser | null> {
        const entry = this.byId.get(id);
        if (!entry || entry.user.deletedAt !== null) {
            return null;
        }

        entry.user.roleIds = Array.from(new Set([...entry.user.roleIds, ...roleIds]));
        entry.user.updatedAt = new Date();
        return cloneUser(entry.user);
    }

    async removeRole(id: string, roleId: string): Promise<TUser | null> {
        const entry = this.byId.get(id);
        if (!entry || entry.user.deletedAt !== null) {
            return null;
        }

        entry.user.roleIds = entry.user.roleIds.filter((existingId) => existingId !== roleId);
        entry.user.updatedAt = new Date();
        return cloneUser(entry.user);
    }

    async softDelete(id: string, input: SoftDeleteUserInput): Promise<TUser | null> {
        const entry = this.byId.get(id);
        if (!entry || entry.user.deletedAt !== null) {
            return null;
        }

        entry.user.deletedAt = new Date(input.deletedAt.getTime());
        entry.user.deletedBy = input.deletedBy;
        entry.user.tokenVersion += 1;
        entry.user.updatedAt = new Date();
        return cloneUser(entry.user);
    }

    async hasActiveUserWithRole(roleId: string): Promise<boolean> {
        for (const { user } of this.byId.values()) {
            if (user.deletedAt === null && user.roleIds.includes(roleId)) {
                return true;
            }
        }
        return false;
    }

    private matchesListQuery(
        user: TUser,
        query: BaseListUsersQuery & TListFilter,
        trimmedSearch: string | undefined,
        normalizedSearch: string | undefined,
    ): boolean {
        if (!query.includeDeleted && user.deletedAt !== null) {
            return false;
        }
        if (query.status !== undefined && user.status !== query.status) {
            return false;
        }
        if (normalizedSearch !== undefined && trimmedSearch !== undefined) {
            const searchMatches = this.searchMatcher
                ? this.searchMatcher(cloneUser(user), trimmedSearch)
                : user.userId.toLowerCase().includes(normalizedSearch);
            if (!searchMatches) {
                return false;
            }
        }
        return !this.filterMatcher || this.filterMatcher(cloneUser(user), query);
    }

    async list(query: BaseListUsersQuery & TListFilter): Promise<{ items: TUser[]; total: number }> {
        const trimmedSearch = query.search?.trim();
        const normalizedSearch = trimmedSearch ? trimmedSearch.toLowerCase() : undefined;

        const matched = Array.from(this.byId.values()).filter(({ user }) =>
            this.matchesListQuery(user, query, trimmedSearch, normalizedSearch),
        );

        matched.sort((a, b) => {
            const timeDiff = b.user.createdAt.getTime() - a.user.createdAt.getTime();
            return timeDiff !== 0 ? timeDiff : b.seq - a.seq;
        });

        const total = matched.length;
        const skip = Math.max(0, (query.page - 1) * query.limit);
        const items = matched.slice(skip, skip + query.limit).map((entry) => cloneUser(entry.user));

        return { items, total };
    }

    async updateProfile(id: string, input: TUpdateExtra): Promise<TUser | null> {
        const entry = this.byId.get(id);
        if (!entry || entry.user.deletedAt !== null) {
            return null;
        }

        const updated = this.applyUpdate
            ? this.applyUpdate(cloneUser(entry.user), input)
            : (() => {
                  const patch: Record<string, unknown> = {};
                  for (const [key, value] of Object.entries(input as Record<string, unknown>)) {
                      if (value !== undefined) {
                          patch[key] = value;
                      }
                  }
                  return {
                      ...entry.user,
                      ...patch,
                  } as TUser;
              })();

        const next = cloneUser({
            ...updated,
            id: entry.user.id,
            userId: entry.user.userId,
            updatedAt: new Date(),
        });
        entry.user = next;
        return cloneUser(next);
    }
}
