export type UserStatus = "PENDING" | "ACTIVE" | "REJECTED";

export interface CoreUser {
    id: string;
    userId: string;
    passwordHash: string;
    status: UserStatus;
    rejectedReason: string | null;
    approvedBy: string | null;
    approvedAt: Date | null;
    roleIds: string[];
    tokenVersion: number;
    deletedAt: Date | null;
    deletedBy: string | null;
    createdAt: Date;
    updatedAt: Date;
}

export interface CreateCoreUserInput {
    userId: string;
    passwordHash: string;
    status: UserStatus;
    roleIds: string[];
    rejectedReason?: string | null;
    approvedBy?: string | null;
    approvedAt?: Date | null;
}

export interface BaseListUsersQuery {
    page: number;
    limit: number;
    status?: UserStatus;
    search?: string;
    includeDeleted: boolean;
}

export interface ApproveUserInput {
    approvedBy: string;
    approvedAt: Date;
    roleIds: string[];
    /**
     * Optional optimistic concurrency guard: when provided, the repository should
     * only apply the approval if the user's current status matches this value.
     */
    expectedStatus?: UserStatus;
}

export interface RejectUserInput {
    approvedBy: string;
    approvedAt: Date;
    reason: string | null;
}

export interface SoftDeleteUserInput {
    deletedBy: string;
    deletedAt: Date;
}

export interface UpdatePasswordOptions {
    requireActive?: boolean;
}

export interface UserRepository<
    TUser extends CoreUser = CoreUser,
    TCreateExtra = Record<never, never>,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
> {
    existsByUserId(userId: string): Promise<boolean>;
    findById(id: string): Promise<TUser | null>;
    findActiveById(id: string): Promise<TUser | null>;
    findByUserId(userId: string): Promise<TUser | null>;
    findActiveByUserId(userId: string): Promise<TUser | null>;
    create(input: CreateCoreUserInput & TCreateExtra): Promise<TUser>;
    incrementTokenVersion(id: string): Promise<boolean>;
    updatePasswordAndIncrementTokenVersion(
        id: string,
        passwordHash: string,
        options?: UpdatePasswordOptions,
    ): Promise<TUser | null>;
    /**
     * Atomically transitions a non-deleted, non-ACTIVE user to ACTIVE.
     * Must return null if the user does not exist, is soft-deleted, is already ACTIVE,
     * or does not match `input.expectedStatus` when specified.
     */
    approve(id: string, input: ApproveUserInput): Promise<TUser | null>;
    /**
     * Atomically transitions a non-deleted PENDING user to REJECTED.
     * Must return null if the user does not exist, is soft-deleted, or is not PENDING.
     */
    reject(id: string, input: RejectUserInput): Promise<TUser | null>;
    addRoles(id: string, roleIds: readonly string[]): Promise<TUser | null>;
    removeRole(id: string, roleId: string): Promise<TUser | null>;
    softDelete(id: string, input: SoftDeleteUserInput): Promise<TUser | null>;
    hasActiveUserWithRole(roleId: string): Promise<boolean>;
    list?(query: BaseListUsersQuery & TListFilter): Promise<{ items: TUser[]; total: number }>;
    updateProfile?(id: string, input: TUpdateExtra): Promise<TUser | null>;
}
