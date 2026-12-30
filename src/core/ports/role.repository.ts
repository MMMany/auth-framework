export interface RoleRecord {
    id: string;
    code: string;
    name: string;
    description: string;
    permissionKeys: string[];
    isSystem: boolean;
    deletedAt: Date | null;
    deletedBy: string | null;
    createdAt: Date;
    updatedAt: Date;
}

export interface CreateRoleRecordInput {
    code: string;
    name: string;
    description: string;
    permissionKeys: string[];
    isSystem?: boolean;
}

export interface UpdateRoleRecordInput {
    name?: string;
    description?: string;
    permissionKeys?: string[];
}

export interface ListRolesRepositoryQuery {
    includeDeleted: boolean;
    page: number;
    limit: number;
}

export interface SoftDeleteRoleInput {
    deletedBy: string;
    deletedAt: Date;
}

export interface RoleRepository {
    findById(id: string): Promise<RoleRecord | null>;
    findActiveById(id: string): Promise<RoleRecord | null>;
    findByCode(code: string): Promise<RoleRecord | null>;
    findActiveByCode(code: string): Promise<RoleRecord | null>;
    findActiveByIds(ids: readonly string[]): Promise<RoleRecord[]>;
    existsByCode(code: string): Promise<boolean>;
    list(query: ListRolesRepositoryQuery): Promise<{ items: RoleRecord[]; total: number }>;
    create(input: CreateRoleRecordInput): Promise<RoleRecord>;
    update(id: string, input: UpdateRoleRecordInput): Promise<RoleRecord | null>;
    softDelete(id: string, input: SoftDeleteRoleInput): Promise<RoleRecord | null>;
}
