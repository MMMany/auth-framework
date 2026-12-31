import { randomUUID } from "node:crypto";
import { AppError, ErrorCode } from "../errors/app-error.js";
import type {
    CreateRoleRecordInput,
    ListRolesRepositoryQuery,
    RoleRecord,
    RoleRepository,
    SoftDeleteRoleInput,
    UpdateRoleRecordInput,
} from "../ports/role.repository.js";

export interface InMemoryRoleRepositoryOptions {
    idGenerator?: () => string;
}

interface StoredRoleEntry {
    role: RoleRecord;
    seq: number;
}

function normalizeCode(code: string): string {
    return code.trim().toUpperCase();
}

function cloneRole(role: RoleRecord): RoleRecord {
    return {
        ...role,
        permissionKeys: [...role.permissionKeys],
        deletedAt: role.deletedAt ? new Date(role.deletedAt.getTime()) : null,
        createdAt: new Date(role.createdAt.getTime()),
        updatedAt: new Date(role.updatedAt.getTime()),
    };
}

export class InMemoryRoleRepository implements RoleRepository {
    private readonly byId = new Map<string, StoredRoleEntry>();
    private readonly idByCode = new Map<string, string>();
    private readonly idGenerator: () => string;
    private nextSeq = 0;

    constructor(options?: InMemoryRoleRepositoryOptions) {
        this.idGenerator = options?.idGenerator ?? (() => randomUUID());
    }

    clear(): void {
        this.byId.clear();
        this.idByCode.clear();
        this.nextSeq = 0;
    }

    async findById(id: string): Promise<RoleRecord | null> {
        const entry = this.byId.get(id);
        return entry ? cloneRole(entry.role) : null;
    }

    async findActiveById(id: string): Promise<RoleRecord | null> {
        const entry = this.byId.get(id);
        if (!entry || entry.role.deletedAt !== null) {
            return null;
        }
        return cloneRole(entry.role);
    }

    async findByCode(code: string): Promise<RoleRecord | null> {
        const id = this.idByCode.get(normalizeCode(code));
        if (!id) {
            return null;
        }
        const entry = this.byId.get(id);
        return entry ? cloneRole(entry.role) : null;
    }

    async findActiveByCode(code: string): Promise<RoleRecord | null> {
        const id = this.idByCode.get(normalizeCode(code));
        if (!id) {
            return null;
        }
        const entry = this.byId.get(id);
        if (!entry || entry.role.deletedAt !== null) {
            return null;
        }
        return cloneRole(entry.role);
    }

    async findActiveByIds(ids: readonly string[]): Promise<RoleRecord[]> {
        const uniqueIds = Array.from(new Set(ids));
        const results: RoleRecord[] = [];
        for (const id of uniqueIds) {
            const entry = this.byId.get(id);
            if (entry && entry.role.deletedAt === null) {
                results.push(cloneRole(entry.role));
            }
        }
        return results;
    }

    async existsByCode(code: string): Promise<boolean> {
        return this.idByCode.has(normalizeCode(code));
    }

    async list(query: ListRolesRepositoryQuery): Promise<{ items: RoleRecord[]; total: number }> {
        const matched: StoredRoleEntry[] = [];
        for (const entry of this.byId.values()) {
            if (!query.includeDeleted && entry.role.deletedAt !== null) {
                continue;
            }
            matched.push(entry);
        }

        matched.sort((a, b) => {
            const timeDiff = b.role.createdAt.getTime() - a.role.createdAt.getTime();
            return timeDiff !== 0 ? timeDiff : b.seq - a.seq;
        });

        const total = matched.length;
        const skip = Math.max(0, (query.page - 1) * query.limit);
        const items = matched.slice(skip, skip + query.limit).map((entry) => cloneRole(entry.role));

        return { items, total };
    }

    async create(input: CreateRoleRecordInput): Promise<RoleRecord> {
        const normalizedCode = normalizeCode(input.code);
        if (this.idByCode.has(normalizedCode)) {
            throw new AppError(409, ErrorCode.CONFLICT, `Role code '${normalizedCode}' already exists`, {
                fields: ["code"],
            });
        }

        const now = new Date();
        const id = this.idGenerator();
        const record: RoleRecord = {
            id,
            code: normalizedCode,
            name: input.name,
            description: input.description,
            permissionKeys: Array.from(new Set(input.permissionKeys)),
            isSystem: input.isSystem ?? false,
            deletedAt: null,
            deletedBy: null,
            createdAt: now,
            updatedAt: new Date(now.getTime()),
        };

        this.byId.set(id, { role: record, seq: ++this.nextSeq });
        this.idByCode.set(normalizedCode, id);
        return cloneRole(record);
    }

    async update(id: string, input: UpdateRoleRecordInput): Promise<RoleRecord | null> {
        const entry = this.byId.get(id);
        if (!entry || entry.role.deletedAt !== null) {
            return null;
        }

        if (input.name !== undefined) {
            entry.role.name = input.name;
        }
        if (input.description !== undefined) {
            entry.role.description = input.description;
        }
        if (input.permissionKeys !== undefined) {
            entry.role.permissionKeys = Array.from(new Set(input.permissionKeys));
        }
        entry.role.updatedAt = new Date();

        return cloneRole(entry.role);
    }

    async softDelete(id: string, input: SoftDeleteRoleInput): Promise<RoleRecord | null> {
        const entry = this.byId.get(id);
        if (!entry || entry.role.deletedAt !== null) {
            return null;
        }

        entry.role.deletedAt = new Date(input.deletedAt.getTime());
        entry.role.deletedBy = input.deletedBy;
        entry.role.updatedAt = new Date();

        return cloneRole(entry.role);
    }
}
