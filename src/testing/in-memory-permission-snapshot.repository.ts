import { randomUUID } from "node:crypto";
import { AppError, ErrorCode } from "../core/errors/app-error.js";
import type {
    CreatePermissionSnapshotInput,
    ListPermissionSnapshotsRepositoryQuery,
    PermissionSnapshotRecord,
    PermissionSnapshotRepository,
} from "../core/ports/permission-snapshot.repository.js";

export interface InMemoryPermissionSnapshotRepositoryOptions {
    idGenerator?: () => string;
}

function cloneSnapshot(snapshot: PermissionSnapshotRecord): PermissionSnapshotRecord {
    return {
        id: snapshot.id,
        version: snapshot.version,
        checksum: snapshot.checksum,
        note: snapshot.note,
        createdAt: new Date(snapshot.createdAt.getTime()),
        permissions: snapshot.permissions.map((item) => ({ ...item })),
    };
}

export class InMemoryPermissionSnapshotRepository implements PermissionSnapshotRepository {
    private readonly snapshots: PermissionSnapshotRecord[] = [];
    private readonly versions = new Set<number>();
    private readonly checksums = new Set<string>();
    private readonly idGenerator: () => string;

    constructor(options?: InMemoryPermissionSnapshotRepositoryOptions) {
        this.idGenerator = options?.idGenerator ?? (() => randomUUID());
    }

    clear(): void {
        this.snapshots.length = 0;
        this.versions.clear();
        this.checksums.clear();
    }

    async findLatest(): Promise<PermissionSnapshotRecord | null> {
        if (this.snapshots.length === 0) {
            return null;
        }

        let latest = this.snapshots[0];
        for (let i = 1; i < this.snapshots.length; i += 1) {
            if (this.snapshots[i].version > latest.version) {
                latest = this.snapshots[i];
            }
        }
        return cloneSnapshot(latest);
    }

    async list(
        query: ListPermissionSnapshotsRepositoryQuery,
    ): Promise<{ items: PermissionSnapshotRecord[]; total: number }> {
        const sorted = [...this.snapshots].sort((a, b) => b.version - a.version);
        const total = sorted.length;
        const skip = Math.max(0, (query.page - 1) * query.limit);
        const items = sorted.slice(skip, skip + query.limit).map(cloneSnapshot);

        return { items, total };
    }

    async create(input: CreatePermissionSnapshotInput): Promise<PermissionSnapshotRecord> {
        if (this.versions.has(input.version)) {
            throw new AppError(409, ErrorCode.CONFLICT, `Permission snapshot version ${input.version} already exists`);
        }

        if (this.checksums.has(input.checksum)) {
            throw new AppError(409, ErrorCode.CONFLICT, "Permission snapshot checksum already exists");
        }

        const record: PermissionSnapshotRecord = {
            id: this.idGenerator(),
            version: input.version,
            checksum: input.checksum,
            note: input.note,
            permissions: input.permissions.map((item) => ({ ...item })),
            createdAt: new Date(),
        };

        this.snapshots.push(record);
        this.versions.add(record.version);
        this.checksums.add(record.checksum);

        return cloneSnapshot(record);
    }
}
