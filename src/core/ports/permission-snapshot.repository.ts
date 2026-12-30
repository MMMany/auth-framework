export interface PermissionItem {
    key: string;
    resource: string;
    action: string;
    description: string;
    category: string;
}

export interface PermissionSnapshotRecord {
    id: string;
    version: number;
    checksum: string;
    permissions: PermissionItem[];
    note: string;
    createdAt: Date;
}

export interface CreatePermissionSnapshotInput {
    version: number;
    checksum: string;
    permissions: PermissionItem[];
    note: string;
}

export interface ListPermissionSnapshotsRepositoryQuery {
    page: number;
    limit: number;
}

export interface PermissionSnapshotRepository {
    findLatest(): Promise<PermissionSnapshotRecord | null>;
    list(query: ListPermissionSnapshotsRepositoryQuery): Promise<{ items: PermissionSnapshotRecord[]; total: number }>;
    create(input: CreatePermissionSnapshotInput): Promise<PermissionSnapshotRecord>;
}
