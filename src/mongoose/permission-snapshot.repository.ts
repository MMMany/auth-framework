import type { Model, Types } from "mongoose";
import { AppError, ErrorCode } from "../core/errors/app-error.js";
import type {
    CreatePermissionSnapshotInput,
    ListPermissionSnapshotsRepositoryQuery,
    PermissionSnapshotRecord,
    PermissionSnapshotRepository,
} from "../core/ports/permission-snapshot.repository.js";
import { isMongoDuplicateKeyError, type PermissionSnapshotDoc } from "./types.js";

interface LeanPermissionSnapshotDoc extends PermissionSnapshotDoc {
    _id: Types.ObjectId;
}

function toPermissionSnapshotRecord(doc: LeanPermissionSnapshotDoc): PermissionSnapshotRecord {
    return {
        id: doc._id.toString(),
        version: doc.version,
        checksum: doc.checksum,
        permissions: (doc.permissions ?? []).map((item) => ({
            key: item.key,
            resource: item.resource,
            action: item.action,
            description: item.description,
            category: item.category,
        })),
        note: doc.note,
        createdAt: doc.createdAt,
    };
}

export class MongoosePermissionSnapshotRepository implements PermissionSnapshotRepository {
    private readonly model: Model<PermissionSnapshotDoc>;

    constructor(model: Model<PermissionSnapshotDoc>) {
        this.model = model;
    }

    async findLatest(): Promise<PermissionSnapshotRecord | null> {
        const doc = await this.model.findOne().sort({ version: -1 }).lean<LeanPermissionSnapshotDoc>().exec();

        return doc ? toPermissionSnapshotRecord(doc) : null;
    }

    async list(
        query: ListPermissionSnapshotsRepositoryQuery,
    ): Promise<{ items: PermissionSnapshotRecord[]; total: number }> {
        const skip = Math.max(0, (query.page - 1) * query.limit);

        const [docs, total] = await Promise.all([
            this.model
                .find()
                .sort({ version: -1 })
                .skip(skip)
                .limit(query.limit)
                .lean<LeanPermissionSnapshotDoc[]>()
                .exec(),
            this.model.countDocuments().exec(),
        ]);

        return {
            items: docs.map(toPermissionSnapshotRecord),
            total,
        };
    }

    async create(input: CreatePermissionSnapshotInput): Promise<PermissionSnapshotRecord> {
        try {
            const created = await this.model.create({
                version: input.version,
                checksum: input.checksum,
                permissions: input.permissions.map((item) => ({
                    key: item.key,
                    resource: item.resource,
                    action: item.action,
                    description: item.description,
                    category: item.category,
                })),
                note: input.note,
            });

            return toPermissionSnapshotRecord(created.toObject() as LeanPermissionSnapshotDoc);
        } catch (error) {
            if (isMongoDuplicateKeyError(error)) {
                throw new AppError(409, ErrorCode.CONFLICT, "Permission snapshot version or checksum already exists");
            }
            throw error;
        }
    }
}
