import type { Model, Types } from "mongoose";
import { AppError, ErrorCode } from "../core/errors/app-error.js";
import type {
    CreateRoleRecordInput,
    ListRolesRepositoryQuery,
    RoleRecord,
    RoleRepository,
    SoftDeleteRoleInput,
    UpdateRoleRecordInput,
} from "../core/ports/role.repository.js";
import { isMongoDuplicateKeyError, parseObjectId, requireObjectId, type RoleDoc } from "./types.js";

interface LeanRoleDoc extends RoleDoc {
    _id: Types.ObjectId;
}

function normalizeCode(code: string): string {
    return code.trim().toUpperCase();
}

function toRoleRecord(doc: LeanRoleDoc): RoleRecord {
    return {
        id: doc._id.toString(),
        code: doc.code,
        name: doc.name,
        description: doc.description,
        permissionKeys: [...(doc.permissionKeys ?? [])],
        isSystem: doc.isSystem,
        deletedAt: doc.deletedAt ?? null,
        deletedBy: doc.deletedBy ? doc.deletedBy.toString() : null,
        createdAt: doc.createdAt,
        updatedAt: doc.updatedAt,
    };
}

export class MongooseRoleRepository implements RoleRepository {
    private readonly model: Model<RoleDoc>;

    constructor(model: Model<RoleDoc>) {
        this.model = model;
    }

    async findById(id: string): Promise<RoleRecord | null> {
        const objectId = parseObjectId(id);
        if (!objectId) {
            return null;
        }

        const doc = await this.model.findById(objectId).lean<LeanRoleDoc>().exec();
        return doc ? toRoleRecord(doc) : null;
    }

    async findActiveById(id: string): Promise<RoleRecord | null> {
        const objectId = parseObjectId(id);
        if (!objectId) {
            return null;
        }

        const doc = await this.model.findOne({ _id: objectId, deletedAt: null }).lean<LeanRoleDoc>().exec();
        return doc ? toRoleRecord(doc) : null;
    }

    async findByCode(code: string): Promise<RoleRecord | null> {
        const doc = await this.model
            .findOne({ code: normalizeCode(code) })
            .lean<LeanRoleDoc>()
            .exec();
        return doc ? toRoleRecord(doc) : null;
    }

    async findActiveByCode(code: string): Promise<RoleRecord | null> {
        const doc = await this.model
            .findOne({ code: normalizeCode(code), deletedAt: null })
            .lean<LeanRoleDoc>()
            .exec();
        return doc ? toRoleRecord(doc) : null;
    }

    async findActiveByIds(ids: readonly string[]): Promise<RoleRecord[]> {
        const objectIds: Types.ObjectId[] = [];
        const seen = new Set<string>();

        for (const id of ids) {
            if (seen.has(id)) {
                continue;
            }
            seen.add(id);
            const parsed = parseObjectId(id);
            if (parsed) {
                objectIds.push(parsed);
            }
        }

        if (objectIds.length === 0) {
            return [];
        }

        const docs = await this.model
            .find({ _id: { $in: objectIds }, deletedAt: null })
            .lean<LeanRoleDoc[]>()
            .exec();

        return docs.map(toRoleRecord);
    }

    async existsByCode(code: string): Promise<boolean> {
        const doc = await this.model.exists({ code: normalizeCode(code) }).exec();
        return doc !== null;
    }

    async list(query: ListRolesRepositoryQuery): Promise<{ items: RoleRecord[]; total: number }> {
        const filter: Record<string, unknown> = {};
        if (!query.includeDeleted) {
            filter.deletedAt = null;
        }

        const skip = Math.max(0, (query.page - 1) * query.limit);

        const [docs, total] = await Promise.all([
            this.model
                .find(filter)
                .sort({ createdAt: -1, _id: -1 })
                .skip(skip)
                .limit(query.limit)
                .lean<LeanRoleDoc[]>()
                .exec(),
            this.model.countDocuments(filter).exec(),
        ]);

        return {
            items: docs.map(toRoleRecord),
            total,
        };
    }

    async create(input: CreateRoleRecordInput): Promise<RoleRecord> {
        const normalizedCode = normalizeCode(input.code);
        const deduplicatedKeys = Array.from(new Set(input.permissionKeys));

        try {
            const created = await this.model.create({
                code: normalizedCode,
                name: input.name,
                description: input.description,
                permissionKeys: deduplicatedKeys,
                isSystem: input.isSystem ?? false,
                deletedAt: null,
                deletedBy: null,
            });

            return toRoleRecord(created.toObject() as LeanRoleDoc);
        } catch (error) {
            if (isMongoDuplicateKeyError(error)) {
                throw new AppError(409, ErrorCode.ROLE_ALREADY_EXISTS, `Role code '${normalizedCode}' already exists`);
            }
            throw error;
        }
    }

    async update(id: string, input: UpdateRoleRecordInput): Promise<RoleRecord | null> {
        const objectId = parseObjectId(id);
        if (!objectId) {
            return null;
        }

        const updateFields: Partial<Pick<RoleDoc, "name" | "description" | "permissionKeys">> = {};
        if (input.name !== undefined) {
            updateFields.name = input.name;
        }
        if (input.description !== undefined) {
            updateFields.description = input.description;
        }
        if (input.permissionKeys !== undefined) {
            updateFields.permissionKeys = Array.from(new Set(input.permissionKeys));
        }

        const updated = await this.model
            .findOneAndUpdate({ _id: objectId, deletedAt: null }, { $set: updateFields }, { returnDocument: "after" })
            .lean<LeanRoleDoc>()
            .exec();

        return updated ? toRoleRecord(updated) : null;
    }

    async softDelete(id: string, input: SoftDeleteRoleInput): Promise<RoleRecord | null> {
        const objectId = parseObjectId(id);
        if (!objectId) {
            return null;
        }

        const deletedBy = requireObjectId(input.deletedBy, "deletedBy");

        const updated = await this.model
            .findOneAndUpdate(
                { _id: objectId, deletedAt: null },
                {
                    $set: {
                        deletedAt: input.deletedAt,
                        deletedBy,
                    },
                },
                { returnDocument: "after" },
            )
            .lean<LeanRoleDoc>()
            .exec();

        return updated ? toRoleRecord(updated) : null;
    }
}
