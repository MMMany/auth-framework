import type { Model } from "mongoose";
import { AppError, ErrorCode } from "../core/errors/app-error.js";
import type {
    ApproveUserInput,
    BaseListUsersQuery,
    CoreUser,
    CreateCoreUserInput,
    RejectUserInput,
    SoftDeleteUserInput,
    UpdatePasswordOptions,
    UserRepository,
} from "../core/ports/user.repository.js";
import {
    isMongoDuplicateKeyError,
    parseObjectId,
    requireObjectId,
    type CoreUserDoc,
    type LeanCoreUserDoc,
    type MongooseUserRepositoryOptions,
} from "./types.js";

const DEFAULT_SEARCH_FIELDS: readonly string[] = ["userId"];

const PROTECTED_CORE_USER_FIELDS = new Set<string>([
    "_id",
    "id",
    "userId",
    "passwordHash",
    "status",
    "rejectedReason",
    "approvedBy",
    "approvedAt",
    "roleIds",
    "tokenVersion",
    "deletedAt",
    "deletedBy",
    "createdAt",
    "updatedAt",
]);

function normalizeUserId(userId: string): string {
    return userId.trim().toLowerCase();
}

function escapeRegex(value: string): string {
    return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function extractSafeUpdateFields(input: unknown): Record<string, unknown> {
    if (typeof input !== "object" || input === null) {
        return {};
    }

    const fields: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(input as Record<string, unknown>)) {
        if (value !== undefined && !PROTECTED_CORE_USER_FIELDS.has(key)) {
            fields[key] = value;
        }
    }
    return fields;
}

export class MongooseUserRepository<
    TUser extends CoreUser = CoreUser,
    TCreateExtra = Record<never, never>,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
    TDoc extends CoreUserDoc = CoreUserDoc,
> implements UserRepository<TUser, TCreateExtra, TUpdateExtra, TListFilter> {
    private readonly model: Model<TDoc>;
    private readonly toDomainExtra?: (doc: LeanCoreUserDoc<TDoc>) => Omit<TUser, keyof CoreUser>;
    private readonly toCreateDocExtra?: (input: TCreateExtra) => Record<string, unknown>;
    private readonly toUpdateFields?: (input: TUpdateExtra) => Record<string, unknown>;
    private readonly buildListFilter?: (
        query: BaseListUsersQuery & TListFilter,
        baseFilter: Record<string, unknown>,
    ) => Record<string, unknown>;
    private readonly searchFields: readonly string[];

    constructor(
        model: Model<TDoc>,
        options?: MongooseUserRepositoryOptions<TUser, TCreateExtra, TUpdateExtra, TListFilter, TDoc>,
    ) {
        this.model = model;
        this.toDomainExtra = options?.toDomainExtra;
        this.toCreateDocExtra = options?.toCreateDocExtra;
        this.toUpdateFields = options?.toUpdateFields;
        this.buildListFilter = options?.buildListFilter;
        this.searchFields = options?.searchFields !== undefined ? [...options.searchFields] : DEFAULT_SEARCH_FIELDS;
    }

    private toDomain(doc: LeanCoreUserDoc<TDoc>): TUser {
        const base: CoreUser = {
            id: doc._id.toString(),
            userId: doc.userId,
            passwordHash: doc.passwordHash,
            status: doc.status,
            rejectedReason: doc.rejectedReason ?? null,
            approvedBy: doc.approvedBy ? doc.approvedBy.toString() : null,
            approvedAt: doc.approvedAt ?? null,
            roleIds: (doc.roleIds ?? []).map((roleId) => roleId.toString()),
            tokenVersion: doc.tokenVersion,
            deletedAt: doc.deletedAt ?? null,
            deletedBy: doc.deletedBy ? doc.deletedBy.toString() : null,
            createdAt: doc.createdAt,
            updatedAt: doc.updatedAt,
        };

        if (this.toDomainExtra) {
            return {
                ...base,
                ...this.toDomainExtra(doc),
            } as TUser;
        }

        return base as TUser;
    }

    async existsByUserId(userId: string): Promise<boolean> {
        const doc = await this.model.exists({ userId: normalizeUserId(userId) }).exec();
        return doc !== null;
    }

    async findById(id: string): Promise<TUser | null> {
        const objectId = parseObjectId(id);
        if (!objectId) {
            return null;
        }

        const doc = await this.model.findById(objectId).lean<LeanCoreUserDoc<TDoc>>().exec();
        return doc ? this.toDomain(doc) : null;
    }

    async findActiveById(id: string): Promise<TUser | null> {
        const objectId = parseObjectId(id);
        if (!objectId) {
            return null;
        }

        const doc = await this.model.findOne({ _id: objectId, deletedAt: null }).lean<LeanCoreUserDoc<TDoc>>().exec();
        return doc ? this.toDomain(doc) : null;
    }

    async findByUserId(userId: string): Promise<TUser | null> {
        const doc = await this.model
            .findOne({ userId: normalizeUserId(userId) })
            .lean<LeanCoreUserDoc<TDoc>>()
            .exec();
        return doc ? this.toDomain(doc) : null;
    }

    async findActiveByUserId(userId: string): Promise<TUser | null> {
        const doc = await this.model
            .findOne({
                userId: normalizeUserId(userId),
                status: "ACTIVE",
                deletedAt: null,
            })
            .lean<LeanCoreUserDoc<TDoc>>()
            .exec();
        return doc ? this.toDomain(doc) : null;
    }

    async create(input: CreateCoreUserInput & TCreateExtra): Promise<TUser> {
        const uniqueRoleIds = Array.from(new Set(input.roleIds)).map((roleId) => requireObjectId(roleId, "roleIds"));
        const approvedBy =
            input.approvedBy !== undefined && input.approvedBy !== null
                ? requireObjectId(input.approvedBy, "approvedBy")
                : null;
        const extraFields = this.toCreateDocExtra ? this.toCreateDocExtra(input) : {};

        try {
            const payload = {
                ...extraFields,
                userId: normalizeUserId(input.userId),
                passwordHash: input.passwordHash,
                status: input.status,
                rejectedReason: input.rejectedReason ?? null,
                approvedBy,
                approvedAt: input.approvedAt ?? null,
                roleIds: uniqueRoleIds,
                tokenVersion: 0,
                deletedAt: null,
                deletedBy: null,
            } as Partial<TDoc>;

            const created = await this.model.create(payload);

            return this.toDomain(created.toObject() as LeanCoreUserDoc<TDoc>);
        } catch (error) {
            if (isMongoDuplicateKeyError(error)) {
                throw new AppError(409, ErrorCode.USER_ALREADY_EXISTS, "User already exists");
            }
            throw error;
        }
    }

    async incrementTokenVersion(id: string): Promise<boolean> {
        const objectId = parseObjectId(id);
        if (!objectId) {
            return false;
        }

        const result = await this.model
            .updateOne({ _id: objectId, deletedAt: null }, { $inc: { tokenVersion: 1 } })
            .exec();
        return result.matchedCount > 0;
    }

    async updatePasswordAndIncrementTokenVersion(
        id: string,
        passwordHash: string,
        options?: UpdatePasswordOptions,
    ): Promise<TUser | null> {
        const objectId = parseObjectId(id);
        if (!objectId) {
            return null;
        }

        const filter: Record<string, unknown> = {
            _id: objectId,
            deletedAt: null,
        };
        if (options?.requireActive) {
            filter.status = "ACTIVE";
        }

        const updated = await this.model
            .findOneAndUpdate(
                filter,
                {
                    $set: { passwordHash },
                    $inc: { tokenVersion: 1 },
                },
                { returnDocument: "after" },
            )
            .lean<LeanCoreUserDoc<TDoc>>()
            .exec();

        return updated ? this.toDomain(updated) : null;
    }

    async approve(id: string, input: ApproveUserInput): Promise<TUser | null> {
        const objectId = parseObjectId(id);
        if (!objectId || input.expectedStatus === "ACTIVE") {
            return null;
        }

        const approvedBy = requireObjectId(input.approvedBy, "approvedBy");
        const uniqueRoleIds = Array.from(new Set(input.roleIds)).map((roleId) => requireObjectId(roleId, "roleIds"));
        const statusFilter = input.expectedStatus !== undefined ? input.expectedStatus : { $ne: "ACTIVE" };

        const updated = await this.model
            .findOneAndUpdate(
                { _id: objectId, deletedAt: null, status: statusFilter },
                {
                    $set: {
                        status: "ACTIVE",
                        rejectedReason: null,
                        approvedBy,
                        approvedAt: input.approvedAt,
                        roleIds: uniqueRoleIds,
                    },
                },
                { returnDocument: "after" },
            )
            .lean<LeanCoreUserDoc<TDoc>>()
            .exec();

        return updated ? this.toDomain(updated) : null;
    }

    async reject(id: string, input: RejectUserInput): Promise<TUser | null> {
        const objectId = parseObjectId(id);
        if (!objectId) {
            return null;
        }

        const approvedBy = requireObjectId(input.approvedBy, "approvedBy");

        const updated = await this.model
            .findOneAndUpdate(
                { _id: objectId, deletedAt: null, status: "PENDING" },
                {
                    $set: {
                        status: "REJECTED",
                        rejectedReason: input.reason,
                        approvedBy,
                        approvedAt: input.approvedAt,
                    },
                },
                { returnDocument: "after" },
            )
            .lean<LeanCoreUserDoc<TDoc>>()
            .exec();

        return updated ? this.toDomain(updated) : null;
    }

    async addRoles(id: string, roleIds: readonly string[]): Promise<TUser | null> {
        const objectId = parseObjectId(id);
        if (!objectId) {
            return null;
        }

        const uniqueRoleIds = Array.from(new Set(roleIds)).map((roleId) => requireObjectId(roleId, "roleIds"));

        const updated = await this.model
            .findOneAndUpdate(
                { _id: objectId, deletedAt: null },
                {
                    $addToSet: {
                        roleIds: { $each: uniqueRoleIds },
                    },
                },
                { returnDocument: "after" },
            )
            .lean<LeanCoreUserDoc<TDoc>>()
            .exec();

        return updated ? this.toDomain(updated) : null;
    }

    async removeRole(id: string, roleId: string): Promise<TUser | null> {
        const objectId = parseObjectId(id);
        if (!objectId) {
            return null;
        }

        const roleObjectId = parseObjectId(roleId);
        if (!roleObjectId) {
            return this.findActiveById(id);
        }

        const updated = await this.model
            .findOneAndUpdate(
                { _id: objectId, deletedAt: null },
                {
                    $pull: {
                        roleIds: roleObjectId,
                    },
                },
                { returnDocument: "after" },
            )
            .lean<LeanCoreUserDoc<TDoc>>()
            .exec();

        return updated ? this.toDomain(updated) : null;
    }

    async softDelete(id: string, input: SoftDeleteUserInput): Promise<TUser | null> {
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
                    $inc: { tokenVersion: 1 },
                },
                { returnDocument: "after" },
            )
            .lean<LeanCoreUserDoc<TDoc>>()
            .exec();

        return updated ? this.toDomain(updated) : null;
    }

    async hasActiveUserWithRole(roleId: string): Promise<boolean> {
        const roleObjectId = parseObjectId(roleId);
        if (!roleObjectId) {
            return false;
        }

        const doc = await this.model.exists({ roleIds: roleObjectId, deletedAt: null }).exec();
        return doc !== null;
    }

    async list(query: BaseListUsersQuery & TListFilter): Promise<{ items: TUser[]; total: number }> {
        const baseFilter: Record<string, unknown> = {};

        if (!query.includeDeleted) {
            baseFilter.deletedAt = null;
        }
        if (query.status !== undefined) {
            baseFilter.status = query.status;
        }
        const trimmedSearch = query.search?.trim();
        if (trimmedSearch !== undefined && trimmedSearch.length > 0 && this.searchFields.length > 0) {
            // eslint-disable-next-line security/detect-non-literal-regexp -- Input is safely escaped via escapeRegex()
            const safeRegex = new RegExp(escapeRegex(trimmedSearch), "i");
            baseFilter.$or = this.searchFields.map((field) => ({ [field]: safeRegex }));
        }

        const filter = this.buildListFilter ? this.buildListFilter(query, baseFilter) : baseFilter;
        const skip = Math.max(0, (query.page - 1) * query.limit);

        const [docs, total] = await Promise.all([
            this.model
                .find(filter)
                .sort({ createdAt: -1, _id: -1 })
                .skip(skip)
                .limit(query.limit)
                .lean<LeanCoreUserDoc<TDoc>[]>()
                .exec(),
            this.model.countDocuments(filter).exec(),
        ]);

        return {
            items: docs.map((doc) => this.toDomain(doc)),
            total,
        };
    }

    async updateProfile(id: string, input: TUpdateExtra): Promise<TUser | null> {
        const objectId = parseObjectId(id);
        if (!objectId) {
            return null;
        }

        const updateFields = this.toUpdateFields ? this.toUpdateFields(input) : extractSafeUpdateFields(input);
        if (Object.keys(updateFields).length === 0) {
            return this.findActiveById(id);
        }

        const updated = await this.model
            .findOneAndUpdate({ _id: objectId, deletedAt: null }, { $set: updateFields }, { returnDocument: "after" })
            .lean<LeanCoreUserDoc<TDoc>>()
            .exec();

        return updated ? this.toDomain(updated) : null;
    }
}

export function createMongooseUserRepository<
    TUser extends CoreUser = CoreUser,
    TCreateExtra = Record<never, never>,
    TUpdateExtra = Record<never, never>,
    TListFilter = Record<never, never>,
    TDoc extends CoreUserDoc = CoreUserDoc,
>(
    userModel: Model<TDoc>,
    options?: MongooseUserRepositoryOptions<TUser, TCreateExtra, TUpdateExtra, TListFilter, TDoc>,
): MongooseUserRepository<TUser, TCreateExtra, TUpdateExtra, TListFilter, TDoc> {
    return new MongooseUserRepository(userModel, options);
}
