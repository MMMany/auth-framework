import type { Model, Types } from "mongoose";
import { AppError, ErrorCode } from "../core/errors/app-error.js";
import type {
    ApproveUserInput,
    BaseListUsersQuery,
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
    type DefaultUser,
    type DefaultUserCreateExtra,
    type DefaultUserDoc,
    type DefaultUserListFilter,
    type DefaultUserUpdateExtra,
} from "./types.js";

interface LeanDefaultUserDoc extends DefaultUserDoc {
    _id: Types.ObjectId;
}

function normalizeUserId(userId: string): string {
    return userId.trim().toLowerCase();
}

function escapeRegex(value: string): string {
    return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function toDefaultUser(doc: LeanDefaultUserDoc): DefaultUser {
    return {
        id: doc._id.toString(),
        userId: doc.userId,
        org: doc.org,
        partname: doc.partname,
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
}

export class DefaultMongooseUserRepository implements UserRepository<
    DefaultUser,
    DefaultUserCreateExtra,
    DefaultUserUpdateExtra,
    DefaultUserListFilter
> {
    private readonly model: Model<DefaultUserDoc>;

    constructor(model: Model<DefaultUserDoc>) {
        this.model = model;
    }

    async existsByUserId(userId: string): Promise<boolean> {
        const doc = await this.model.exists({ userId: normalizeUserId(userId) }).exec();
        return doc !== null;
    }

    async findById(id: string): Promise<DefaultUser | null> {
        const objectId = parseObjectId(id);
        if (!objectId) {
            return null;
        }

        const doc = await this.model.findById(objectId).lean<LeanDefaultUserDoc>().exec();
        return doc ? toDefaultUser(doc) : null;
    }

    async findActiveById(id: string): Promise<DefaultUser | null> {
        const objectId = parseObjectId(id);
        if (!objectId) {
            return null;
        }

        const doc = await this.model.findOne({ _id: objectId, deletedAt: null }).lean<LeanDefaultUserDoc>().exec();
        return doc ? toDefaultUser(doc) : null;
    }

    async findByUserId(userId: string): Promise<DefaultUser | null> {
        const doc = await this.model
            .findOne({ userId: normalizeUserId(userId) })
            .lean<LeanDefaultUserDoc>()
            .exec();
        return doc ? toDefaultUser(doc) : null;
    }

    async findActiveByUserId(userId: string): Promise<DefaultUser | null> {
        const doc = await this.model
            .findOne({
                userId: normalizeUserId(userId),
                status: "ACTIVE",
                deletedAt: null,
            })
            .lean<LeanDefaultUserDoc>()
            .exec();
        return doc ? toDefaultUser(doc) : null;
    }

    async create(input: CreateCoreUserInput & DefaultUserCreateExtra): Promise<DefaultUser> {
        const uniqueRoleIds = Array.from(new Set(input.roleIds)).map((roleId) => requireObjectId(roleId, "roleIds"));
        const approvedBy =
            input.approvedBy !== undefined && input.approvedBy !== null
                ? requireObjectId(input.approvedBy, "approvedBy")
                : null;

        try {
            const created = await this.model.create({
                userId: normalizeUserId(input.userId),
                org: input.org,
                partname: input.partname,
                passwordHash: input.passwordHash,
                status: input.status,
                rejectedReason: input.rejectedReason ?? null,
                approvedBy,
                approvedAt: input.approvedAt ?? null,
                roleIds: uniqueRoleIds,
                tokenVersion: 0,
                deletedAt: null,
                deletedBy: null,
            });

            return toDefaultUser(created.toObject() as LeanDefaultUserDoc);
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
    ): Promise<DefaultUser | null> {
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
            .lean<LeanDefaultUserDoc>()
            .exec();

        return updated ? toDefaultUser(updated) : null;
    }

    async approve(id: string, input: ApproveUserInput): Promise<DefaultUser | null> {
        const objectId = parseObjectId(id);
        if (!objectId) {
            return null;
        }

        const approvedBy = requireObjectId(input.approvedBy, "approvedBy");
        const uniqueRoleIds = Array.from(new Set(input.roleIds)).map((roleId) => requireObjectId(roleId, "roleIds"));

        const updated = await this.model
            .findOneAndUpdate(
                { _id: objectId, deletedAt: null },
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
            .lean<LeanDefaultUserDoc>()
            .exec();

        return updated ? toDefaultUser(updated) : null;
    }

    async reject(id: string, input: RejectUserInput): Promise<DefaultUser | null> {
        const objectId = parseObjectId(id);
        if (!objectId) {
            return null;
        }

        const approvedBy = requireObjectId(input.approvedBy, "approvedBy");

        const updated = await this.model
            .findOneAndUpdate(
                { _id: objectId, deletedAt: null },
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
            .lean<LeanDefaultUserDoc>()
            .exec();

        return updated ? toDefaultUser(updated) : null;
    }

    async addRoles(id: string, roleIds: readonly string[]): Promise<DefaultUser | null> {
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
            .lean<LeanDefaultUserDoc>()
            .exec();

        return updated ? toDefaultUser(updated) : null;
    }

    async removeRole(id: string, roleId: string): Promise<DefaultUser | null> {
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
            .lean<LeanDefaultUserDoc>()
            .exec();

        return updated ? toDefaultUser(updated) : null;
    }

    async softDelete(id: string, input: SoftDeleteUserInput): Promise<DefaultUser | null> {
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
            .lean<LeanDefaultUserDoc>()
            .exec();

        return updated ? toDefaultUser(updated) : null;
    }

    async hasActiveUserWithRole(roleId: string): Promise<boolean> {
        const roleObjectId = parseObjectId(roleId);
        if (!roleObjectId) {
            return false;
        }

        const doc = await this.model.exists({ roleIds: roleObjectId, deletedAt: null }).exec();
        return doc !== null;
    }

    async list(query: BaseListUsersQuery & DefaultUserListFilter): Promise<{ items: DefaultUser[]; total: number }> {
        const filter: Record<string, unknown> = {};

        if (!query.includeDeleted) {
            filter.deletedAt = null;
        }
        if (query.status !== undefined) {
            filter.status = query.status;
        }
        if (query.org !== undefined) {
            filter.org = query.org;
        }
        if (query.partname !== undefined) {
            filter.partname = query.partname;
        }
        const trimmedSearch = query.search?.trim();
        if (trimmedSearch !== undefined && trimmedSearch.length > 0) {
            // eslint-disable-next-line security/detect-non-literal-regexp -- Input is safely escaped via escapeRegex()
            const safeRegex = new RegExp(escapeRegex(trimmedSearch), "i");
            filter.$or = [{ userId: safeRegex }, { org: safeRegex }, { partname: safeRegex }];
        }

        const skip = Math.max(0, (query.page - 1) * query.limit);

        const [docs, total] = await Promise.all([
            this.model
                .find(filter)
                .sort({ createdAt: -1, _id: -1 })
                .skip(skip)
                .limit(query.limit)
                .lean<LeanDefaultUserDoc[]>()
                .exec(),
            this.model.countDocuments(filter).exec(),
        ]);

        return {
            items: docs.map(toDefaultUser),
            total,
        };
    }

    async updateProfile(id: string, input: DefaultUserUpdateExtra): Promise<DefaultUser | null> {
        const objectId = parseObjectId(id);
        if (!objectId) {
            return null;
        }

        const updateFields: Partial<Pick<DefaultUserDoc, "org" | "partname">> = {};
        if (input.org !== undefined) {
            updateFields.org = input.org;
        }
        if (input.partname !== undefined) {
            updateFields.partname = input.partname;
        }

        const updated = await this.model
            .findOneAndUpdate({ _id: objectId, deletedAt: null }, { $set: updateFields }, { returnDocument: "after" })
            .lean<LeanDefaultUserDoc>()
            .exec();

        return updated ? toDefaultUser(updated) : null;
    }
}

export function createDefaultMongooseUserRepository(userModel: Model<DefaultUserDoc>): DefaultMongooseUserRepository {
    return new DefaultMongooseUserRepository(userModel);
}
