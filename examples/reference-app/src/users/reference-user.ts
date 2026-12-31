import mongoose, { type Connection } from "mongoose";
import { z } from "zod";
import {
    BaseListUsersQuerySchema,
    createDefaultPasswordSchema,
    createDefaultUserIdSchema,
    type CoreUser,
} from "../../../../src/core/index.js";
import {
    createMongooseRepositories,
    type CoreUserDoc,
    type MongooseRepositories,
    type MongooseUserExtension,
} from "../../../../src/mongoose/index.js";

export interface ReferenceUser extends CoreUser {
    org: string;
    partname: string;
}

export interface ReferenceUserCreateExtra {
    org: string;
    partname: string;
}

export interface ReferenceUserUpdateExtra {
    org?: string;
    partname?: string;
}

export interface ReferenceUserListFilter {
    org?: string;
    partname?: string;
}

export interface ReferenceUserDoc extends CoreUserDoc {
    org: string;
    partname: string;
}

export const referenceUserExtension: MongooseUserExtension<
    ReferenceUser,
    ReferenceUserCreateExtra,
    ReferenceUserUpdateExtra,
    ReferenceUserListFilter,
    ReferenceUserDoc
> = {
    extraFields: {
        org: {
            type: String,
            required: true,
            trim: true,
            maxlength: 100,
        },
        partname: {
            type: String,
            required: true,
            trim: true,
            maxlength: 100,
        },
    },
    configureSchema: (schema) => {
        schema.index({ org: 1, partname: 1 });
    },
    toDomainExtra: (doc) => ({
        org: doc.org,
        partname: doc.partname,
    }),
    toCreateDocExtra: (input) => ({
        org: input.org.trim(),
        partname: input.partname.trim(),
    }),
    toUpdateFields: (input) => {
        const fields: Record<string, unknown> = {};
        if (input.org !== undefined) {
            fields.org = input.org.trim();
        }
        if (input.partname !== undefined) {
            fields.partname = input.partname.trim();
        }
        return fields;
    },
    buildListFilter: (query, baseFilter) => {
        const filter = { ...baseFilter };
        if (query.org !== undefined) {
            filter.org = query.org;
        }
        if (query.partname !== undefined) {
            filter.partname = query.partname;
        }
        return filter;
    },
    searchFields: ["userId", "org", "partname"],
};

export type ReferenceRepositories = MongooseRepositories<
    ReferenceUser,
    ReferenceUserCreateExtra,
    ReferenceUserUpdateExtra,
    ReferenceUserListFilter,
    ReferenceUserDoc
>;

export function createReferenceRepositories(connection: Connection = mongoose.connection): ReferenceRepositories {
    return createMongooseRepositories<
        ReferenceUser,
        ReferenceUserCreateExtra,
        ReferenceUserUpdateExtra,
        ReferenceUserListFilter,
        ReferenceUserDoc
    >({
        connection,
        userExtension: referenceUserExtension,
    });
}

const OBJECT_ID_REGEX = /^[0-9a-fA-F]{24}$/;

export const ObjectIdSchema = z.string().regex(OBJECT_ID_REGEX, "Must be a valid 24-character hexadecimal ObjectId");

export const ObjectIdParamSchema = z.object({
    id: ObjectIdSchema,
});

export const ObjectIdUserRoleParamSchema = z.object({
    id: ObjectIdSchema,
    roleId: ObjectIdSchema,
});

export const ReferenceSignupBodySchema = z.object({
    userId: createDefaultUserIdSchema(),
    password: createDefaultPasswordSchema(),
    org: z.string().trim().min(1, "org is required").max(100),
    partname: z.string().trim().min(1, "partname is required").max(100),
});

export const ReferenceListUsersQuerySchema = BaseListUsersQuerySchema.extend({
    org: z.string().trim().min(1).max(100).optional(),
    partname: z.string().trim().min(1).max(100).optional(),
});

export const ReferenceUpdateUserBodySchema = z
    .object({
        org: z.string().trim().min(1, "org cannot be empty").max(100).optional(),
        partname: z.string().trim().min(1, "partname cannot be empty").max(100).optional(),
    })
    .refine((data) => data.org !== undefined || data.partname !== undefined, {
        message: "At least one of org or partname must be provided",
    });
