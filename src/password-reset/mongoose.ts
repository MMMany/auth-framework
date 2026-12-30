import mongoose, { Schema, type Connection, type Model, type Types } from "mongoose";
import type { CreatePasswordResetTokenInput, PasswordResetTokenRecord, PasswordResetTokenStore } from "./port.js";

export interface PasswordResetTokenDoc {
    userId: string;
    tokenHash: string;
    usedAt: Date | null;
    expiresAt: Date;
    createdAt: Date;
}

interface LeanPasswordResetTokenDoc extends PasswordResetTokenDoc {
    _id: Types.ObjectId;
}

export interface MongoosePasswordResetTokenStoreOptions {
    connection?: Connection;
    collectionName?: string;
    modelName?: string;
}

const DEFAULT_COLLECTION_NAME = "password_reset_tokens";
const DEFAULT_MODEL_NAME = "PasswordResetToken";

export function createPasswordResetTokenSchema(
    collectionName = DEFAULT_COLLECTION_NAME,
): Schema<PasswordResetTokenDoc> {
    const schema = new Schema<PasswordResetTokenDoc>(
        {
            userId: {
                type: String,
                required: true,
            },
            tokenHash: {
                type: String,
                required: true,
            },
            usedAt: {
                type: Date,
                default: null,
            },
            expiresAt: {
                type: Date,
                required: true,
            },
        },
        {
            collection: collectionName,
            timestamps: { createdAt: true, updatedAt: false },
        },
    );

    schema.index({ userId: 1, usedAt: 1 });
    schema.index({ tokenHash: 1 }, { unique: true });
    schema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

    return schema;
}

function toRecord(doc: LeanPasswordResetTokenDoc): PasswordResetTokenRecord {
    return {
        id: doc._id.toString(),
        userId: doc.userId,
        tokenHash: doc.tokenHash,
        usedAt: doc.usedAt ?? null,
        expiresAt: doc.expiresAt,
        createdAt: doc.createdAt,
    };
}

export class MongoosePasswordResetTokenStore implements PasswordResetTokenStore {
    private readonly model: Model<PasswordResetTokenDoc>;

    constructor(model: Model<PasswordResetTokenDoc>) {
        this.model = model;
    }

    async invalidateUnusedByUserId(userId: string, usedAt: Date): Promise<void> {
        await this.model.updateMany({ userId, usedAt: null }, { $set: { usedAt } }).exec();
    }

    async create(input: CreatePasswordResetTokenInput): Promise<PasswordResetTokenRecord> {
        const created = await this.model.create({
            userId: input.userId,
            tokenHash: input.tokenHash,
            usedAt: null,
            expiresAt: input.expiresAt,
        });

        return {
            id: created._id.toString(),
            userId: created.userId,
            tokenHash: created.tokenHash,
            usedAt: created.usedAt ?? null,
            expiresAt: created.expiresAt,
            createdAt: created.createdAt,
        };
    }

    async consumeValidByTokenHash(tokenHash: string, now: Date): Promise<PasswordResetTokenRecord | null> {
        const updated = await this.model
            .findOneAndUpdate(
                {
                    tokenHash,
                    usedAt: null,
                    expiresAt: { $gt: now },
                },
                {
                    $set: { usedAt: now },
                },
                { returnDocument: "after" },
            )
            .lean<LeanPasswordResetTokenDoc>()
            .exec();

        return updated ? toRecord(updated) : null;
    }
}

export function createPasswordResetTokenModel(
    options?: MongoosePasswordResetTokenStoreOptions,
): Model<PasswordResetTokenDoc> {
    const connection = options?.connection ?? mongoose.connection;
    const collectionName = options?.collectionName ?? DEFAULT_COLLECTION_NAME;
    const modelName = options?.modelName ?? DEFAULT_MODEL_NAME;

    const existing = connection.models[modelName] as Model<PasswordResetTokenDoc> | undefined;
    return (
        existing ??
        connection.model<PasswordResetTokenDoc>(
            modelName,
            createPasswordResetTokenSchema(collectionName),
            collectionName,
        )
    );
}

export function createMongoosePasswordResetTokenStore(
    options?: MongoosePasswordResetTokenStoreOptions,
): MongoosePasswordResetTokenStore {
    return new MongoosePasswordResetTokenStore(createPasswordResetTokenModel(options));
}
