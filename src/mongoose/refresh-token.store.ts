import type { ClientSession, Model } from "mongoose";
import { AppError, ErrorCode } from "../core/errors/app-error.js";
import type {
    CreateRefreshTokenInput,
    RefreshTokenRecord,
    RefreshTokenStore,
} from "../core/ports/refresh-token.store.js";
import { isMongoDuplicateKeyError, type MongooseRefreshTokenStoreOptions, type RefreshTokenDoc } from "./types.js";

function toRecord(doc: RefreshTokenDoc): RefreshTokenRecord {
    return {
        tokenId: doc.tokenId,
        userId: doc.userId,
        familyId: doc.familyId,
        tokenHash: doc.tokenHash,
        revokedAt: doc.revokedAt ?? null,
        replacedByTokenId: doc.replacedByTokenId ?? null,
        userAgent: doc.userAgent ?? null,
        ip: doc.ip ?? null,
        expiresAt: doc.expiresAt,
        createdAt: doc.createdAt,
    };
}

export class MongooseRefreshTokenStore implements RefreshTokenStore {
    private readonly model: Model<RefreshTokenDoc>;
    private readonly useTransaction: boolean;

    constructor(model: Model<RefreshTokenDoc>, options?: MongooseRefreshTokenStoreOptions) {
        this.model = model;
        this.useTransaction = options?.useTransaction ?? false;
    }

    private async insertRecord(record: CreateRefreshTokenInput, session?: ClientSession): Promise<RefreshTokenRecord> {
        const payload = {
            tokenId: record.tokenId,
            userId: record.userId,
            familyId: record.familyId,
            tokenHash: record.tokenHash,
            userAgent: record.userAgent,
            ip: record.ip,
            expiresAt: record.expiresAt,
            revokedAt: null,
            replacedByTokenId: null,
        };

        try {
            if (session) {
                const [created] = await this.model.create([payload], { session });
                return toRecord(created);
            }
            const created = await this.model.create(payload);
            return toRecord(created);
        } catch (error) {
            if (isMongoDuplicateKeyError(error)) {
                throw new AppError(409, ErrorCode.CONFLICT, "Refresh token already exists");
            }
            throw error;
        }
    }

    private async executeRotate(
        oldTokenId: string,
        nextRecord: CreateRefreshTokenInput,
        session?: ClientSession,
    ): Promise<RefreshTokenRecord> {
        const now = new Date();
        const updated = await this.model
            .findOneAndUpdate(
                { tokenId: oldTokenId, revokedAt: null },
                { $set: { revokedAt: now, replacedByTokenId: nextRecord.tokenId } },
                session ? { returnDocument: "after", session } : { returnDocument: "after" },
            )
            .lean<RefreshTokenDoc>()
            .exec();

        if (!updated) {
            throw new AppError(
                401,
                ErrorCode.AUTH_TOKEN_REUSE_DETECTED,
                "Refresh token has already been rotated or revoked",
            );
        }

        return this.insertRecord(nextRecord, session);
    }

    async create(record: CreateRefreshTokenInput): Promise<RefreshTokenRecord> {
        return this.insertRecord(record);
    }

    async findByTokenHash(tokenHash: string): Promise<RefreshTokenRecord | null> {
        const doc = await this.model.findOne({ tokenHash }).lean<RefreshTokenDoc>().exec();
        return doc ? toRecord(doc) : null;
    }

    async rotate(oldTokenId: string, nextRecord: CreateRefreshTokenInput): Promise<RefreshTokenRecord> {
        if (!this.useTransaction) {
            return this.executeRotate(oldTokenId, nextRecord);
        }

        const session = await this.model.db.startSession();
        try {
            let rotated: RefreshTokenRecord | undefined;
            await session.withTransaction(async () => {
                rotated = await this.executeRotate(oldTokenId, nextRecord, session);
                return rotated;
            });
            if (!rotated) {
                throw new AppError(
                    500,
                    ErrorCode.INTERNAL_SERVER_ERROR,
                    "Refresh token rotation transaction did not complete",
                );
            }
            return rotated;
        } finally {
            await session.endSession();
        }
    }

    async revokeByTokenId(tokenId: string, revokedAt: Date = new Date()): Promise<void> {
        await this.model.updateOne({ tokenId, revokedAt: null }, { $set: { revokedAt } }).exec();
    }

    async revokeFamily(familyId: string, revokedAt: Date = new Date()): Promise<void> {
        await this.model.updateMany({ familyId, revokedAt: null }, { $set: { revokedAt } }).exec();
    }

    async revokeAllByUserId(userId: string, revokedAt: Date = new Date()): Promise<void> {
        await this.model.updateMany({ userId, revokedAt: null }, { $set: { revokedAt } }).exec();
    }
}
