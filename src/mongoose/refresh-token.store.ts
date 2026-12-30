import type { Model } from "mongoose";
import { AppError, ErrorCode } from "../core/errors/app-error.js";
import type {
    CreateRefreshTokenInput,
    RefreshTokenRecord,
    RefreshTokenStore,
} from "../core/ports/refresh-token.store.js";
import { isMongoDuplicateKeyError, type RefreshTokenDoc } from "./types.js";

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

    constructor(model: Model<RefreshTokenDoc>) {
        this.model = model;
    }

    async create(record: CreateRefreshTokenInput): Promise<RefreshTokenRecord> {
        try {
            const created = await this.model.create({
                tokenId: record.tokenId,
                userId: record.userId,
                familyId: record.familyId,
                tokenHash: record.tokenHash,
                userAgent: record.userAgent,
                ip: record.ip,
                expiresAt: record.expiresAt,
                revokedAt: null,
                replacedByTokenId: null,
            });

            return toRecord(created);
        } catch (error) {
            if (isMongoDuplicateKeyError(error)) {
                throw new AppError(409, ErrorCode.CONFLICT, "Refresh token already exists");
            }
            throw error;
        }
    }

    async findByTokenHash(tokenHash: string): Promise<RefreshTokenRecord | null> {
        const doc = await this.model.findOne({ tokenHash }).lean<RefreshTokenDoc>().exec();
        return doc ? toRecord(doc) : null;
    }

    async rotate(oldTokenId: string, nextRecord: CreateRefreshTokenInput): Promise<RefreshTokenRecord> {
        const now = new Date();
        const updated = await this.model
            .findOneAndUpdate(
                { tokenId: oldTokenId, revokedAt: null },
                { $set: { revokedAt: now, replacedByTokenId: nextRecord.tokenId } },
                { returnDocument: "after" },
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

        return this.create(nextRecord);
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
