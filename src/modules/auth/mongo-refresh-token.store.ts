import { AppError, ErrorCode } from '../../shared/errors/app-error.js';
import { RefreshTokenModel } from './refresh-token.model.js';
import type {
  CreateRefreshTokenInput,
  RefreshTokenRecord,
  RefreshTokenStore,
} from './refresh-token.store.js';

function toRecord(doc: RefreshTokenRecord): RefreshTokenRecord {
  return {
    tokenId: doc.tokenId,
    userId: doc.userId,
    familyId: doc.familyId,
    tokenHash: doc.tokenHash,
    revokedAt: doc.revokedAt,
    replacedByTokenId: doc.replacedByTokenId,
    userAgent: doc.userAgent,
    ip: doc.ip,
    expiresAt: doc.expiresAt,
    createdAt: doc.createdAt,
  };
}

export class MongoRefreshTokenStore implements RefreshTokenStore {
  async create(record: CreateRefreshTokenInput): Promise<RefreshTokenRecord> {
    const doc = await RefreshTokenModel.create({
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
    return toRecord(doc);
  }

  async findByTokenHash(tokenHash: string): Promise<RefreshTokenRecord | null> {
    const doc = await RefreshTokenModel.findOne({ tokenHash }).lean<RefreshTokenRecord>().exec();
    return doc ? toRecord(doc) : null;
  }

  async rotate(
    oldTokenId: string,
    nextRecord: CreateRefreshTokenInput,
  ): Promise<RefreshTokenRecord> {
    const now = new Date();
    const updated = await RefreshTokenModel.findOneAndUpdate(
      { tokenId: oldTokenId, revokedAt: null },
      { $set: { revokedAt: now, replacedByTokenId: nextRecord.tokenId } },
      { returnDocument: 'after' },
    )
      .lean<RefreshTokenRecord>()
      .exec();

    if (!updated) {
      throw new AppError(
        401,
        ErrorCode.AUTH_TOKEN_REUSE_DETECTED,
        'Refresh token has already been rotated or revoked',
      );
    }

    return this.create(nextRecord);
  }

  async revokeByTokenId(tokenId: string, revokedAt: Date = new Date()): Promise<void> {
    await RefreshTokenModel.updateOne(
      { tokenId, revokedAt: null },
      { $set: { revokedAt } },
    ).exec();
  }

  async revokeFamily(familyId: string, revokedAt: Date = new Date()): Promise<void> {
    await RefreshTokenModel.updateMany(
      { familyId, revokedAt: null },
      { $set: { revokedAt } },
    ).exec();
  }

  async revokeAllByUserId(userId: string, revokedAt: Date = new Date()): Promise<void> {
    await RefreshTokenModel.updateMany(
      { userId, revokedAt: null },
      { $set: { revokedAt } },
    ).exec();
  }
}
