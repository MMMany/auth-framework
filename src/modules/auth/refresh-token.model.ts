import mongoose, { type HydratedDocument, type Model, Schema } from 'mongoose';
import type { RefreshTokenRecord } from './refresh-token.store.js';

export type RefreshTokenDocument = HydratedDocument<RefreshTokenRecord>;

const refreshTokenSchema = new Schema<RefreshTokenRecord>(
  {
    tokenId: {
      type: String,
      required: true,
    },
    userId: {
      type: String,
      required: true,
    },
    familyId: {
      type: String,
      required: true,
    },
    tokenHash: {
      type: String,
      required: true,
    },
    revokedAt: {
      type: Date,
      default: null,
    },
    replacedByTokenId: {
      type: String,
      default: null,
    },
    userAgent: {
      type: String,
      default: null,
    },
    ip: {
      type: String,
      default: null,
    },
    expiresAt: {
      type: Date,
      required: true,
    },
  },
  {
    collection: 'refresh_tokens',
    timestamps: { createdAt: true, updatedAt: false },
  },
);

refreshTokenSchema.index({ tokenId: 1 }, { unique: true });
refreshTokenSchema.index({ tokenHash: 1 }, { unique: true });
refreshTokenSchema.index({ userId: 1 });
refreshTokenSchema.index({ familyId: 1 });
refreshTokenSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

export const RefreshTokenModel: Model<RefreshTokenRecord> =
  (mongoose.models.RefreshToken as Model<RefreshTokenRecord> | undefined) ??
  mongoose.model<RefreshTokenRecord>('RefreshToken', refreshTokenSchema);
