import mongoose, { type HydratedDocument, type Model, Schema, Types } from 'mongoose';

export type UserStatus = 'PENDING' | 'ACTIVE' | 'REJECTED';

export interface User {
  userId: string;
  org: string;
  partname: string;
  passwordHash: string;
  status: UserStatus;
  rejectedReason: string | null;
  approvedBy: Types.ObjectId | null;
  approvedAt: Date | null;
  roleIds: Types.ObjectId[];
  tokenVersion: number;
  deletedAt: Date | null;
  deletedBy: Types.ObjectId | null;
  createdAt: Date;
  updatedAt: Date;
}

export type UserDocument = HydratedDocument<User>;

const userSchema = new Schema<User>(
  {
    userId: {
      type: String,
      required: true,
      lowercase: true,
      trim: true,
      match: /^[a-z0-9._-]{3,64}$/,
    },
    org: {
      type: String,
      required: true,
      trim: true,
      minlength: 1,
      maxlength: 100,
    },
    partname: {
      type: String,
      required: true,
      trim: true,
      minlength: 1,
      maxlength: 100,
    },
    passwordHash: {
      type: String,
      required: true,
    },
    status: {
      type: String,
      enum: ['PENDING', 'ACTIVE', 'REJECTED'],
      default: 'PENDING',
      required: true,
    },
    rejectedReason: {
      type: String,
      default: null,
    },
    approvedBy: {
      type: Schema.Types.ObjectId,
      ref: 'User',
      default: null,
    },
    approvedAt: {
      type: Date,
      default: null,
    },
    roleIds: {
      type: [{ type: Schema.Types.ObjectId, ref: 'Role' }],
      default: [],
    },
    tokenVersion: {
      type: Number,
      default: 0,
      required: true,
    },
    deletedAt: {
      type: Date,
      default: null,
    },
    deletedBy: {
      type: Schema.Types.ObjectId,
      ref: 'User',
      default: null,
    },
  },
  {
    collection: 'users',
    timestamps: true,
  },
);

userSchema.index({ userId: 1 }, { unique: true });
userSchema.index({ status: 1, deletedAt: 1 });
userSchema.index({ roleIds: 1, deletedAt: 1 });
userSchema.index({ org: 1, partname: 1 });

export const UserModel: Model<User> =
  (mongoose.models.User as Model<User> | undefined) ?? mongoose.model<User>('User', userSchema);
