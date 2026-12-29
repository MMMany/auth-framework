import mongoose, { type HydratedDocument, type Model, Schema, Types } from 'mongoose';

export interface Role {
  code: string;
  name: string;
  description: string;
  permissionKeys: string[];
  isSystem: boolean;
  deletedAt: Date | null;
  deletedBy: Types.ObjectId | null;
  createdAt: Date;
  updatedAt: Date;
}

export type RoleDocument = HydratedDocument<Role>;

const roleSchema = new Schema<Role>(
  {
    code: {
      type: String,
      required: true,
      uppercase: true,
      trim: true,
      match: /^[A-Z0-9_]{2,64}$/,
    },
    name: {
      type: String,
      required: true,
      trim: true,
      minlength: 1,
      maxlength: 100,
    },
    description: {
      type: String,
      default: '',
    },
    permissionKeys: {
      type: [String],
      default: [],
    },
    isSystem: {
      type: Boolean,
      default: false,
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
    collection: 'roles',
    timestamps: true,
  },
);

roleSchema.index({ code: 1 }, { unique: true });
roleSchema.index({ deletedAt: 1 });

export const RoleModel: Model<Role> =
  (mongoose.models.Role as Model<Role> | undefined) ?? mongoose.model<Role>('Role', roleSchema);
