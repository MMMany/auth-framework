import mongoose, { type HydratedDocument, type Model, Schema } from 'mongoose';

export interface PermissionItem {
  key: string;
  resource: string;
  action: string;
  description: string;
  category: string;
}

export interface PermissionSnapshot {
  version: number;
  checksum: string;
  permissions: PermissionItem[];
  note: string;
  createdAt: Date;
}

export type PermissionSnapshotDocument = HydratedDocument<PermissionSnapshot>;

const permissionItemSchema = new Schema<PermissionItem>(
  {
    key: { type: String, required: true, trim: true },
    resource: { type: String, required: true, trim: true },
    action: { type: String, required: true, trim: true },
    description: { type: String, required: true, trim: true },
    category: { type: String, required: true, trim: true },
  },
  { _id: false },
);

const permissionSnapshotSchema = new Schema<PermissionSnapshot>(
  {
    version: {
      type: Number,
      required: true,
      min: 1,
    },
    checksum: {
      type: String,
      required: true,
      trim: true,
    },
    permissions: {
      type: [permissionItemSchema],
      required: true,
      default: [],
    },
    note: {
      type: String,
      default: '',
    },
  },
  {
    collection: 'permission_snapshots',
    timestamps: { createdAt: true, updatedAt: false },
  },
);

permissionSnapshotSchema.index({ version: -1 }, { unique: true });
permissionSnapshotSchema.index({ checksum: 1 }, { unique: true });

export const PermissionSnapshotModel: Model<PermissionSnapshot> =
  (mongoose.models.PermissionSnapshot as Model<PermissionSnapshot> | undefined) ??
  mongoose.model<PermissionSnapshot>('PermissionSnapshot', permissionSnapshotSchema);
