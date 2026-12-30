import {
    DEFAULT_AUTH_PERMISSIONS,
    canonicalizePermissionItems,
    computePermissionsChecksum,
    type PermissionItem,
} from "../../../../src/core/index.js";

export const PERMISSION_CATALOG: readonly PermissionItem[] = DEFAULT_AUTH_PERMISSIONS;

export { canonicalizePermissionItems, computePermissionsChecksum };
export type { PermissionItem };
