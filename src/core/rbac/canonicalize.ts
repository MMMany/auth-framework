import type { PermissionItem } from "../ports/permission-snapshot.repository.js";
import { sha256Hex } from "../security/hash.js";

export function canonicalizePermissionItems(items: readonly PermissionItem[]): PermissionItem[] {
    const seenKeys = new Set<string>();
    const normalized: PermissionItem[] = [];

    for (const item of items) {
        const key = item.key.trim();
        if (key.length === 0) {
            throw new Error("Permission item key must not be empty");
        }
        if (seenKeys.has(key)) {
            throw new Error(`Duplicate permission key detected: "${key}"`);
        }
        seenKeys.add(key);

        normalized.push({
            key,
            resource: item.resource.trim(),
            action: item.action.trim(),
            category: item.category.trim(),
            description: item.description.trim(),
        });
    }

    normalized.sort((a, b) => {
        if (a.key < b.key) {
            return -1;
        }
        if (a.key > b.key) {
            return 1;
        }
        return 0;
    });
    return normalized;
}

export function computePermissionsChecksum(items: readonly PermissionItem[]): string {
    const canonical = canonicalizePermissionItems(items);
    return sha256Hex(JSON.stringify(canonical));
}
