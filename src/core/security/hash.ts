import { createHash, randomBytes } from "node:crypto";

export function sha256Hex(value: string): string {
    return createHash("sha256").update(value, "utf8").digest("hex");
}

export function generateRandomToken(byteLength = 48): string {
    return randomBytes(byteLength).toString("base64url");
}
