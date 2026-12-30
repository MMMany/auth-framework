import { AppError, ErrorCode } from "../core/errors/app-error.js";
import type {
    CreateRefreshTokenInput,
    RefreshTokenRecord,
    RefreshTokenStore,
} from "../core/ports/refresh-token.store.js";

function cloneRefreshToken(record: RefreshTokenRecord): RefreshTokenRecord {
    return {
        tokenId: record.tokenId,
        userId: record.userId,
        familyId: record.familyId,
        tokenHash: record.tokenHash,
        revokedAt: record.revokedAt ? new Date(record.revokedAt.getTime()) : null,
        replacedByTokenId: record.replacedByTokenId,
        userAgent: record.userAgent,
        ip: record.ip,
        expiresAt: new Date(record.expiresAt.getTime()),
        createdAt: new Date(record.createdAt.getTime()),
    };
}

export class InMemoryRefreshTokenStore implements RefreshTokenStore {
    private readonly byTokenId = new Map<string, RefreshTokenRecord>();
    private readonly tokenIdByHash = new Map<string, string>();

    clear(): void {
        this.byTokenId.clear();
        this.tokenIdByHash.clear();
    }

    private insertSync(record: CreateRefreshTokenInput): RefreshTokenRecord {
        if (this.byTokenId.has(record.tokenId)) {
            throw new AppError(409, ErrorCode.CONFLICT, "Refresh token id already exists");
        }
        if (this.tokenIdByHash.has(record.tokenHash)) {
            throw new AppError(409, ErrorCode.CONFLICT, "Refresh token hash already exists");
        }

        const stored: RefreshTokenRecord = {
            tokenId: record.tokenId,
            userId: record.userId,
            familyId: record.familyId,
            tokenHash: record.tokenHash,
            revokedAt: null,
            replacedByTokenId: null,
            userAgent: record.userAgent,
            ip: record.ip,
            expiresAt: new Date(record.expiresAt.getTime()),
            createdAt: new Date(),
        };

        this.byTokenId.set(stored.tokenId, stored);
        this.tokenIdByHash.set(stored.tokenHash, stored.tokenId);
        return cloneRefreshToken(stored);
    }

    async create(record: CreateRefreshTokenInput): Promise<RefreshTokenRecord> {
        return this.insertSync(record);
    }

    async findByTokenHash(tokenHash: string): Promise<RefreshTokenRecord | null> {
        const tokenId = this.tokenIdByHash.get(tokenHash);
        if (!tokenId) {
            return null;
        }
        const record = this.byTokenId.get(tokenId);
        return record ? cloneRefreshToken(record) : null;
    }

    async rotate(oldTokenId: string, nextRecord: CreateRefreshTokenInput): Promise<RefreshTokenRecord> {
        // Synchronous check-and-mutate with zero await points guarantees atomic single-winner rotation.
        const existing = this.byTokenId.get(oldTokenId);
        if (!existing || existing.revokedAt !== null) {
            throw new AppError(
                401,
                ErrorCode.AUTH_TOKEN_REUSE_DETECTED,
                "Refresh token has already been rotated or revoked",
            );
        }

        if (this.byTokenId.has(nextRecord.tokenId)) {
            throw new AppError(409, ErrorCode.CONFLICT, "Refresh token id already exists");
        }
        if (this.tokenIdByHash.has(nextRecord.tokenHash)) {
            throw new AppError(409, ErrorCode.CONFLICT, "Refresh token hash already exists");
        }

        existing.revokedAt = new Date();
        existing.replacedByTokenId = nextRecord.tokenId;

        return this.insertSync(nextRecord);
    }

    async revokeByTokenId(tokenId: string, revokedAt: Date = new Date()): Promise<void> {
        const record = this.byTokenId.get(tokenId);
        if (record && record.revokedAt === null) {
            record.revokedAt = new Date(revokedAt.getTime());
        }
    }

    async revokeFamily(familyId: string, revokedAt: Date = new Date()): Promise<void> {
        const timestamp = revokedAt.getTime();
        for (const record of this.byTokenId.values()) {
            if (record.familyId === familyId && record.revokedAt === null) {
                record.revokedAt = new Date(timestamp);
            }
        }
    }

    async revokeAllByUserId(userId: string, revokedAt: Date = new Date()): Promise<void> {
        const timestamp = revokedAt.getTime();
        for (const record of this.byTokenId.values()) {
            if (record.userId === userId && record.revokedAt === null) {
                record.revokedAt = new Date(timestamp);
            }
        }
    }
}
