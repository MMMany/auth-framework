export interface RefreshTokenRecord {
    tokenId: string;
    userId: string;
    familyId: string;
    tokenHash: string;
    revokedAt: Date | null;
    replacedByTokenId: string | null;
    userAgent: string | null;
    ip: string | null;
    expiresAt: Date;
    createdAt: Date;
}

export type CreateRefreshTokenInput = Omit<RefreshTokenRecord, "revokedAt" | "replacedByTokenId" | "createdAt">;

export interface RefreshTokenStore {
    create(record: CreateRefreshTokenInput): Promise<RefreshTokenRecord>;
    findByTokenHash(tokenHash: string): Promise<RefreshTokenRecord | null>;
    rotate(oldTokenId: string, nextRecord: CreateRefreshTokenInput): Promise<RefreshTokenRecord>;
    revokeByTokenId(tokenId: string, revokedAt?: Date): Promise<void>;
    revokeFamily(familyId: string, revokedAt?: Date): Promise<void>;
    revokeAllByUserId(userId: string, revokedAt?: Date): Promise<void>;
}
