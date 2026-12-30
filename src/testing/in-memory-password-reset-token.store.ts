import { randomUUID } from "node:crypto";
import { AppError, ErrorCode } from "../core/errors/app-error.js";
import type {
    CreatePasswordResetTokenInput,
    PasswordResetTokenRecord,
    PasswordResetTokenStore,
} from "../password-reset/port.js";

export interface InMemoryPasswordResetTokenStoreOptions {
    idGenerator?: () => string;
}

function cloneResetToken(record: PasswordResetTokenRecord): PasswordResetTokenRecord {
    return {
        id: record.id,
        userId: record.userId,
        tokenHash: record.tokenHash,
        usedAt: record.usedAt ? new Date(record.usedAt.getTime()) : null,
        expiresAt: new Date(record.expiresAt.getTime()),
        createdAt: new Date(record.createdAt.getTime()),
    };
}

export class InMemoryPasswordResetTokenStore implements PasswordResetTokenStore {
    private readonly byTokenHash = new Map<string, PasswordResetTokenRecord>();
    private readonly idGenerator: () => string;

    constructor(options?: InMemoryPasswordResetTokenStoreOptions) {
        this.idGenerator = options?.idGenerator ?? (() => randomUUID());
    }

    clear(): void {
        this.byTokenHash.clear();
    }

    async invalidateUnusedByUserId(userId: string, usedAt: Date): Promise<void> {
        const timestamp = usedAt.getTime();
        for (const record of this.byTokenHash.values()) {
            if (record.userId === userId && record.usedAt === null) {
                record.usedAt = new Date(timestamp);
            }
        }
    }

    async create(input: CreatePasswordResetTokenInput): Promise<PasswordResetTokenRecord> {
        if (this.byTokenHash.has(input.tokenHash)) {
            throw new AppError(409, ErrorCode.CONFLICT, "Password reset token hash already exists");
        }

        const record: PasswordResetTokenRecord = {
            id: this.idGenerator(),
            userId: input.userId,
            tokenHash: input.tokenHash,
            usedAt: null,
            expiresAt: new Date(input.expiresAt.getTime()),
            createdAt: new Date(),
        };

        this.byTokenHash.set(record.tokenHash, record);
        return cloneResetToken(record);
    }

    async consumeValidByTokenHash(tokenHash: string, now: Date): Promise<PasswordResetTokenRecord | null> {
        // Synchronous check-and-mark ensures atomic single-use token consumption.
        const record = this.byTokenHash.get(tokenHash);
        if (!record || record.usedAt !== null || record.expiresAt.getTime() <= now.getTime()) {
            return null;
        }

        record.usedAt = new Date(now.getTime());
        return cloneResetToken(record);
    }
}
