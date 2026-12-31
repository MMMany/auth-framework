import { AppError, ErrorCode } from "../errors/app-error.js";
import type { LoginAttemptCheckResult, LoginAttemptLimiter } from "../ports/login-attempt-limiter.port.js";

export interface InMemoryLoginAttemptLimiterOptions {
    maxAttempts?: number;
    windowMs?: number;
    lockDurationMs?: number;
    maxKeys?: number;
    now?: () => number;
}

interface AttemptEntry {
    failures: number;
    windowExpiresAt: number;
    lockedUntil: number | null;
}

const DEFAULT_MAX_ATTEMPTS = 5;
const DEFAULT_WINDOW_MS = 15 * 60 * 1000;
const DEFAULT_LOCK_DURATION_MS = 15 * 60 * 1000;
const DEFAULT_MAX_KEYS = 10_000;

function assertPositiveNumber(value: number, name: string): number {
    if (!Number.isFinite(value) || value <= 0) {
        throw new AppError(500, ErrorCode.INTERNAL_SERVER_ERROR, `${name} must be a positive finite number`);
    }
    return value;
}

export class InMemoryLoginAttemptLimiter implements LoginAttemptLimiter {
    private readonly entries = new Map<string, AttemptEntry>();
    private readonly maxAttempts: number;
    private readonly windowMs: number;
    private readonly lockDurationMs: number;
    private readonly maxKeys: number;
    private readonly now: () => number;

    constructor(options?: InMemoryLoginAttemptLimiterOptions) {
        this.maxAttempts = assertPositiveNumber(options?.maxAttempts ?? DEFAULT_MAX_ATTEMPTS, "maxAttempts");
        this.windowMs = assertPositiveNumber(options?.windowMs ?? DEFAULT_WINDOW_MS, "windowMs");
        this.lockDurationMs = assertPositiveNumber(
            options?.lockDurationMs ?? DEFAULT_LOCK_DURATION_MS,
            "lockDurationMs",
        );
        this.maxKeys = assertPositiveNumber(options?.maxKeys ?? DEFAULT_MAX_KEYS, "maxKeys");
        this.now = options?.now ?? (() => Date.now());
    }

    clear(): void {
        this.entries.clear();
    }

    private isEntryExpired(entry: AttemptEntry, currentTime: number): boolean {
        if (entry.lockedUntil !== null) {
            return currentTime >= entry.lockedUntil;
        }
        return currentTime >= entry.windowExpiresAt;
    }

    private evictIfFull(currentTime: number): void {
        if (this.entries.size < this.maxKeys) {
            return;
        }

        for (const [existingKey, existingEntry] of this.entries) {
            if (this.isEntryExpired(existingEntry, currentTime)) {
                this.entries.delete(existingKey);
            }
        }

        while (this.entries.size >= this.maxKeys) {
            const oldestKey = this.entries.keys().next().value;
            if (oldestKey === undefined) {
                break;
            }
            this.entries.delete(oldestKey);
        }
    }

    async check(key: string): Promise<LoginAttemptCheckResult> {
        const entry = this.entries.get(key);
        if (!entry) {
            return { allowed: true };
        }

        const currentTime = this.now();
        if (this.isEntryExpired(entry, currentTime)) {
            this.entries.delete(key);
            return { allowed: true };
        }

        if (entry.lockedUntil !== null) {
            const retryAfterSeconds = Math.max(1, Math.ceil((entry.lockedUntil - currentTime) / 1000));
            return { allowed: false, retryAfterSeconds };
        }

        return { allowed: true };
    }

    async recordFailure(key: string): Promise<void> {
        const currentTime = this.now();
        let entry = this.entries.get(key);

        if (entry && this.isEntryExpired(entry, currentTime)) {
            this.entries.delete(key);
            entry = undefined;
        }

        if (!entry) {
            this.evictIfFull(currentTime);
            entry = {
                failures: 1,
                windowExpiresAt: currentTime + this.windowMs,
                lockedUntil: null,
            };
            this.entries.set(key, entry);
        } else {
            entry.failures += 1;
        }

        if (entry.failures >= this.maxAttempts && entry.lockedUntil === null) {
            entry.lockedUntil = currentTime + this.lockDurationMs;
        }
    }

    async reset(key: string): Promise<void> {
        this.entries.delete(key);
    }
}

export function createInMemoryLoginAttemptLimiter(
    options?: InMemoryLoginAttemptLimiterOptions,
): InMemoryLoginAttemptLimiter {
    return new InMemoryLoginAttemptLimiter(options);
}
