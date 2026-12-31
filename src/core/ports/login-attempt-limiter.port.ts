export type LoginAttemptCheckResult = { allowed: true } | { allowed: false; retryAfterSeconds?: number };

export interface LoginAttemptLimiter {
    check(key: string): Promise<LoginAttemptCheckResult>;
    recordFailure(key: string): Promise<void>;
    reset(key: string): Promise<void>;
}
