import type { AuthLogger } from "../logger/logger.js";

export type AuthAuditEventType =
    | "auth.signup"
    | "auth.login.succeeded"
    | "auth.login.failed"
    | "auth.login.locked"
    | "auth.refresh.succeeded"
    | "auth.refresh.reuse_detected"
    | "auth.logout"
    | "auth.logout_all"
    | "user.password.changed"
    | "user.approved"
    | "user.rejected"
    | "user.profile.updated"
    | "user.roles.assigned"
    | "user.role.revoked"
    | "user.soft_deleted"
    | "role.created"
    | "role.updated"
    | "role.soft_deleted"
    | "password_reset.requested"
    | "password_reset.confirmed";

export interface AuthAuditEvent {
    type: AuthAuditEventType;
    timestamp: Date;
    actorId?: string;
    targetId?: string;
    userId?: string;
    ip?: string | null;
    userAgent?: string | null;
    metadata?: Record<string, unknown>;
}

export type AuthAuditSink = (event: AuthAuditEvent) => void | Promise<void>;

export async function emitAuditEvent(
    sink: AuthAuditSink | undefined,
    event: Omit<AuthAuditEvent, "timestamp">,
    logger: AuthLogger,
): Promise<void> {
    if (!sink) {
        return;
    }

    const fullEvent: AuthAuditEvent = {
        ...event,
        timestamp: new Date(),
    };

    try {
        await sink(fullEvent);
    } catch (error) {
        logger.error("Audit event sink failed", {
            auditEventType: event.type,
            error: error instanceof Error ? { name: error.name, message: error.message } : error,
        });
    }
}
