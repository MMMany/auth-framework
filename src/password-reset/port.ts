import type { CoreUser } from "../core/ports/user.repository.js";

export interface PasswordResetTokenRecord {
    id: string;
    userId: string;
    tokenHash: string;
    usedAt: Date | null;
    expiresAt: Date;
    createdAt: Date;
}

export interface CreatePasswordResetTokenInput {
    userId: string;
    tokenHash: string;
    expiresAt: Date;
}

export interface PasswordResetTokenStore {
    invalidateUnusedByUserId(userId: string, usedAt: Date): Promise<void>;
    create(input: CreatePasswordResetTokenInput): Promise<PasswordResetTokenRecord>;
    consumeValidByTokenHash(tokenHash: string, now: Date): Promise<PasswordResetTokenRecord | null>;
}

export interface MailMessage {
    to: string;
    subject: string;
    html: string;
}

export interface MailProvider {
    send(message: MailMessage): Promise<void>;
}

export interface PasswordResetEmailContent {
    subject: string;
    html: string;
}

export interface PasswordResetEmailTemplateContext<TUser extends CoreUser = CoreUser> {
    user: TUser;
    userId: string;
    resetUrl: string;
    expiresInMinutes: number;
}

export interface PasswordResetConfig<TUser extends CoreUser = CoreUser> {
    enabled: boolean;
    tokenTtlMinutes: number;
    resetUrlBase: string;
    mailFixedDomain?: string;
    resolveRecipient?: (user: TUser) => string | Promise<string>;
    buildEmail?: (
        context: PasswordResetEmailTemplateContext<TUser>,
    ) => PasswordResetEmailContent | Promise<PasswordResetEmailContent>;
}
