import type { PasswordResetEmailContent, PasswordResetEmailTemplateContext } from "../port.js";

export type DefaultPasswordResetEmailParams = Pick<
    PasswordResetEmailTemplateContext,
    "userId" | "resetUrl" | "expiresInMinutes"
>;

const HTML_ESCAPE_MAP: Record<string, string> = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
};

export function escapeHtml(value: string): string {
    return value.replace(/[&<>"']/g, (char) => HTML_ESCAPE_MAP[char] ?? char);
}

export function buildDefaultPasswordResetEmail(params: DefaultPasswordResetEmailParams): PasswordResetEmailContent {
    const safeUserId = escapeHtml(params.userId);
    const safeResetUrl = escapeHtml(params.resetUrl);
    const expiresInMinutes = params.expiresInMinutes;

    const subject = "[Auth] Password Reset Request";
    const html = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<body style=\"font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #1f2937; line-height: 1.6;\">",
        '  <div style="max-width: 600px; margin: 0 auto; padding: 24px;">',
        '    <h2 style="margin-top: 0;">Password Reset Request</h2>',
        `    <p>Hello <strong>${safeUserId}</strong>,</p>`,
        "    <p>We received a request to reset your account password. Click the button below to choose a new password:</p>",
        '    <p style="margin: 24px 0;">',
        `      <a href="${safeResetUrl}" style="display: inline-block; padding: 12px 20px; background-color: #2563eb; color: #ffffff; text-decoration: none; border-radius: 6px; font-weight: 600;">Reset Password</a>`,
        "    </p>",
        "    <p>Or copy and paste this link into your browser:</p>",
        `    <p style="word-break: break-all;"><a href="${safeResetUrl}">${safeResetUrl}</a></p>`,
        `    <p style="color: #6b7280; font-size: 14px;">This link will expire in ${expiresInMinutes} minutes and can only be used once. If you did not request a password reset, you can safely ignore this email.</p>`,
        "  </div>",
        "</body>",
        "</html>",
    ].join("\n");

    return { subject, html };
}
