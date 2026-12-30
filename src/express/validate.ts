import type { RequestHandler } from "express";
import type { ZodError, ZodType } from "zod";
import { AppError, ErrorCode } from "../core/errors/app-error.js";
import { getValidated, setValidated, type ValidatedRequestData } from "./context.js";

export interface ValidationSchemas {
    body?: ZodType;
    query?: ZodType;
    params?: ZodType;
}

export type RequestValidationSchemas = ValidationSchemas;

export interface ValidationIssueDetail {
    source?: "body" | "query" | "params";
    path: string;
    message: string;
    code: string;
}

export function formatZodIssues(error: ZodError, source?: "body" | "query" | "params"): ValidationIssueDetail[] {
    return error.issues.map((issue) => ({
        ...(source ? { source } : {}),
        path: issue.path.map(String).join("."),
        message: issue.message,
        code: issue.code,
    }));
}

export function validateRequest(schemas: ValidationSchemas): RequestHandler {
    return (req, _res, next) => {
        try {
            const validated: ValidatedRequestData = { ...(getValidated(req) ?? {}) };
            const issues: ValidationIssueDetail[] = [];

            if (schemas.params) {
                const parsed = schemas.params.safeParse(req.params);
                if (parsed.success) {
                    validated.params = parsed.data;
                } else {
                    issues.push(...formatZodIssues(parsed.error, "params"));
                }
            }

            if (schemas.query) {
                // Express 5 req.query is a read-only getter — never reassign req.query
                const parsed = schemas.query.safeParse(req.query);
                if (parsed.success) {
                    validated.query = parsed.data;
                } else {
                    issues.push(...formatZodIssues(parsed.error, "query"));
                }
            }

            if (schemas.body) {
                const parsed = schemas.body.safeParse(req.body);
                if (parsed.success) {
                    validated.body = parsed.data;
                    req.body = parsed.data;
                } else {
                    issues.push(...formatZodIssues(parsed.error, "body"));
                }
            }

            if (issues.length > 0) {
                next(new AppError(400, ErrorCode.VALIDATION_ERROR, "Request validation failed", issues));
                return;
            }

            setValidated(req, validated);
            next();
        } catch (error) {
            next(error);
        }
    };
}
