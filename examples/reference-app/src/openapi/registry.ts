import { OpenAPIRegistry, OpenApiGeneratorV31, extendZodWithOpenApi } from "@asteasolutions/zod-to-openapi";
import type { Express } from "express";
import type { OpenAPIObject } from "openapi3-ts/oas31";
import swaggerUi from "swagger-ui-express";
import { z } from "zod";
import type { AppEnv } from "../config/env.js";

extendZodWithOpenApi(z);

export const openApiRegistry = new OpenAPIRegistry();

openApiRegistry.registerComponent("securitySchemes", "BearerAuth", {
    type: "http",
    scheme: "bearer",
    bearerFormat: "JWT",
});

const HealthResponseSchema = z
    .object({
        success: z.literal(true),
        data: z.object({
            status: z.literal("ok"),
            database: z.enum(["disconnected", "connected", "connecting", "disconnecting"]),
            timestamp: z.string(),
        }),
        meta: z.object({
            requestId: z.string().optional(),
            timestamp: z.string().optional(),
        }),
    })
    .openapi("HealthResponse");

openApiRegistry.registerPath({
    method: "get",
    path: "/health",
    tags: ["System"],
    summary: "Health check",
    description: "Returns server and MongoDB connection status.",
    responses: {
        200: {
            description: "Service is healthy",
            content: {
                "application/json": {
                    schema: HealthResponseSchema,
                },
            },
        },
    },
});

export function buildOpenApiDocument(): OpenAPIObject {
    const generator = new OpenApiGeneratorV31(openApiRegistry.definitions);
    return generator.generateDocument({
        openapi: "3.1.0",
        info: {
            title: "Auth & RBAC API Template",
            version: "1.0.0",
            description: "JWT authentication and snapshot-backed RBAC backend API.",
        },
        servers: [{ url: "/" }],
    });
}

export function mountSwagger(app: Express, env: AppEnv): void {
    if (!env.ENABLE_SWAGGER) {
        return;
    }

    app.get("/api-docs.json", (_req, res) => {
        res.json(buildOpenApiDocument());
    });

    app.use(
        "/api-docs",
        swaggerUi.serve,
        swaggerUi.setup(undefined, {
            swaggerOptions: {
                url: "/api-docs.json",
            },
        }),
    );
}
