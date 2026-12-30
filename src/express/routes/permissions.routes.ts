import { Router, type RequestHandler } from "express";
import type { AuthRoutePermissionMap } from "../../core/config/types.js";
import {
    ListPermissionSnapshotsQuerySchema,
    type ListPermissionSnapshotsQuery,
} from "../../core/schemas/permissions.schema.js";
import type { PermissionsService } from "../../core/services/permissions.service.js";
import { getValidated } from "../context.js";
import { createRequirePermission } from "../middleware.js";
import {
    buildPaginationMeta,
    defaultResponseSerializer,
    sendSerializedSuccess,
    type ResponseSerializer,
} from "../response.js";
import { validateRequest } from "../validate.js";

export type PermissionsRoutePermissions<TPermission extends string = string> = Pick<
    AuthRoutePermissionMap<TPermission>,
    "permissionsRead"
>;

export interface PermissionsRouterDependencies<TPermission extends string = string> {
    permissionsService: PermissionsService;
    authenticate: RequestHandler;
    routePermissions: PermissionsRoutePermissions<TPermission>;
    serializer?: ResponseSerializer;
}

export function createPermissionsRouter<TPermission extends string = string>(
    deps: PermissionsRouterDependencies<TPermission>,
): Router {
    const router = Router();
    const serializer = deps.serializer ?? defaultResponseSerializer;

    router.get(
        "/",
        deps.authenticate,
        createRequirePermission(deps.routePermissions.permissionsRead),
        async (_req, res, next) => {
            try {
                const snapshot = await deps.permissionsService.getLatestSnapshot();
                sendSerializedSuccess(res, snapshot, { statusCode: 200 }, serializer);
            } catch (error) {
                next(error);
            }
        },
    );

    router.get(
        "/snapshots",
        deps.authenticate,
        createRequirePermission(deps.routePermissions.permissionsRead),
        validateRequest({ query: ListPermissionSnapshotsQuerySchema }),
        async (req, res, next) => {
            try {
                const query = getValidated<unknown, ListPermissionSnapshotsQuery>(req)
                    ?.query as ListPermissionSnapshotsQuery;
                const result = await deps.permissionsService.listSnapshots(query);
                sendSerializedSuccess(
                    res,
                    result.items,
                    {
                        statusCode: 200,
                        pagination: buildPaginationMeta(result.page, result.limit, result.total),
                    },
                    serializer,
                );
            } catch (error) {
                next(error);
            }
        },
    );

    return router;
}
