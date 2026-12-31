import mongoose, { Types, type Connection, type Model } from "mongoose";
import { MongoMemoryServer } from "mongodb-memory-server";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { AppError, ErrorCode } from "../../src/core/errors/app-error.js";
import type { CoreUser } from "../../src/core/ports/user.repository.js";
import { createMongoosePasswordResetTokenStore } from "../../src/password-reset/mongoose.js";
import {
    createCoreUserSchema,
    createMongooseErrorMapper,
    createMongooseModels,
    createMongooseRepositories,
    createMongooseUserRepository,
    MongoosePermissionSnapshotRepository,
    MongooseRefreshTokenStore,
    MongooseRoleRepository,
    type CoreUserDoc,
    type MongooseRepositories,
    type MongooseUserExtension,
    type RefreshTokenDoc,
} from "../../src/mongoose/index.js";

interface EmployeeUser extends CoreUser {
    department: string;
    employeeNo: string;
}

interface EmployeeUserDoc extends CoreUserDoc {
    department: string;
    employeeNo: string;
}

interface EmployeeCreateExtra {
    department: string;
    employeeNo: string;
}

interface EmployeeUpdateExtra {
    department?: string;
    employeeNo?: string;
}

interface EmployeeListFilter {
    department?: string;
    employeeNo?: string;
}

const employeeUserExtension: MongooseUserExtension<
    EmployeeUser,
    EmployeeCreateExtra,
    EmployeeUpdateExtra,
    EmployeeListFilter,
    EmployeeUserDoc
> = {
    extraFields: {
        department: {
            type: String,
            required: true,
            trim: true,
            minlength: 1,
            maxlength: 100,
        },
        employeeNo: {
            type: String,
            required: true,
            trim: true,
            minlength: 1,
            maxlength: 64,
        },
    },
    configureSchema: (schema) => {
        schema.index({ department: 1, employeeNo: 1 });
    },
    toDomainExtra: (doc) => ({
        department: doc.department,
        employeeNo: doc.employeeNo,
    }),
    toCreateDocExtra: (input) => ({
        department: input.department,
        employeeNo: input.employeeNo,
    }),
    toUpdateFields: (input) => {
        const fields: Record<string, unknown> = {};
        if (input.department !== undefined) {
            fields.department = input.department;
        }
        if (input.employeeNo !== undefined) {
            fields.employeeNo = input.employeeNo;
        }
        return fields;
    },
    buildListFilter: (query, baseFilter) => {
        const next: Record<string, unknown> = { ...baseFilter };
        if (query.department !== undefined) {
            next.department = query.department;
        }
        if (query.employeeNo !== undefined) {
            next.employeeNo = query.employeeNo;
        }
        return next;
    },
    searchFields: ["userId", "department", "employeeNo"],
};

describe("Mongoose 9 adapter subpath (src/mongoose)", () => {
    let mongoServer: MongoMemoryServer;
    let connA: Connection;
    let connB: Connection;
    let connCustom: Connection;
    let reposA: MongooseRepositories;
    let reposB: MongooseRepositories;
    let reposCustom: MongooseRepositories<
        EmployeeUser,
        EmployeeCreateExtra,
        EmployeeUpdateExtra,
        EmployeeListFilter,
        EmployeeUserDoc
    >;
    let initialGlobalModelNames: string[];

    beforeAll(async () => {
        initialGlobalModelNames = Object.keys(mongoose.models).sort();
        mongoServer = await MongoMemoryServer.create();
        const baseUri = mongoServer.getUri();

        connA = await mongoose.createConnection(baseUri, { dbName: "auth_svc_a" }).asPromise();
        connB = await mongoose.createConnection(baseUri, { dbName: "auth_svc_b" }).asPromise();
        connCustom = await mongoose.createConnection(baseUri, { dbName: "auth_svc_custom" }).asPromise();

        reposA = createMongooseRepositories({
            connection: connA,
            collectionPrefix: "svc_",
            modelPrefix: "Svc",
        });

        reposB = createMongooseRepositories({
            connection: connB,
            collectionPrefix: "tenant_",
        });

        reposCustom = createMongooseRepositories({
            connection: connCustom,
            collectionPrefix: "emp_",
            modelPrefix: "Emp",
            userExtension: employeeUserExtension,
        });

        await Promise.all([
            reposA.models.UserModel.syncIndexes(),
            reposA.models.RoleModel.syncIndexes(),
            reposA.models.PermissionSnapshotModel.syncIndexes(),
            reposA.models.RefreshTokenModel.syncIndexes(),
            reposB.models.UserModel.syncIndexes(),
            reposB.models.RoleModel.syncIndexes(),
            reposB.models.PermissionSnapshotModel.syncIndexes(),
            reposB.models.RefreshTokenModel.syncIndexes(),
            reposCustom.models.UserModel.syncIndexes(),
            reposCustom.models.RoleModel.syncIndexes(),
            reposCustom.models.PermissionSnapshotModel.syncIndexes(),
            reposCustom.models.RefreshTokenModel.syncIndexes(),
        ]);
    });

    beforeEach(async () => {
        await Promise.all([
            ...Object.values(connA.collections).map((collection) => collection.deleteMany({})),
            ...Object.values(connB.collections).map((collection) => collection.deleteMany({})),
            ...Object.values(connCustom.collections).map((collection) => collection.deleteMany({})),
        ]);
    });

    afterAll(async () => {
        await Promise.all([connA.close(), connB.close(), connCustom.close()]);
        await mongoServer.stop();
    });

    it("registers models on injected Connections without polluting global mongoose.models and uses custom prefixes/refs", async () => {
        expect(Object.keys(mongoose.models).sort()).toEqual(initialGlobalModelNames);

        expect(reposA.models.UserModel.modelName).toBe("SvcUser");
        expect(reposA.models.RoleModel.modelName).toBe("SvcRole");
        expect(reposA.models.PermissionSnapshotModel.modelName).toBe("SvcPermissionSnapshot");
        expect(reposA.models.RefreshTokenModel.modelName).toBe("SvcRefreshToken");

        expect(reposA.models.UserModel.collection.collectionName).toBe("svc_users");
        expect(reposA.models.RoleModel.collection.collectionName).toBe("svc_roles");
        expect(reposA.models.PermissionSnapshotModel.collection.collectionName).toBe("svc_permission_snapshots");
        expect(reposA.models.RefreshTokenModel.collection.collectionName).toBe("svc_refresh_tokens");

        // Verify refs on schemas match prefixed model names
        expect(reposA.models.UserModel.schema.path("approvedBy").options.ref).toBe("SvcUser");
        expect(reposA.models.UserModel.schema.path("deletedBy").options.ref).toBe("SvcUser");
        expect(reposA.models.RoleModel.schema.path("deletedBy").options.ref).toBe("SvcUser");
        const roleIdsSchemaType = reposA.models.UserModel.schema.path("roleIds") as {
            embeddedSchemaType?: { options?: { ref?: string } };
        };
        expect(roleIdsSchemaType.embeddedSchemaType?.options?.ref).toBe("SvcRole");

        // Verify populate works across the prefixed model refs on connA
        const createdRole = await reposA.roles.create({
            code: "POPULATE_CHECK",
            name: "Populate Check",
            description: "",
            permissionKeys: [],
        });
        const createdUser = await reposA.users.create({
            userId: "populate.user",
            passwordHash: "hash-pop",
            status: "ACTIVE",
            roleIds: [createdRole.id],
        });
        const populatedUser = await reposA.models.UserModel.findById(createdUser.id)
            .populate<{ roleIds: Array<{ code: string }> }>("roleIds")
            .lean()
            .exec();
        expect(populatedUser?.roleIds[0]?.code).toBe("POPULATE_CHECK");

        // Re-calling createMongooseModels on the same Connection reuses existing models cleanly
        const reused = createMongooseModels({
            connection: connA,
            collectionPrefix: "svc_",
            modelPrefix: "Svc",
        });
        expect(reused.UserModel).toBe(reposA.models.UserModel);
        expect(reused.RoleModel).toBe(reposA.models.RoleModel);
        expect(reused.PermissionSnapshotModel).toBe(reposA.models.PermissionSnapshotModel);
        expect(reused.RefreshTokenModel).toBe(reposA.models.RefreshTokenModel);

        // Data written on connA is isolated from connB and lands in svc_users / tenant_users
        await reposA.users.create({
            userId: "isolated.user",
            passwordHash: "hash-a",
            status: "ACTIVE",
            roleIds: [],
        });

        expect(await reposA.users.existsByUserId("isolated.user")).toBe(true);
        expect(await reposB.users.existsByUserId("isolated.user")).toBe(false);

        const rawInSvcUsers = await connA.collection("svc_users").findOne({ userId: "isolated.user" });
        expect(rawInSvcUsers).not.toBeNull();
        expect(Object.keys(mongoose.models).sort()).toEqual(initialGlobalModelNames);
    });

    it("keeps CoreUser schema pure (no email/org/partname) and preserves all required core indexes", async () => {
        expect(reposA.models.UserModel.schema.path("email")).toBeUndefined();
        expect(reposA.models.UserModel.schema.path("org")).toBeUndefined();
        expect(reposA.models.UserModel.schema.path("partname")).toBeUndefined();

        const [userIndexes, roleIndexes, snapIndexes, rtIndexes] = await Promise.all([
            reposA.models.UserModel.collection.indexes(),
            reposA.models.RoleModel.collection.indexes(),
            reposA.models.PermissionSnapshotModel.collection.indexes(),
            reposA.models.RefreshTokenModel.collection.indexes(),
        ]);

        expect(userIndexes.find((i) => i.key?.userId === 1 && i.unique === true)).toBeDefined();
        expect(userIndexes.find((i) => i.key?.status === 1 && i.key?.deletedAt === 1)).toBeDefined();
        expect(userIndexes.find((i) => i.key?.roleIds === 1 && i.key?.deletedAt === 1)).toBeDefined();

        expect(roleIndexes.find((i) => i.key?.code === 1 && i.unique === true)).toBeDefined();
        expect(roleIndexes.find((i) => i.key?.deletedAt === 1)).toBeDefined();

        expect(snapIndexes.find((i) => i.key?.version === -1 && i.unique === true)).toBeDefined();
        expect(snapIndexes.find((i) => i.key?.checksum === 1 && i.unique === true)).toBeDefined();

        expect(rtIndexes.find((i) => i.key?.tokenId === 1 && i.unique === true)).toBeDefined();
        expect(rtIndexes.find((i) => i.key?.tokenHash === 1 && i.unique === true)).toBeDefined();
        expect(rtIndexes.find((i) => i.key?.userId === 1 && i.key?.revokedAt === 1)).toBeDefined();
        expect(rtIndexes.find((i) => i.key?.familyId === 1 && i.key?.revokedAt === 1)).toBeDefined();
        expect(rtIndexes.find((i) => i.key?.expiresAt === 1 && i.expireAfterSeconds === 0)).toBeDefined();
    });

    it("MongooseUserRepository supports pure CoreUser CRUD, list/search, permanent userId reservation, and invalid ObjectId safety", async () => {
        const userRepo = createMongooseUserRepository(reposA.models.UserModel);
        const adminId = new Types.ObjectId().toString();
        const roleA = await reposA.roles.create({
            code: "role_a",
            name: "Role A",
            description: "desc",
            permissionKeys: ["users:read"],
        });
        const roleB = await reposA.roles.create({
            code: "role_b",
            name: "Role B",
            description: "desc",
            permissionKeys: ["users:update"],
        });

        const created: CoreUser = await userRepo.create({
            userId: "  Alice.Dev  ",
            passwordHash: "hash-1",
            status: "PENDING",
            roleIds: [],
        });

        expect(created.userId).toBe("alice.dev");
        expect(created.tokenVersion).toBe(0);
        expect(created.status).toBe("PENDING");
        expect("org" in created).toBe(false);
        expect("partname" in created).toBe(false);

        // Approve & role operations
        const approved = await userRepo.approve(created.id, {
            approvedBy: adminId,
            approvedAt: new Date(),
            roleIds: [roleA.id],
        });
        expect(approved?.status).toBe("ACTIVE");
        expect(approved?.approvedBy).toBe(adminId);
        expect(approved?.roleIds).toEqual([roleA.id]);
        expect(await userRepo.hasActiveUserWithRole(roleA.id)).toBe(true);
        expect(await userRepo.hasActiveUserWithRole(roleB.id)).toBe(false);

        const withAddedRoles = await userRepo.addRoles(created.id, [roleA.id, roleB.id]);
        expect(withAddedRoles?.roleIds.sort()).toEqual([roleA.id, roleB.id].sort());

        const afterRemove = await userRepo.removeRole(created.id, roleA.id);
        expect(afterRemove?.roleIds).toEqual([roleB.id]);
        expect(await userRepo.hasActiveUserWithRole(roleA.id)).toBe(false);

        // removeRole with invalid ObjectId should not throw CastError
        const afterInvalidRemove = await userRepo.removeRole(created.id, "not-an-object-id");
        expect(afterInvalidRemove?.roleIds).toEqual([roleB.id]);

        // Empty updateProfile on pure CoreUser returns active user without error
        const untouchedProfile = await userRepo.updateProfile(created.id, {});
        expect(untouchedProfile?.id).toBe(created.id);

        // Atomic password update + tokenVersion increment
        const afterPwChange = await userRepo.updatePasswordAndIncrementTokenVersion(created.id, "hash-2", {
            requireActive: true,
        });
        expect(afterPwChange?.passwordHash).toBe("hash-2");
        expect(afterPwChange?.tokenVersion).toBe(1);

        // incrementTokenVersion
        expect(await userRepo.incrementTokenVersion(created.id)).toBe(true);
        expect((await userRepo.findById(created.id))?.tokenVersion).toBe(2);

        // Create a second user (PENDING) to verify requireActive, reject, and default userId search
        const bob = await userRepo.create({
            userId: "bob.ops-01",
            passwordHash: "hash-bob",
            status: "PENDING",
            roleIds: [],
        });

        expect(
            await userRepo.updatePasswordAndIncrementTokenVersion(bob.id, "hash-bob-2", {
                requireActive: true,
            }),
        ).toBeNull();

        const rejectedBob = await userRepo.reject(bob.id, {
            approvedBy: adminId,
            approvedAt: new Date(),
            reason: "Missing approval form",
        });
        expect(rejectedBob?.status).toBe("REJECTED");
        expect(rejectedBob?.rejectedReason).toBe("Missing approval form");

        // Search defaults to userId and escapes regex metacharacters safely
        const searchRes = await userRepo.list({
            page: 1,
            limit: 10,
            includeDeleted: false,
            search: "alice.dev",
        });
        expect(searchRes.total).toBe(1);
        expect(searchRes.items[0].userId).toBe("alice.dev");

        const statusFilterRes = await userRepo.list({
            page: 1,
            limit: 10,
            includeDeleted: false,
            status: "REJECTED",
        });
        expect(statusFilterRes.total).toBe(1);
        expect(statusFilterRes.items[0].userId).toBe("bob.ops-01");

        // Soft delete atomically bumps tokenVersion and permanently reserves userId
        const deletedAt = new Date();
        const deleted = await userRepo.softDelete(created.id, { deletedBy: adminId, deletedAt });
        expect(deleted?.deletedAt).toEqual(deletedAt);
        expect(deleted?.deletedBy).toBe(adminId);
        expect(deleted?.tokenVersion).toBe(3);

        expect(await userRepo.findActiveById(created.id)).toBeNull();
        expect(await userRepo.findActiveByUserId("alice.dev")).toBeNull();
        expect(await userRepo.findById(created.id)).not.toBeNull();
        expect(await userRepo.findByUserId("alice.dev")).not.toBeNull();
        expect(await userRepo.existsByUserId("alice.dev")).toBe(true);
        expect(await userRepo.hasActiveUserWithRole(roleB.id)).toBe(false);

        // Re-creating with the soft-deleted userId must fail with 409 USER_ALREADY_EXISTS
        await expect(
            userRepo.create({
                userId: "alice.dev",
                passwordHash: "hash-new",
                status: "PENDING",
                roleIds: [],
            }),
        ).rejects.toMatchObject({
            statusCode: 409,
            code: ErrorCode.USER_ALREADY_EXISTS,
        });

        // includeDeleted=false hides soft-deleted user, includeDeleted=true returns both
        const listActiveOnly = await userRepo.list({ page: 1, limit: 10, includeDeleted: false });
        expect(listActiveOnly.total).toBe(1);
        const listAll = await userRepo.list({ page: 1, limit: 10, includeDeleted: true });
        expect(listAll.total).toBe(2);

        // Invalid ObjectId strings return null/false gracefully without CastError
        for (const badId of ["not-an-object-id", "123456789012", ""]) {
            expect(await userRepo.findById(badId)).toBeNull();
            expect(await userRepo.findActiveById(badId)).toBeNull();
            expect(await userRepo.incrementTokenVersion(badId)).toBe(false);
            expect(await userRepo.updatePasswordAndIncrementTokenVersion(badId, "x")).toBeNull();
            expect(await userRepo.updateProfile(badId, {})).toBeNull();
            expect(await userRepo.hasActiveUserWithRole(badId)).toBe(false);
            expect(await userRepo.softDelete(badId, { deletedBy: adminId, deletedAt: new Date() })).toBeNull();
        }
    });

    it("enforces atomic approve and reject transitions against stale statuses and concurrent races", async () => {
        const userRepo = reposA.users;
        const adminId = new Types.ObjectId().toString();
        const role = await reposA.roles.create({
            code: "USER",
            name: "Standard User",
            description: "",
            permissionKeys: [],
        });

        const pendingUser = await userRepo.create({
            userId: "race.candidate",
            passwordHash: "hash-race",
            status: "PENDING",
            roleIds: [],
        });

        // Concurrent approve (with expectedStatus: "PENDING") and reject: only one can succeed
        const [approveResult, rejectResult] = await Promise.all([
            userRepo.approve(pendingUser.id, {
                approvedBy: adminId,
                approvedAt: new Date(),
                roleIds: [role.id],
                expectedStatus: "PENDING",
            }),
            userRepo.reject(pendingUser.id, {
                approvedBy: adminId,
                approvedAt: new Date(),
                reason: "Concurrent reject",
            }),
        ]);

        const succeededCount = [approveResult, rejectResult].filter((result) => result !== null).length;
        expect(succeededCount).toBe(1);

        // Fresh user: approve -> re-approve fails -> reject fails
        const user2 = await userRepo.create({
            userId: "state.active",
            passwordHash: "hash-2",
            status: "PENDING",
            roleIds: [],
        });

        const approved = await userRepo.approve(user2.id, {
            approvedBy: adminId,
            approvedAt: new Date(),
            roleIds: [role.id],
        });
        expect(approved?.status).toBe("ACTIVE");

        // Re-approving an already ACTIVE user returns null (with or without expectedStatus)
        expect(
            await userRepo.approve(user2.id, {
                approvedBy: adminId,
                approvedAt: new Date(),
                roleIds: [role.id],
            }),
        ).toBeNull();
        expect(
            await userRepo.approve(user2.id, {
                approvedBy: adminId,
                approvedAt: new Date(),
                roleIds: [role.id],
                expectedStatus: "ACTIVE",
            }),
        ).toBeNull();

        // Rejecting an ACTIVE user returns null
        expect(
            await userRepo.reject(user2.id, {
                approvedBy: adminId,
                approvedAt: new Date(),
                reason: "Too late",
            }),
        ).toBeNull();

        // Fresh user: reject -> second reject fails -> approve with wrong expectedStatus fails -> re-approve succeeds
        const user3 = await userRepo.create({
            userId: "state.rejected",
            passwordHash: "hash-3",
            status: "PENDING",
            roleIds: [],
        });

        const rejected = await userRepo.reject(user3.id, {
            approvedBy: adminId,
            approvedAt: new Date(),
            reason: "Initial reject",
        });
        expect(rejected?.status).toBe("REJECTED");

        // Rejecting an already REJECTED user returns null
        expect(
            await userRepo.reject(user3.id, {
                approvedBy: adminId,
                approvedAt: new Date(),
                reason: "Double reject",
            }),
        ).toBeNull();

        // Approving REJECTED user with expectedStatus: "PENDING" returns null
        expect(
            await userRepo.approve(user3.id, {
                approvedBy: adminId,
                approvedAt: new Date(),
                roleIds: [role.id],
                expectedStatus: "PENDING",
            }),
        ).toBeNull();

        // Approving REJECTED user without expectedStatus (or with expectedStatus: "REJECTED") succeeds
        const reApproved = await userRepo.approve(user3.id, {
            approvedBy: adminId,
            approvedAt: new Date(),
            roleIds: [role.id],
            expectedStatus: "REJECTED",
        });
        expect(reApproved?.status).toBe("ACTIVE");
        expect(reApproved?.rejectedReason).toBeNull();
    });

    it("supports declarative custom user extension seam (extraFields, configureSchema, CRUD, list filter, searchFields, updateProfile)", async () => {
        // Verify custom index from configureSchema was created alongside core indexes
        const customIndexes = await reposCustom.models.UserModel.collection.indexes();
        expect(customIndexes.find((i) => i.key?.department === 1 && i.key?.employeeNo === 1)).toBeDefined();
        expect(customIndexes.find((i) => i.key?.userId === 1 && i.unique === true)).toBeDefined();

        const emp1 = await reposCustom.users.create({
            userId: "jane.eng",
            passwordHash: "hash-jane",
            status: "ACTIVE",
            roleIds: [],
            department: "Platform+Core(1)",
            employeeNo: "EMP-1001",
        });

        expect(emp1.userId).toBe("jane.eng");
        expect(emp1.department).toBe("Platform+Core(1)");
        expect(emp1.employeeNo).toBe("EMP-1001");

        const fetched = await reposCustom.users.findById(emp1.id);
        expect(fetched?.department).toBe("Platform+Core(1)");
        expect(fetched?.employeeNo).toBe("EMP-1001");

        const emp2 = await reposCustom.users.create({
            userId: "john.sec",
            passwordHash: "hash-john",
            status: "PENDING",
            roleIds: [],
            department: "Security",
            employeeNo: "EMP-2002",
        });

        // Update custom profile fields
        const updated = await reposCustom.users.updateProfile(emp1.id, {
            department: "Platform+Core(2)",
            employeeNo: "EMP-1009",
        });
        expect(updated?.department).toBe("Platform+Core(2)");
        expect(updated?.employeeNo).toBe("EMP-1009");

        // Search across searchFields with regex metacharacters safely escaped
        const searchByDept = await reposCustom.users.list({
            page: 1,
            limit: 10,
            includeDeleted: false,
            search: "Core(2)",
        });
        expect(searchByDept.total).toBe(1);
        expect(searchByDept.items[0].userId).toBe("jane.eng");

        const searchByEmpNo = await reposCustom.users.list({
            page: 1,
            limit: 10,
            includeDeleted: false,
            search: "EMP-2002",
        });
        expect(searchByEmpNo.total).toBe(1);
        expect(searchByEmpNo.items[0].id).toBe(emp2.id);

        // Custom buildListFilter
        const filteredByDept = await reposCustom.users.list({
            page: 1,
            limit: 10,
            includeDeleted: false,
            department: "Security",
            employeeNo: "EMP-2002",
            status: "PENDING",
        });
        expect(filteredByDept.total).toBe(1);
        expect(filteredByDept.items[0].userId).toBe("john.sec");

        // Also verify standalone createCoreUserSchema + createMongooseModels(userSchema) composition
        const standaloneSchema = createCoreUserSchema<EmployeeUserDoc>({
            collectionName: "manual_employees",
            extraFields: employeeUserExtension.extraFields,
            configureSchema: employeeUserExtension.configureSchema,
        });
        const manualModels = createMongooseModels({
            connection: connCustom,
            modelNames: { user: "ManualEmployee" },
            collections: { users: "manual_employees" },
            userSchema: standaloneSchema,
        });
        const manualRepo = createMongooseUserRepository<
            EmployeeUser,
            EmployeeCreateExtra,
            EmployeeUpdateExtra,
            EmployeeListFilter,
            EmployeeUserDoc
        >(manualModels.UserModel, employeeUserExtension);

        const manualCreated = await manualRepo.create({
            userId: "manual.emp",
            passwordHash: "hash-manual",
            status: "ACTIVE",
            roleIds: [],
            department: "QA",
            employeeNo: "EMP-3003",
        });
        expect(manualCreated.department).toBe("QA");
        expect(manualCreated.employeeNo).toBe("EMP-3003");
    });

    it("MongooseRoleRepository and MongoosePermissionSnapshotRepository enforce uniqueness, ordering, and invalid ObjectId safety", async () => {
        const roleRepo = new MongooseRoleRepository(reposA.models.RoleModel);
        const snapRepo = new MongoosePermissionSnapshotRepository(reposA.models.PermissionSnapshotModel);
        const adminId = new Types.ObjectId().toString();

        const r1 = await roleRepo.create({
            code: "  editor  ",
            name: "Editor",
            description: "Edits docs",
            permissionKeys: ["docs:read", "docs:read", "docs:write"],
            isSystem: false,
        });
        expect(r1.code).toBe("EDITOR");
        expect(r1.permissionKeys).toEqual(["docs:read", "docs:write"]);
        expect(await roleRepo.existsByCode("editor")).toBe(true);

        await expect(
            roleRepo.create({
                code: "EDITOR",
                name: "Duplicate",
                description: "",
                permissionKeys: [],
            }),
        ).rejects.toMatchObject({ statusCode: 409, code: ErrorCode.CONFLICT });

        const updatedRole = await roleRepo.update(r1.id, {
            name: "Senior Editor",
            permissionKeys: ["docs:read"],
        });
        expect(updatedRole?.name).toBe("Senior Editor");
        expect(updatedRole?.permissionKeys).toEqual(["docs:read"]);

        const r2 = await roleRepo.create({
            code: "VIEWER",
            name: "Viewer",
            description: "",
            permissionKeys: ["docs:read"],
        });

        const activeByIds = await roleRepo.findActiveByIds([r1.id, "not-an-object-id", r2.id]);
        expect(activeByIds.map((r) => r.code).sort()).toEqual(["EDITOR", "VIEWER"]);
        expect(await roleRepo.findActiveByIds(["not-an-object-id", "123456789012"])).toEqual([]);
        expect(await roleRepo.findById("not-an-object-id")).toBeNull();
        expect(await roleRepo.findActiveById("not-an-object-id")).toBeNull();
        expect(await roleRepo.update("not-an-object-id", { name: "X" })).toBeNull();
        expect(
            await roleRepo.softDelete("not-an-object-id", {
                deletedBy: adminId,
                deletedAt: new Date(),
            }),
        ).toBeNull();

        await roleRepo.softDelete(r1.id, { deletedBy: adminId, deletedAt: new Date() });
        expect(await roleRepo.findActiveById(r1.id)).toBeNull();
        expect(await roleRepo.findActiveByCode("EDITOR")).toBeNull();
        expect(await roleRepo.findByCode("EDITOR")).not.toBeNull();

        const activeRolesList = await roleRepo.list({ includeDeleted: false, page: 1, limit: 10 });
        expect(activeRolesList.total).toBe(1);
        expect(activeRolesList.items[0].code).toBe("VIEWER");

        const allRolesList = await roleRepo.list({ includeDeleted: true, page: 1, limit: 10 });
        expect(allRolesList.total).toBe(2);

        // Permission snapshots
        expect(await snapRepo.findLatest()).toBeNull();
        const s1 = await snapRepo.create({
            version: 1,
            checksum: "sum-1",
            note: "v1",
            permissions: [
                {
                    key: "users:read",
                    resource: "users",
                    action: "read",
                    description: "Read users",
                    category: "users",
                },
            ],
        });
        const s2 = await snapRepo.create({
            version: 2,
            checksum: "sum-2",
            note: "v2",
            permissions: [
                {
                    key: "users:read",
                    resource: "users",
                    action: "read",
                    description: "Read users",
                    category: "users",
                },
                {
                    key: "roles:read",
                    resource: "roles",
                    action: "read",
                    description: "Read roles",
                    category: "roles",
                },
            ],
        });

        expect((await snapRepo.findLatest())?.version).toBe(2);
        expect(s1.id).toBeTruthy();
        expect(s2.id).toBeTruthy();

        const snapList = await snapRepo.list({ page: 1, limit: 1 });
        expect(snapList.total).toBe(2);
        expect(snapList.items).toHaveLength(1);
        expect(snapList.items[0].version).toBe(2);

        await expect(
            snapRepo.create({ version: 2, checksum: "sum-3", note: "dup-ver", permissions: [] }),
        ).rejects.toMatchObject({ statusCode: 409, code: ErrorCode.CONFLICT });

        await expect(
            snapRepo.create({ version: 3, checksum: "sum-2", note: "dup-sum", permissions: [] }),
        ).rejects.toMatchObject({ statusCode: 409, code: ErrorCode.CONFLICT });
    });

    it("MongooseRefreshTokenStore handles concurrent rotate race atomically and revocations cleanly", async () => {
        const store = new MongooseRefreshTokenStore(reposA.models.RefreshTokenModel);
        const expiresAt = new Date(Date.now() + 60_000);

        await store.create({
            tokenId: "rt-1",
            userId: "user-1",
            familyId: "fam-1",
            tokenHash: "hash-1",
            userAgent: "vitest",
            ip: "127.0.0.1",
            expiresAt,
        });

        const results = await Promise.allSettled([
            store.rotate("rt-1", {
                tokenId: "rt-2a",
                userId: "user-1",
                familyId: "fam-1",
                tokenHash: "hash-2a",
                userAgent: "vitest",
                ip: "127.0.0.1",
                expiresAt,
            }),
            store.rotate("rt-1", {
                tokenId: "rt-2b",
                userId: "user-1",
                familyId: "fam-1",
                tokenHash: "hash-2b",
                userAgent: "vitest",
                ip: "127.0.0.1",
                expiresAt,
            }),
        ]);

        const fulfilled = results.filter((r) => r.status === "fulfilled");
        const rejected = results.filter((r): r is PromiseRejectedResult => r.status === "rejected");
        expect(fulfilled).toHaveLength(1);
        expect(rejected).toHaveLength(1);
        expect(rejected[0].reason).toBeInstanceOf(AppError);
        expect((rejected[0].reason as AppError).statusCode).toBe(401);
        expect((rejected[0].reason as AppError).code).toBe(ErrorCode.AUTH_TOKEN_REUSE_DETECTED);

        // Family and user revocation
        await store.create({
            tokenId: "rt-fam2",
            userId: "user-1",
            familyId: "fam-2",
            tokenHash: "hash-fam2",
            userAgent: null,
            ip: null,
            expiresAt,
        });
        await store.create({
            tokenId: "rt-other-user",
            userId: "user-2",
            familyId: "fam-3",
            tokenHash: "hash-u2",
            userAgent: null,
            ip: null,
            expiresAt,
        });

        await store.revokeFamily("fam-1");
        const winnerHash = fulfilled[0].status === "fulfilled" ? fulfilled[0].value.tokenHash : "";
        expect((await store.findByTokenHash(winnerHash))?.revokedAt).toBeInstanceOf(Date);
        expect((await store.findByTokenHash("hash-fam2"))?.revokedAt).toBeNull();

        await store.revokeAllByUserId("user-1");
        expect((await store.findByTokenHash("hash-fam2"))?.revokedAt).toBeInstanceOf(Date);
        expect((await store.findByTokenHash("hash-u2"))?.revokedAt).toBeNull();

        await store.revokeByTokenId("rt-other-user");
        expect((await store.findByTokenHash("hash-u2"))?.revokedAt).toBeInstanceOf(Date);
    });

    it("MongooseRefreshTokenStore executes rotate inside a MongoDB session transaction when useTransaction is true", async () => {
        const now = new Date();
        const expiresAt = new Date(now.getTime() + 60_000);
        const endSession = vi.fn(async () => undefined);
        const withTransaction = vi.fn(async <T>(fn: () => Promise<T>) => fn());
        const mockSession = { withTransaction, endSession };
        const startSession = vi.fn(async () => mockSession);

        const exec = vi.fn<() => Promise<RefreshTokenDoc | null>>();
        const lean = vi.fn(() => ({ exec }));
        const findOneAndUpdate = vi.fn(() => ({ lean }));
        const create = vi.fn(async (docs: Array<Record<string, unknown>>) =>
            docs.map((doc) => ({
                ...doc,
                createdAt: now,
            })),
        );

        const mockModel = {
            db: { startSession },
            findOneAndUpdate,
            create,
        } as unknown as Model<RefreshTokenDoc>;

        const txStore = new MongooseRefreshTokenStore(mockModel, { useTransaction: true });

        // Success path: passes { session } to both findOneAndUpdate and create([payload], { session }) and ends session
        exec.mockResolvedValueOnce({
            tokenId: "rt-old",
            userId: "user-1",
            familyId: "fam-1",
            tokenHash: "hash-old",
            revokedAt: now,
            replacedByTokenId: "rt-new",
            userAgent: null,
            ip: null,
            expiresAt,
            createdAt: now,
        });

        const rotated = await txStore.rotate("rt-old", {
            tokenId: "rt-new",
            userId: "user-1",
            familyId: "fam-1",
            tokenHash: "hash-new",
            userAgent: "vitest",
            ip: "127.0.0.1",
            expiresAt,
        });

        expect(rotated.tokenId).toBe("rt-new");
        expect(startSession).toHaveBeenCalledTimes(1);
        expect(withTransaction).toHaveBeenCalledTimes(1);
        expect(findOneAndUpdate).toHaveBeenCalledWith(
            { tokenId: "rt-old", revokedAt: null },
            expect.objectContaining({
                $set: expect.objectContaining({ replacedByTokenId: "rt-new" }),
            }),
            { returnDocument: "after", session: mockSession },
        );
        expect(create).toHaveBeenCalledWith(
            [
                expect.objectContaining({
                    tokenId: "rt-new",
                    tokenHash: "hash-new",
                }),
            ],
            { session: mockSession },
        );
        expect(endSession).toHaveBeenCalledTimes(1);

        // Replay failure path: throws 401 AUTH_TOKEN_REUSE_DETECTED and still closes session in finally
        exec.mockResolvedValueOnce(null);
        await expect(
            txStore.rotate("rt-old", {
                tokenId: "rt-replay",
                userId: "user-1",
                familyId: "fam-1",
                tokenHash: "hash-replay",
                userAgent: null,
                ip: null,
                expiresAt,
            }),
        ).rejects.toMatchObject({
            statusCode: 401,
            code: ErrorCode.AUTH_TOKEN_REUSE_DETECTED,
        });
        expect(endSession).toHaveBeenCalledTimes(2);
    });

    it("createMongooseErrorMapper maps Mongo 11000, CastError, ValidationError and returns null for other errors", () => {
        const mapper = createMongooseErrorMapper();

        // Duplicate key error with keyPattern
        const dupWithPattern = Object.assign(new Error("E11000 duplicate key"), {
            code: 11000,
            keyPattern: { userId: 1 },
        });
        expect(mapper(dupWithPattern)).toEqual({
            statusCode: 409,
            code: ErrorCode.CONFLICT,
            message: "Resource already exists",
            details: { fields: ["userId"] },
        });

        // Duplicate key error with keyValue fallback
        const dupWithValue = Object.assign(new Error("E11000 duplicate key"), {
            code: 11000,
            keyValue: { code: "ADMIN" },
        });
        expect(mapper(dupWithValue)).toEqual({
            statusCode: 409,
            code: ErrorCode.CONFLICT,
            message: "Resource already exists",
            details: { fields: ["code"] },
        });

        // Duplicate key error without keyPattern/keyValue
        const dupPlain = { code: 11000 };
        expect(mapper(dupPlain)).toEqual({
            statusCode: 409,
            code: ErrorCode.CONFLICT,
            message: "Resource already exists",
        });

        // Real mongoose.Error.CastError
        const realCastErr = new mongoose.Error.CastError("ObjectId", "bad-id", "_id");
        expect(mapper(realCastErr)).toEqual({
            statusCode: 400,
            code: ErrorCode.INVALID_ID,
            message: "Invalid identifier format",
            details: { field: "_id" },
        });

        // Duck-typed CastError without path
        const duckCastErr = Object.assign(new Error("Cast failed"), { name: "CastError" });
        expect(mapper(duckCastErr)).toEqual({
            statusCode: 400,
            code: ErrorCode.INVALID_ID,
            message: "Invalid identifier format",
        });

        // Real mongoose.Error.ValidationError and duck-typed ValidationError
        const realValidationErr = new mongoose.Error.ValidationError();
        expect(mapper(realValidationErr)).toEqual({
            statusCode: 400,
            code: ErrorCode.VALIDATION_ERROR,
            message: "Data validation failed",
        });

        const duckValidationErr = Object.assign(new Error("Validation failed"), { name: "ValidationError" });
        expect(mapper(duckValidationErr)).toEqual({
            statusCode: 400,
            code: ErrorCode.VALIDATION_ERROR,
            message: "Data validation failed",
        });

        // Non-Mongo errors return null
        expect(mapper(new Error("Generic failure"))).toBeNull();
        expect(mapper(new AppError(404, ErrorCode.NOT_FOUND, "Not found"))).toBeNull();
        expect(mapper(null)).toBeNull();
        expect(mapper(undefined)).toBeNull();
        expect(mapper({ code: 500 })).toBeNull();
    });

    it("works seamlessly alongside createMongoosePasswordResetTokenStore on the same injected Connection", async () => {
        const resetStore = createMongoosePasswordResetTokenStore({
            connection: connA,
            collectionName: "svc_password_reset_tokens",
            modelName: "SvcPasswordResetToken",
        });

        const user = await reposA.users.create({
            userId: "reset.user",
            passwordHash: "hash-init",
            status: "ACTIVE",
            roleIds: [],
        });

        const expiresAt = new Date(Date.now() + 15 * 60_000);
        await resetStore.create({
            userId: user.id,
            tokenHash: "reset-hash-1",
            expiresAt,
        });

        const consumed = await resetStore.consumeValidByTokenHash("reset-hash-1", new Date());
        expect(consumed).not.toBeNull();
        expect(consumed?.userId).toBe(user.id);
        expect(await resetStore.consumeValidByTokenHash("reset-hash-1", new Date())).toBeNull();

        const rawResetDoc = await connA.collection("svc_password_reset_tokens").findOne({ tokenHash: "reset-hash-1" });
        expect(rawResetDoc).not.toBeNull();
        expect(Object.keys(mongoose.models).sort()).toEqual(initialGlobalModelNames);
    });
});
