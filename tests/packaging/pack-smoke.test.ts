import { execFileSync } from "node:child_process";
import {
    existsSync,
    mkdirSync,
    mkdtempSync,
    readdirSync,
    readFileSync,
    rmSync,
    symlinkSync,
    writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, "..", "..");
const tscBin = path.join(repoRoot, "node_modules", "typescript", "bin", "tsc");

const EXPECTED_SUBPATHS = [
    ".",
    "./core",
    "./mongoose",
    "./express",
    "./password-reset",
    "./password-reset/mongoose",
    "./cli",
    "./testing",
] as const;

interface ConditionalExport {
    import?: { types?: string; default?: string };
    require?: { types?: string; default?: string };
}

interface PackageJson {
    name: string;
    version: string;
    private?: boolean;
    type?: string;
    main?: string;
    module?: string;
    types?: string;
    sideEffects?: boolean;
    files?: string[];
    exports?: Record<string, ConditionalExport>;
    dependencies?: Record<string, string>;
    peerDependencies?: Record<string, string>;
    peerDependenciesMeta?: Record<string, { optional?: boolean }>;
}

function linkNodeModules(
    sourceNodeModules: string,
    targetNodeModules: string,
    excludeNames: ReadonlySet<string>,
): void {
    mkdirSync(targetNodeModules, { recursive: true });
    for (const entry of readdirSync(sourceNodeModules, { withFileTypes: true })) {
        if (entry.name === ".bin" || excludeNames.has(entry.name)) {
            continue;
        }
        const sourcePath = path.join(sourceNodeModules, entry.name);
        const targetPath = path.join(targetNodeModules, entry.name);
        if (existsSync(targetPath)) {
            continue;
        }
        symlinkSync(sourcePath, targetPath, "dir");
    }
}

describe("Dual ESM/CJS packaging & npm pack .tgz smoke tests", () => {
    let tmpRoot: string;
    let tgzPath: string;
    let consumerDir: string;
    let consumerNoMongooseDir: string;

    beforeAll(() => {
        // Ensure dist/ is populated even if this test is executed standalone before npm run build
        if (
            !existsSync(path.join(repoRoot, "dist", "esm", "index.js")) ||
            !existsSync(path.join(repoRoot, "dist", "cjs", "index.js"))
        ) {
            execFileSync(process.execPath, [path.join(repoRoot, "scripts", "build-dual.mjs")], {
                cwd: repoRoot,
                stdio: "pipe",
            });
        }

        tmpRoot = mkdtempSync(path.join(os.tmpdir(), "auth-framework-pack-smoke-"));
        const packDir = path.join(tmpRoot, "pack");
        const npmCacheDir = path.join(tmpRoot, "npm-cache");
        mkdirSync(packDir, { recursive: true });
        mkdirSync(npmCacheDir, { recursive: true });

        execFileSync("npm", ["pack", "--pack-destination", packDir], {
            cwd: repoRoot,
            stdio: "pipe",
            env: {
                ...process.env,
                npm_config_cache: npmCacheDir,
            },
        });

        const tarballs = readdirSync(packDir).filter((file) => file.endsWith(".tgz"));
        expect(tarballs).toHaveLength(1);
        tgzPath = path.join(packDir, tarballs[0]!);

        // 1. Full consumer workspace with unpacked .tgz + symlinked runtime/peer deps
        consumerDir = path.join(tmpRoot, "consumer");
        const unpackedPkgDir = path.join(consumerDir, "node_modules", "auth-framework");
        mkdirSync(unpackedPkgDir, { recursive: true });
        execFileSync("tar", ["-xzf", tgzPath, "--strip-components=1", "-C", unpackedPkgDir], {
            stdio: "pipe",
        });
        linkNodeModules(
            path.join(repoRoot, "node_modules"),
            path.join(consumerDir, "node_modules"),
            new Set(["auth-framework"]),
        );

        // 2. Consumer workspace WITHOUT optional peer `mongoose`
        consumerNoMongooseDir = path.join(tmpRoot, "consumer-no-mongoose");
        const unpackedNoMongooseDir = path.join(consumerNoMongooseDir, "node_modules", "auth-framework");
        mkdirSync(unpackedNoMongooseDir, { recursive: true });
        execFileSync("tar", ["-xzf", tgzPath, "--strip-components=1", "-C", unpackedNoMongooseDir], {
            stdio: "pipe",
        });
        linkNodeModules(
            path.join(repoRoot, "node_modules"),
            path.join(consumerNoMongooseDir, "node_modules"),
            new Set(["auth-framework", "mongoose"]),
        );
    });

    afterAll(() => {
        if (tmpRoot && existsSync(tmpRoot)) {
            rmSync(tmpRoot, { recursive: true, force: true });
        }
    });

    it("has valid publishable package.json metadata, dependency boundaries, and all 8 subpath targets on disk", () => {
        const pkg = JSON.parse(readFileSync(path.join(repoRoot, "package.json"), "utf8")) as PackageJson;

        expect(pkg.private).not.toBe(true);
        expect(pkg.sideEffects).toBe(false);
        expect(pkg.main).toBe("./dist/cjs/index.js");
        expect(pkg.module).toBe("./dist/esm/index.js");
        expect(pkg.types).toBe("./dist/esm/index.d.ts");
        expect(pkg.files).toEqual(expect.arrayContaining(["dist", "README.md"]));

        // Runtime dependencies must be strictly jsonwebtoken and cookie-parser
        expect(Object.keys(pkg.dependencies ?? {}).sort()).toEqual(["cookie-parser", "jsonwebtoken"]);

        // Peer dependencies: express, zod, optional mongoose
        expect(pkg.peerDependencies).toMatchObject({
            express: "^5.0.0",
            zod: "^4.0.0",
            mongoose: "^9.0.0",
        });
        expect(pkg.peerDependenciesMeta?.mongoose?.optional).toBe(true);

        // All 8 subpath exports must exist and point to built files on disk
        expect(pkg.exports).toBeDefined();
        expect(Object.keys(pkg.exports ?? {}).sort()).toEqual([...EXPECTED_SUBPATHS].sort());

        for (const subpath of EXPECTED_SUBPATHS) {
            const entry = pkg.exports?.[subpath];
            expect(entry?.import?.types, `${subpath} import.types`).toBeTruthy();
            expect(entry?.import?.default, `${subpath} import.default`).toBeTruthy();
            expect(entry?.require?.types, `${subpath} require.types`).toBeTruthy();
            expect(entry?.require?.default, `${subpath} require.default`).toBeTruthy();

            for (const relPath of [
                entry!.import!.types!,
                entry!.import!.default!,
                entry!.require!.types!,
                entry!.require!.default!,
            ]) {
                expect(existsSync(path.join(repoRoot, relPath)), `Missing built file ${relPath}`).toBe(true);
            }
        }
    });

    it("packs only dist/, README.md, and package.json without leaking src/tests/examples/secrets", () => {
        const entries = execFileSync("tar", ["-tzf", tgzPath], { encoding: "utf8" }).trim().split("\n");

        expect(entries).toContain("package/package.json");
        expect(entries).toContain("package/README.md");
        expect(entries).toContain("package/dist/esm/package.json");
        expect(entries).toContain("package/dist/cjs/package.json");
        expect(entries).toContain("package/dist/esm/index.js");
        expect(entries).toContain("package/dist/cjs/index.js");
        expect(entries).toContain("package/dist/esm/password-reset/mongoose.js");
        expect(entries).toContain("package/dist/cjs/password-reset/mongoose.js");

        for (const forbiddenPrefix of [
            "package/src/",
            "package/tests/",
            "package/examples/",
            "package/seeds/",
            "package/.env",
        ]) {
            expect(entries.some((entry) => entry.startsWith(forbiddenPrefix))).toBe(false);
        }
    });

    it("imports all 8 subpaths and executes an in-memory auth + RBAC flow in a real Node ESM process", () => {
        const esmScript = `
      import assert from 'node:assert/strict';
      import * as rootPkg from 'auth-framework';
      import * as corePkg from 'auth-framework/core';
      import * as mongoosePkg from 'auth-framework/mongoose';
      import * as expressPkg from 'auth-framework/express';
      import * as resetPkg from 'auth-framework/password-reset';
      import * as resetMongoosePkg from 'auth-framework/password-reset/mongoose';
      import * as cliPkg from 'auth-framework/cli';
      import * as testingPkg from 'auth-framework/testing';

      assert.equal(typeof rootPkg.createAuthKit, 'function');
      assert.equal(typeof corePkg.RbacEngine, 'function');
      assert.equal(typeof mongoosePkg.createMongooseRepositories, 'function');
      assert.equal(typeof mongoosePkg.createMongoosePasswordResetTokenStore, 'function');
      assert.equal(typeof expressPkg.createAuthKit, 'function');
      assert.equal(typeof expressPkg.createErrorHandler, 'function');
      assert.equal(typeof resetPkg.PasswordResetService, 'function');
      assert.equal(typeof resetPkg.createPasswordResetRouter, 'function');
      assert.equal('createMongoosePasswordResetTokenStore' in resetPkg, false);
      assert.equal(typeof resetMongoosePkg.createMongoosePasswordResetTokenStore, 'function');
      assert.equal(typeof resetMongoosePkg.createPasswordResetTokenModel, 'function');
      assert.equal(typeof cliPkg.initPermissionSnapshot, 'function');
      assert.equal(typeof cliPkg.seedRoles, 'function');
      assert.equal(typeof testingPkg.InMemoryUserRepository, 'function');
      assert.equal(typeof testingPkg.createInMemoryRepositories, 'function');

      const repos = testingPkg.createInMemoryRepositories();
      await cliPkg.initPermissionSnapshot(
        { permissionSnapshots: repos.permissionSnapshots },
        corePkg.DEFAULT_AUTH_PERMISSIONS,
      );
      await cliPkg.seedRoles(
        { roles: repos.roles, permissionSnapshots: repos.permissionSnapshots },
        [
          {
            code: 'USER',
            name: 'User',
            description: 'Default standard user',
            permissionKeys: ['users:read'],
            isSystem: true,
          },
        ],
      );

      const authKit = rootPkg.createAuthKit({
        jwt: { accessSecret: 's'.repeat(32), accessExpiresIn: '15m' },
        refreshToken: { ttlDays: 7, transport: 'body' },
        repositories: repos,
      });

      const signup = await authKit.services.auth.signup({
        userId: 'esm.tester',
        password: 'Password1!',
      });
      const user = await repos.users.findById(signup.id);
      assert.ok(user);
      const role = await repos.roles.findActiveByCode('USER');
      assert.ok(role);
      const approved = await repos.users.approve(user.id, {
        approvedBy: 'system',
        approvedAt: new Date(),
        roleIds: [role.id],
      });
      assert.ok(approved);

      const login = await authKit.services.auth.login(
        { userId: 'esm.tester', password: 'Password1!' },
        { ip: '127.0.0.1', userAgent: 'esm-smoke' },
      );
      assert.equal(typeof login.accessToken, 'string');
      assert.equal(typeof login.refreshToken, 'string');

      const rbac = new corePkg.RbacEngine({
        roles: repos.roles,
        permissionSnapshots: repos.permissionSnapshots,
      });
      const ctx = await rbac.resolveUserAuthContext(approved);
      assert.equal(ctx.permissions.has('users:read'), true);
      assert.equal(ctx.permissions.has('roles:write'), false);

      console.log('ESM_SMOKE_OK');
    `;

        const output = execFileSync(process.execPath, ["--input-type=module", "-e", esmScript], {
            cwd: consumerDir,
            encoding: "utf8",
        });

        expect(output.trim()).toBe("ESM_SMOKE_OK");
    });

    it("requires all 8 subpaths and executes an in-memory auth + RBAC flow in a real Node CJS process", () => {
        const cjsScript = `
      const assert = require('node:assert/strict');
      const rootPkg = require('auth-framework');
      const corePkg = require('auth-framework/core');
      const mongoosePkg = require('auth-framework/mongoose');
      const expressPkg = require('auth-framework/express');
      const resetPkg = require('auth-framework/password-reset');
      const resetMongoosePkg = require('auth-framework/password-reset/mongoose');
      const cliPkg = require('auth-framework/cli');
      const testingPkg = require('auth-framework/testing');

      assert.equal(typeof rootPkg.createAuthKit, 'function');
      assert.equal(typeof corePkg.RbacEngine, 'function');
      assert.equal(typeof mongoosePkg.createMongooseRepositories, 'function');
      assert.equal(typeof mongoosePkg.createMongoosePasswordResetTokenStore, 'function');
      assert.equal(typeof expressPkg.createAuthKit, 'function');
      assert.equal(typeof expressPkg.createErrorHandler, 'function');
      assert.equal(typeof resetPkg.PasswordResetService, 'function');
      assert.equal(typeof resetPkg.createPasswordResetRouter, 'function');
      assert.equal('createMongoosePasswordResetTokenStore' in resetPkg, false);
      assert.equal(typeof resetMongoosePkg.createMongoosePasswordResetTokenStore, 'function');
      assert.equal(typeof resetMongoosePkg.createPasswordResetTokenModel, 'function');
      assert.equal(typeof cliPkg.initPermissionSnapshot, 'function');
      assert.equal(typeof cliPkg.seedRoles, 'function');
      assert.equal(typeof testingPkg.InMemoryUserRepository, 'function');
      assert.equal(typeof testingPkg.createInMemoryRepositories, 'function');

      (async () => {
        const repos = testingPkg.createInMemoryRepositories();
        await cliPkg.initPermissionSnapshot(
          { permissionSnapshots: repos.permissionSnapshots },
          corePkg.DEFAULT_AUTH_PERMISSIONS,
        );
        await cliPkg.seedRoles(
          { roles: repos.roles, permissionSnapshots: repos.permissionSnapshots },
          [
            {
              code: 'USER',
              name: 'User',
              description: 'Default standard user',
              permissionKeys: ['users:read'],
              isSystem: true,
            },
          ],
        );

        const authKit = rootPkg.createAuthKit({
          jwt: { accessSecret: 's'.repeat(32), accessExpiresIn: '15m' },
          refreshToken: { ttlDays: 7, transport: 'body' },
          repositories: repos,
        });

        const signup = await authKit.services.auth.signup({
          userId: 'cjs.tester',
          password: 'Password1!',
        });
        const user = await repos.users.findById(signup.id);
        assert.ok(user);
        const role = await repos.roles.findActiveByCode('USER');
        assert.ok(role);
        const approved = await repos.users.approve(user.id, {
          approvedBy: 'system',
          approvedAt: new Date(),
          roleIds: [role.id],
        });
        assert.ok(approved);

        const login = await authKit.services.auth.login(
          { userId: 'cjs.tester', password: 'Password1!' },
          { ip: '127.0.0.1', userAgent: 'cjs-smoke' },
        );
        assert.equal(typeof login.accessToken, 'string');
        assert.equal(typeof login.refreshToken, 'string');

        const rbac = new corePkg.RbacEngine({
          roles: repos.roles,
          permissionSnapshots: repos.permissionSnapshots,
        });
        const ctx = await rbac.resolveUserAuthContext(approved);
        assert.equal(ctx.permissions.has('users:read'), true);
        assert.equal(ctx.permissions.has('roles:write'), false);

        console.log('CJS_SMOKE_OK');
      })().catch((err) => {
        console.error(err);
        process.exit(1);
      });
    `;

        const output = execFileSync(process.execPath, ["-e", cjsScript], {
            cwd: consumerDir,
            encoding: "utf8",
        });

        expect(output.trim()).toBe("CJS_SMOKE_OK");
    });

    it("loads all non-mongoose subpaths (including ./password-reset) without optional mongoose installed", () => {
        const esmNoMongoose = `
      import assert from 'node:assert/strict';
      import * as rootPkg from 'auth-framework';
      import * as corePkg from 'auth-framework/core';
      import * as expressPkg from 'auth-framework/express';
      import * as resetPkg from 'auth-framework/password-reset';
      import * as cliPkg from 'auth-framework/cli';
      import * as testingPkg from 'auth-framework/testing';

      assert.equal(typeof rootPkg.createAuthKit, 'function');
      assert.equal(typeof corePkg.RbacEngine, 'function');
      assert.equal(typeof expressPkg.createAuthKit, 'function');
      assert.equal(typeof resetPkg.PasswordResetService, 'function');
      assert.equal(typeof cliPkg.initPermissionSnapshot, 'function');
      assert.equal(typeof testingPkg.InMemoryUserRepository, 'function');
      console.log('ESM_NO_MONGOOSE_OK');
    `;

        const cjsNoMongoose = `
      const assert = require('node:assert/strict');
      const rootPkg = require('auth-framework');
      const corePkg = require('auth-framework/core');
      const expressPkg = require('auth-framework/express');
      const resetPkg = require('auth-framework/password-reset');
      const cliPkg = require('auth-framework/cli');
      const testingPkg = require('auth-framework/testing');

      assert.equal(typeof rootPkg.createAuthKit, 'function');
      assert.equal(typeof corePkg.RbacEngine, 'function');
      assert.equal(typeof expressPkg.createAuthKit, 'function');
      assert.equal(typeof resetPkg.PasswordResetService, 'function');
      assert.equal(typeof cliPkg.initPermissionSnapshot, 'function');
      assert.equal(typeof testingPkg.InMemoryUserRepository, 'function');
      console.log('CJS_NO_MONGOOSE_OK');
    `;

        const esmOut = execFileSync(process.execPath, ["--input-type=module", "-e", esmNoMongoose], {
            cwd: consumerNoMongooseDir,
            encoding: "utf8",
        });
        const cjsOut = execFileSync(process.execPath, ["-e", cjsNoMongoose], {
            cwd: consumerNoMongooseDir,
            encoding: "utf8",
        });

        expect(esmOut.trim()).toBe("ESM_NO_MONGOOSE_OK");
        expect(cjsOut.trim()).toBe("CJS_NO_MONGOOSE_OK");
    });

    it("resolves .d.ts declarations cleanly under both ESM (NodeNext) and CJS (CommonJS) TypeScript consumers", () => {
        const sampleConsumerSource = `
import { createAuthKit, type CoreUser } from 'auth-framework';
import { RbacEngine, type DefaultAuthPermissionKey } from 'auth-framework/core';
import { createMongooseRepositories } from 'auth-framework/mongoose';
import { createErrorHandler } from 'auth-framework/express';
import { PasswordResetService, createPasswordResetRouter } from 'auth-framework/password-reset';
import { createMongoosePasswordResetTokenStore } from 'auth-framework/password-reset/mongoose';
import { initPermissionSnapshot } from 'auth-framework/cli';
import { createInMemoryRepositories, InMemoryUserRepository } from 'auth-framework/testing';

interface HostUser extends CoreUser {
  department: string;
}

type HostPermission = DefaultAuthPermissionKey | 'reports:export';

const repos = createInMemoryRepositories<HostUser>();
const kit = createAuthKit<HostUser, HostPermission>({
  jwt: { accessSecret: 'x'.repeat(32), accessExpiresIn: '15m' },
  refreshToken: { ttlDays: 7, transport: 'body' },
  repositories: repos,
});

const rbac = new RbacEngine<HostUser, HostPermission>({
  roles: repos.roles,
  permissionSnapshots: repos.permissionSnapshots,
});

export const verifyTypes = {
  kit,
  rbac,
  createMongooseRepositories,
  createErrorHandler,
  PasswordResetService,
  createPasswordResetRouter,
  createMongoosePasswordResetTokenStore,
  initPermissionSnapshot,
  InMemoryUserRepository,
};
`;

        // 1. ESM TypeScript consumer (module: NodeNext, package.json type: module)
        const esmTsDir = path.join(consumerDir, "ts-esm-check");
        mkdirSync(esmTsDir, { recursive: true });
        writeFileSync(
            path.join(esmTsDir, "package.json"),
            JSON.stringify({ name: "esm-consumer", type: "module" }, null, 2),
            "utf8",
        );
        writeFileSync(
            path.join(esmTsDir, "tsconfig.json"),
            JSON.stringify(
                {
                    compilerOptions: {
                        target: "ES2023",
                        module: "NodeNext",
                        moduleResolution: "NodeNext",
                        strict: true,
                        noEmit: true,
                        skipLibCheck: true,
                    },
                    include: ["index.ts"],
                },
                null,
                2,
            ),
            "utf8",
        );
        writeFileSync(path.join(esmTsDir, "index.ts"), sampleConsumerSource, "utf8");

        expect(() =>
            execFileSync(process.execPath, [tscBin, "-p", path.join(esmTsDir, "tsconfig.json")], {
                cwd: esmTsDir,
                stdio: "pipe",
            }),
        ).not.toThrow();

        // 2. CJS TypeScript consumer (package.json type: commonjs + module: NodeNext -> resolves "require" condition)
        const cjsNodeNextDir = path.join(consumerDir, "ts-cjs-nodenext-check");
        mkdirSync(cjsNodeNextDir, { recursive: true });
        writeFileSync(
            path.join(cjsNodeNextDir, "package.json"),
            JSON.stringify({ name: "cjs-nodenext-consumer", type: "commonjs" }, null, 2),
            "utf8",
        );
        writeFileSync(
            path.join(cjsNodeNextDir, "tsconfig.json"),
            JSON.stringify(
                {
                    compilerOptions: {
                        target: "ES2023",
                        module: "NodeNext",
                        moduleResolution: "NodeNext",
                        strict: true,
                        esModuleInterop: true,
                        noEmit: true,
                        skipLibCheck: true,
                    },
                    include: ["index.ts"],
                },
                null,
                2,
            ),
            "utf8",
        );
        writeFileSync(path.join(cjsNodeNextDir, "index.ts"), sampleConsumerSource, "utf8");

        expect(() =>
            execFileSync(process.execPath, [tscBin, "-p", path.join(cjsNodeNextDir, "tsconfig.json")], {
                cwd: cjsNodeNextDir,
                stdio: "pipe",
            }),
        ).not.toThrow();

        // 3. CJS TypeScript consumer (explicit module: CommonJS + moduleResolution: Bundler)
        const cjsTsDir = path.join(consumerDir, "ts-cjs-check");
        mkdirSync(cjsTsDir, { recursive: true });
        writeFileSync(
            path.join(cjsTsDir, "package.json"),
            JSON.stringify({ name: "cjs-consumer", type: "commonjs" }, null, 2),
            "utf8",
        );
        writeFileSync(
            path.join(cjsTsDir, "tsconfig.json"),
            JSON.stringify(
                {
                    compilerOptions: {
                        target: "ES2023",
                        module: "CommonJS",
                        moduleResolution: "Bundler",
                        strict: true,
                        esModuleInterop: true,
                        noEmit: true,
                        skipLibCheck: true,
                    },
                    include: ["index.ts"],
                },
                null,
                2,
            ),
            "utf8",
        );
        writeFileSync(path.join(cjsTsDir, "index.ts"), sampleConsumerSource, "utf8");

        expect(() =>
            execFileSync(process.execPath, [tscBin, "-p", path.join(cjsTsDir, "tsconfig.json")], {
                cwd: cjsTsDir,
                stdio: "pipe",
            }),
        ).not.toThrow();
    });
});
