import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, "..");
const srcDir = path.join(rootDir, "src");
const distDir = path.join(rootDir, "dist");
const esmDir = path.join(distDir, "esm");
const cjsDir = path.join(distDir, "cjs");
const tsconfigPath = path.join(rootDir, "tsconfig.json");
const tscBin = path.join(rootDir, "node_modules", "typescript", "bin", "tsc");

const EXPECTED_SUBPATH_FILES = [
    "index",
    "core/index",
    "mongoose/index",
    "express/index",
    "password-reset/index",
    "password-reset/mongoose",
    "cli/index",
    "testing/index",
];

function collectFiles(dir, predicate) {
    const results = [];
    const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
            results.push(...collectFiles(fullPath, predicate));
        } else if (entry.isFile() && predicate(fullPath)) {
            results.push(fullPath);
        }
    }

    return results;
}

async function main() {
    // 1. Clean dist/
    rmSync(distDir, { recursive: true, force: true });

    // 2. Emit ESM JS + .d.ts + .d.ts.map + .js.map into dist/esm/
    execFileSync(process.execPath, [tscBin, "-p", tsconfigPath], {
        cwd: rootDir,
        stdio: "inherit",
    });

    // 3. Mark dist/esm/ as ESM
    writeFileSync(path.join(esmDir, "package.json"), '{"type":"module"}\n', "utf8");

    // 4. Transpile all src/**/*.ts to CJS in dist/cjs/ via esbuild
    const entryPoints = collectFiles(srcDir, (filePath) => filePath.endsWith(".ts") && !filePath.endsWith(".d.ts"));

    await esbuild.build({
        entryPoints,
        outdir: cjsDir,
        outbase: srcDir,
        bundle: false,
        format: "cjs",
        platform: "node",
        target: "node24",
        sourcemap: true,
    });

    // 5. Copy all .d.ts and .d.ts.map files from dist/esm/ to dist/cjs/
    const declarationFiles = collectFiles(
        esmDir,
        (filePath) => filePath.endsWith(".d.ts") || filePath.endsWith(".d.ts.map"),
    );

    for (const sourceFile of declarationFiles) {
        const relativePath = path.relative(esmDir, sourceFile);
        const targetFile = path.join(cjsDir, relativePath);
        mkdirSync(path.dirname(targetFile), { recursive: true });
        copyFileSync(sourceFile, targetFile);
    }

    // 6. Mark dist/cjs/ as CommonJS
    writeFileSync(path.join(cjsDir, "package.json"), '{"type":"commonjs"}\n', "utf8");

    // 7. Verify all subpath entrypoints exist in both dist/esm and dist/cjs
    for (const subpath of EXPECTED_SUBPATH_FILES) {
        for (const formatDir of [esmDir, cjsDir]) {
            for (const ext of [".js", ".d.ts"]) {
                const expected = path.join(formatDir, `${subpath}${ext}`);
                if (!existsSync(expected)) {
                    throw new Error(`Expected build artifact missing: ${path.relative(rootDir, expected)}`);
                }
            }
        }
    }

    process.stdout.write(
        `Built dual ESM/CJS artifacts (${entryPoints.length} modules, ${EXPECTED_SUBPATH_FILES.length} subpath entrypoints) into dist/{esm,cjs}\n`,
    );
}

await main();
