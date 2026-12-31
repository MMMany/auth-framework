import { existsSync } from "node:fs";
import { mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import prettier, { type Options as PrettierOptions } from "prettier";
import { ErrorCode } from "../src/core/errors/app-error.js";
import { DEFAULT_AUTH_PERMISSIONS, DEFAULT_AUTH_ROUTE_PERMISSIONS } from "../src/core/rbac/default-permissions.js";
import { renderSnippetBlock, VALID_SNIPPET_TABS, type SnippetTab } from "./snippet-transforms.js";

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DOCS_DIR = path.join(ROOT_DIR, "docs");
const GUIDE_DIR = path.join(DOCS_DIR, "guide");
const REFERENCE_DIR = path.join(DOCS_DIR, "reference");

const SUBPATH_DESCRIPTIONS: Readonly<Record<string, { mongooseRequired: string; role: string }>> = {
    ".": {
        mongooseRequired: "아니오",
        role: "`createQuickstartAuthKit`, `createAuthKit`, `createInMemoryRbacCache`, `createInMemoryLoginAttemptLimiter`, `AppError`, `ErrorCode` 등 핵심 편의 진입점",
    },
    "./core": {
        mongooseRequired: "아니오",
        role: "프레임워크·DB 비종속 도메인 서비스, 포트 5종, `RbacEngine`, 멀티키/비대칭 JWT, `InMemoryRbacCacheAdapter`, `InMemoryLoginAttemptLimiter`, `AuthAuditEvent`, 순수 Zod 스키마",
    },
    "./mongoose": {
        mongooseRequired: "예",
        role: "`Connection`·컬렉션 DI 기반 순수 `CoreUser` 스키마·선언적 `MongooseUserExtension`(`createMongooseUserRepository`), `createMongooseErrorMapper`, 모델·토큰 스토어",
    },
    "./express": {
        mongooseRequired: "아니오",
        role: "`createQuickstartAuthKit`, `createAuthKit`, 통합 `createRouter()`, 분리된 라우터 6종, `WeakMap` 컨텍스트, 미들웨어, 직렬화기·확장형 `createErrorHandler`",
    },
    "./password-reset": {
        mongooseRequired: "아니오",
        role: "선택형 `PasswordResetService`, `createPasswordResetRouter`(`ResponseSerializer`·쿠키 자동 정리 통합), 메일 어댑터(`Console`/`HttpApi`)",
    },
    "./password-reset/mongoose": {
        mongooseRequired: "예",
        role: "Optional `mongoose` 격리 전용 `createMongoosePasswordResetTokenStore` / 모델 팩토리",
    },
    "./cli": {
        mongooseRequired: "아니오",
        role: "호스트 운영 스크립트용 `bootstrapAuth`, `runAuthCli`, `initPermissionSnapshot`, `appendPermissionSnapshot`, `seedRoles`, `seedUsers`",
    },
    "./testing": {
        mongooseRequired: "아니오",
        role: "DB 없는 단위·통합 테스트용 In-memory 저장소 5종, `MockMailProvider`, 테스트 토큰 픽스처",
    },
};

const CAT_GENERAL_HTTP = "General & HTTP";
const CAT_AUTH_SESSION = "Auth & Session";
const CAT_PASSWORD_MAIL = "Password & Mail";

const ERROR_CODE_METADATA: Readonly<Record<ErrorCode, { category: string; status: string; description: string }>> = {
    VALIDATION_ERROR: {
        category: CAT_GENERAL_HTTP,
        status: "400 / 413",
        description: "요청 본문·쿼리·파라미터 Zod 검증 실패 또는 페이로드 크기 초과",
    },
    INVALID_ID: {
        category: CAT_GENERAL_HTTP,
        status: "400",
        description: "잘못된 식별자 형식(예: 유효하지 않은 ObjectId)",
    },
    NOT_FOUND: { category: CAT_GENERAL_HTTP, status: "404", description: "요청한 라우트 또는 리소스를 찾을 수 없음" },
    CONFLICT: { category: CAT_GENERAL_HTTP, status: "409", description: "중복 키 또는 리소스 상태 충돌" },
    INTERNAL_SERVER_ERROR: {
        category: CAT_GENERAL_HTTP,
        status: "500",
        description: "예기치 않은 서버 내부 오류 또는 필수 설정 누락",
    },
    FEATURE_DISABLED: {
        category: CAT_GENERAL_HTTP,
        status: "403",
        description: "비활성화된 선택 기능(예: 이메일 비밀번호 초기화) 호출",
    },
    NOT_IMPLEMENTED: {
        category: CAT_GENERAL_HTTP,
        status: "501",
        description: "선택적 Repository 메소드(예: `list`, `updateProfile`) 미구현",
    },
    AUTH_UNAUTHORIZED: {
        category: CAT_AUTH_SESSION,
        status: "401 / 429",
        description: "인증 헤더·컨텍스트 누락 또는 로그인 시도 횟수 제한 초과",
    },
    AUTH_INVALID_CREDENTIALS: {
        category: CAT_AUTH_SESSION,
        status: "401",
        description: "아이디 또는 비밀번호 불일치(타이밍 균일화 적용)",
    },
    AUTH_ACCOUNT_NOT_ACTIVE: {
        category: CAT_AUTH_SESSION,
        status: "403",
        description: "`PENDING` 또는 `REJECTED` 등 비활성 상태 계정의 로그인 시도",
    },
    AUTH_TOKEN_MISSING: {
        category: CAT_AUTH_SESSION,
        status: "401",
        description: "Refresh Token 누락(쿠키 모드에서는 기존 쿠키를 삭제하지 않음)",
    },
    AUTH_TOKEN_INVALID: {
        category: CAT_AUTH_SESSION,
        status: "401",
        description: "서명·알고리즘·`kid`·`iss`/`aud`·주체가 유효하지 않은 Access/Refresh 토큰",
    },
    AUTH_TOKEN_EXPIRED: { category: CAT_AUTH_SESSION, status: "401", description: "만료된 Access/Refresh 토큰" },
    AUTH_TOKEN_REVOKED: {
        category: CAT_AUTH_SESSION,
        status: "401",
        description: "`tokenVersion` 불일치로 즉시 무효화된 Access 토큰",
    },
    AUTH_TOKEN_REUSE_DETECTED: {
        category: CAT_AUTH_SESSION,
        status: "401",
        description: "폐기·회전된 Refresh 토큰 재사용 또는 동시 회전 경합 감지(동일 `familyId` 전체 폐기)",
    },
    AUTH_USER_INACTIVE: {
        category: CAT_AUTH_SESSION,
        status: "401",
        description: "삭제되었거나 비활성화된 사용자의 토큰 사용",
    },
    AUTH_FORBIDDEN: { category: CAT_AUTH_SESSION, status: "403", description: "인증은 되었으나 요구 단위 권한 부족" },
    PASSWORD_RESET_TOKEN_INVALID: {
        category: CAT_PASSWORD_MAIL,
        status: "400",
        description: "유효하지 않거나 만료·기사용된 비밀번호 초기화 토큰",
    },
    MAIL_DELIVERY_FAILED: {
        category: CAT_PASSWORD_MAIL,
        status: "502",
        description: "외부 Mail HTTP API 호출 실패 또는 타임아웃",
    },
    USER_NOT_FOUND: { category: "Users", status: "404", description: "대상 사용자를 찾을 수 없음" },
    USER_ALREADY_EXISTS: {
        category: "Users",
        status: "409",
        description: "이미 사용 중이거나 Soft Delete로 영구 점유된 `userId`",
    },
    USER_INVALID_STATUS_TRANSITION: {
        category: "Users",
        status: "409",
        description: "허용되지 않는 사용자 상태 전이 또는 동시 승인/거절 경합(예: 이미 `ACTIVE`인 계정 재승인)",
    },
    USER_SELF_ACTION_FORBIDDEN: {
        category: "Users",
        status: "400",
        description: "관리자의 본인 계정 Soft Delete 차단",
    },
    USER_SELF_ROLE_LOCKOUT: {
        category: "Users",
        status: "400",
        description: "관리자의 본인 `SUPER_ADMIN` 역할 회수 차단",
    },
    ROLE_NOT_FOUND: { category: "Roles", status: "404", description: "대상 역할을 찾을 수 없음" },
    ROLE_SYSTEM_PROTECTED: {
        category: "Roles",
        status: "403",
        description: "`isSystem: true` 시스템 역할 삭제 차단(`?force=true` 포함)",
    },
    ROLE_IN_USE: {
        category: "Roles",
        status: "409",
        description: "활성 사용자에게 할당된 역할 삭제 차단(`?force=true` 미지정)",
    },
    PERMISSION_SNAPSHOT_NOT_FOUND: {
        category: "Permissions",
        status: "404",
        description: "DB에 초기화된 권한 스냅샷이 존재하지 않음",
    },
    PERMISSION_INVALID_KEYS: {
        category: "Permissions",
        status: "400",
        description: "최신 DB 권한 스냅샷에 존재하지 않는 권한 키 포함",
    },
};

interface PackageJsonExportTarget {
    types: string;
    default: string;
}

interface PackageJsonShape {
    name: string;
    version: string;
    engines?: Record<string, string>;
    sideEffects?: boolean;
    dependencies?: Record<string, string>;
    peerDependencies?: Record<string, string>;
    peerDependenciesMeta?: Record<string, { optional?: boolean }>;
    exports?: Record<string, { import: PackageJsonExportTarget; require: PackageJsonExportTarget }>;
}

const SNIPPET_OPEN_PREFIX = "<!-- snippet:";
const SNIPPET_OPEN_SUFFIX = "-->";
const SNIPPET_CLOSE_MARKER = "<!-- /snippet -->";

interface ParsedSnippetMarker {
    relPath: string;
    regionName?: string;
    tabs?: SnippetTab[];
}

function parseTabsOption(token: string): SnippetTab[] {
    const rawList = token
        .slice("tabs=".length)
        .split(",")
        .map((part) => part.trim())
        .filter(Boolean);
    const tabs: SnippetTab[] = [];
    for (const entry of rawList) {
        if (!VALID_SNIPPET_TABS.includes(entry as SnippetTab)) {
            throw new Error(`Unsupported snippet tab "${entry}". Allowed tabs: ${VALID_SNIPPET_TABS.join(", ")}`);
        }
        tabs.push(entry as SnippetTab);
    }
    return tabs;
}

function parseSnippetOpenMarker(trimmedLine: string): ParsedSnippetMarker | null {
    if (!trimmedLine.startsWith(SNIPPET_OPEN_PREFIX) || !trimmedLine.endsWith(SNIPPET_OPEN_SUFFIX)) {
        return null;
    }
    const body = trimmedLine.slice(SNIPPET_OPEN_PREFIX.length, -SNIPPET_OPEN_SUFFIX.length).trim();
    if (body.length === 0) {
        return null;
    }

    const [targetSpec, ...optionTokens] = body.split(/\s+/);
    let tabs: SnippetTab[] | undefined;
    for (const token of optionTokens) {
        if (token.startsWith("tabs=")) {
            tabs = parseTabsOption(token);
        }
    }

    const hashIdx = targetSpec.indexOf("#");
    if (hashIdx === -1) {
        return { relPath: targetSpec, tabs };
    }
    return {
        relPath: targetSpec.slice(0, hashIdx),
        regionName: targetSpec.slice(hashIdx + 1) || undefined,
        tabs,
    };
}

function extractRegion(source: string, regionName?: string): string {
    const lines = source.replaceAll("\r\n", "\n").split("\n");
    if (!regionName) {
        return lines.join("\n").trim();
    }

    const startMarker = `// #region ${regionName}`;
    const endMarker = `// #endregion ${regionName}`;
    const startIdx = lines.findIndex((line) => line.trim() === startMarker);
    if (startIdx === -1) {
        throw new Error(`Region "#region ${regionName}" not found`);
    }
    const endIdx = lines.findIndex((line, idx) => idx > startIdx && line.trim() === endMarker);
    if (endIdx === -1) {
        throw new Error(`Region "#endregion ${regionName}" not found`);
    }

    const regionLines = lines.slice(startIdx + 1, endIdx);
    const nonEmptyIndents = regionLines
        .filter((line) => line.trim().length > 0)
        .map((line) => line.length - line.trimStart().length);
    const minIndent = nonEmptyIndents.length > 0 ? Math.min(...nonEmptyIndents) : 0;

    return regionLines
        .map((line) => (line.length >= minIndent ? line.slice(minIndent) : line))
        .join("\n")
        .trim();
}

function getFenceLang(filePath: string): string {
    const ext = path.extname(filePath).toLowerCase();
    if (ext === ".ts" || ext === ".mts" || ext === ".cts") {
        return "ts";
    }
    if (ext === ".js" || ext === ".mjs" || ext === ".cjs") {
        return "js";
    }
    if (ext === ".json") {
        return "json";
    }
    return "";
}

async function listMarkdownFiles(dir: string): Promise<string[]> {
    if (!existsSync(dir)) {
        return [];
    }
    const entries = await readdir(dir, { withFileTypes: true });
    const files: string[] = [];
    for (const entry of entries) {
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
            files.push(...(await listMarkdownFiles(fullPath)));
        } else if (entry.isFile() && entry.name.endsWith(".md")) {
            files.push(fullPath);
        }
    }
    return files;
}

async function rewriteMarkdownSnippets(
    original: string,
    prettierOptions: PrettierOptions,
): Promise<{ updated: string; syncedCount: number }> {
    const normalized = original.replaceAll("\r\n", "\n");
    const lines = normalized.split("\n");
    const output: string[] = [];
    let syncedCount = 0;

    let i = 0;
    while (i < lines.length) {
        const line = lines[i];
        const parsed = parseSnippetOpenMarker(line.trim());
        if (!parsed) {
            output.push(line);
            i += 1;
            continue;
        }

        const closeIdx = lines.findIndex((candidate, idx) => idx > i && candidate.trim() === SNIPPET_CLOSE_MARKER);
        if (closeIdx === -1) {
            throw new Error(`Unclosed snippet marker at line ${i + 1}: ${line.trim()}`);
        }

        const snippetAbsPath = path.resolve(ROOT_DIR, parsed.relPath);
        const snippetSource = await readFile(snippetAbsPath, "utf8");
        const extracted = extractRegion(snippetSource, parsed.regionName);
        const lang = getFenceLang(snippetAbsPath);
        const label = parsed.regionName ? `${parsed.relPath}#${parsed.regionName}` : parsed.relPath;
        const renderedLines = await renderSnippetBlock({
            rawCode: extracted,
            fenceLang: lang,
            tabs: parsed.tabs,
            prettierOptions,
            label,
        });

        output.push(line, ...renderedLines, lines[closeIdx]);
        syncedCount += 1;
        i = closeIdx + 1;
    }

    return { updated: output.join("\n"), syncedCount };
}

async function processSnippets(mode: "sync" | "check"): Promise<void> {
    const prettierOptions = (await prettier.resolveConfig(path.join(ROOT_DIR, "docs/snippets/snippet.ts"))) ?? {};
    const targets = [path.join(DOCS_DIR, "index.md"), ...(await listMarkdownFiles(GUIDE_DIR))].filter((filePath) =>
        existsSync(filePath),
    );

    const driftedFiles: string[] = [];
    let totalSynced = 0;

    for (const mdPath of targets) {
        const original = await readFile(mdPath, "utf8");
        const { updated, syncedCount } = await rewriteMarkdownSnippets(original, prettierOptions);
        if (syncedCount === 0) {
            continue;
        }
        totalSynced += syncedCount;

        if (updated !== original) {
            const relMdPath = path.relative(ROOT_DIR, mdPath);
            if (mode === "check") {
                driftedFiles.push(relMdPath);
            } else {
                await writeFile(mdPath, updated, "utf8");
            }
        }
    }

    if (mode === "check" && driftedFiles.length > 0) {
        throw new Error(
            `Markdown snippet drift detected in:\n- ${driftedFiles.join("\n- ")}\nRun "npm run docs:sync" to synchronize docs/guide/*.md with docs/snippets/*.ts.`,
        );
    }

    console.log(
        mode === "sync"
            ? `Synchronized ${totalSynced} snippet block(s) across docs/.`
            : `Verified ${totalSynced} snippet block(s) are up to date.`,
    );
}

async function generateSubpathsDoc(): Promise<void> {
    const rawPkg = await readFile(path.join(ROOT_DIR, "package.json"), "utf8");
    const pkg = JSON.parse(rawPkg) as PackageJsonShape;
    const exportsEntries = Object.entries(pkg.exports ?? {});

    const subpathRows = exportsEntries.map(([subpath, target]) => {
        const meta = SUBPATH_DESCRIPTIONS[subpath] ?? { mongooseRequired: "-", role: "-" };
        const importSpec = subpath === "." ? pkg.name : `${pkg.name}/${subpath.slice(2)}`;
        return `| \`${importSpec}\` | ${meta.mongooseRequired} | \`${target.import.default}\` / \`${target.require.default}\` | ${meta.role} |`;
    });

    const depRows = Object.entries(pkg.dependencies ?? {}).map(
        ([name, range]) => `| \`${name}\` | \`${range}\` | 런타임 필수 |`,
    );
    const peerRows = Object.entries(pkg.peerDependencies ?? {}).map(([name, range]) => {
        const isOptional = pkg.peerDependenciesMeta?.[name]?.optional === true;
        return `| \`${name}\` | \`${range}\` | ${isOptional ? "선택 (Optional Peer)" : "필수 (Peer)"} |`;
    });

    const content = [
        "<!-- This file is auto-generated by scripts/docs-generate.ts from package.json. Do not edit manually. -->",
        "",
        "# Subpath Exports & 의존성 명세",
        "",
        `이 문서는 \`package.json\`(\`${pkg.name}@${pkg.version}\`)에서 자동 생성됩니다.`,
        "",
        `- **Node.js 요구 버전**: \`${pkg.engines?.node ?? ">=24.0.0"}\``,
        `- **모듈 포맷**: Dual ESM (\`import\`) + CommonJS (\`require\`) + TypeScript 선언 (\`.d.ts\`)`,
        `- **Tree-shaking**: \`"sideEffects": ${String(pkg.sideEffects ?? false)}\``,
        "",
        `## 공개 Subpath Exports (${exportsEntries.length}개)`,
        "",
        "| Import 경로 | `mongoose` 필요 | ESM / CJS 산출물 | 역할 |",
        "| --- | :---: | --- | --- |",
        ...subpathRows,
        "",
        "## 의존성 경계",
        "",
        "| 패키지 | 버전 범위 | 구분 |",
        "| --- | --- | --- |",
        ...depRows,
        ...peerRows,
        "",
        "> `winston`, `helmet`, `dotenv`, `swagger-ui-express`, `@asteasolutions/zod-to-openapi`는 라이브러리 의존성에 포함되지 않으며 호스트 앱 책임입니다.",
        "",
    ].join("\n");

    await writeFile(path.join(REFERENCE_DIR, "subpaths.md"), content, "utf8");
}

async function generateErrorCodesDoc(): Promise<void> {
    const codes = Object.values(ErrorCode);
    const rows = codes.map((code) => {
        const meta = ERROR_CODE_METADATA[code];
        return `| \`${code}\` | ${meta.category} | \`${meta.status}\` | ${meta.description} |`;
    });

    const content = [
        "<!-- This file is auto-generated by scripts/docs-generate.ts from src/core/errors/app-error.ts. Do not edit manually. -->",
        "",
        "# ErrorCode 레퍼런스",
        "",
        `이 문서는 \`src/core/errors/app-error.ts\`의 \`ErrorCode\`(${codes.length}종)에서 자동 생성됩니다.`,
        "",
        "모든 도메인 서비스와 Express 미들웨어는 `AppError(statusCode, code, message, details?)`를 던지거나 `next(err)`로 전파합니다.",
        "",
        "| 코드 (`ErrorCode`) | 분류 | HTTP 상태 | 설명 |",
        "| --- | --- | :---: | --- |",
        ...rows,
        "",
    ].join("\n");

    await writeFile(path.join(REFERENCE_DIR, "error-codes.md"), content, "utf8");
}

async function generateDefaultPermissionsDoc(): Promise<void> {
    const permRows = DEFAULT_AUTH_PERMISSIONS.map(
        (item) =>
            `| \`${item.key}\` | \`${item.resource}\` | \`${item.action}\` | \`${item.category}\` | ${item.description} |`,
    );
    const routeRows = Object.entries(DEFAULT_AUTH_ROUTE_PERMISSIONS).map(
        ([slot, key]) => `| \`${slot}\` | \`${key}\` |`,
    );

    const content = [
        "<!-- This file is auto-generated by scripts/docs-generate.ts from src/core/rbac/default-permissions.ts. Do not edit manually. -->",
        "",
        "# 기본 Auth 단위 권한 레퍼런스",
        "",
        `이 문서는 \`src/core/rbac/default-permissions.ts\`의 \`DEFAULT_AUTH_PERMISSIONS\`(${DEFAULT_AUTH_PERMISSIONS.length}개)와 \`DEFAULT_AUTH_ROUTE_PERMISSIONS\`에서 자동 생성됩니다.`,
        "",
        "> 라이브러리는 RBAC 엔진과 기본 Auth 관리 권한 정의만 제공합니다. 서비스 고유의 전체 권한 셋과 역할 프리셋은 호스트 앱이 단독 소유하며 `auth-framework/cli`의 `initPermissionSnapshot` / `appendPermissionSnapshot`으로 DB에 반영합니다.",
        "",
        "## `DEFAULT_AUTH_PERMISSIONS`",
        "",
        "| 권한 키 (`key`) | 리소스 (`resource`) | 액션 (`action`) | 카테고리 (`category`) | 설명 |",
        "| --- | --- | --- | --- | --- |",
        ...permRows,
        "",
        "## 라우터 기본 권한 슬롯 매핑 (`DEFAULT_AUTH_ROUTE_PERMISSIONS`)",
        "",
        "`createAuthKit({ policy: { routePermissions: { ... } } })` 옵션으로 각 라우트 슬롯이 요구하는 권한 키를 호스트 고유 권한 키로 오버라이드할 수 있습니다.",
        "",
        "| 설정 키 (`AuthRoutePermissionMap`) | 기본 권한 키 |",
        "| --- | --- |",
        ...routeRows,
        "",
    ].join("\n");

    await writeFile(path.join(REFERENCE_DIR, "default-permissions.md"), content, "utf8");
}

async function main(): Promise<void> {
    const args = new Set(process.argv.slice(2));

    if (args.has("--sync-snippets")) {
        await processSnippets("sync");
        return;
    }

    if (args.has("--check-snippets")) {
        await processSnippets("check");
        return;
    }

    await processSnippets("check");
    await mkdir(REFERENCE_DIR, { recursive: true });
    await Promise.all([generateSubpathsDoc(), generateErrorCodesDoc(), generateDefaultPermissionsDoc()]);
    console.log("Generated docs/reference/{subpaths,error-codes,default-permissions}.md");
}

await main();
