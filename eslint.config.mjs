import js from "@eslint/js";
import eslintConfigPrettier from "eslint-config-prettier";
import security from "eslint-plugin-security";
import sonarjs from "eslint-plugin-sonarjs";
import globals from "globals";
import tseslint from "typescript-eslint";

const LIBRARY_FORBIDDEN_IMPORTS = [
    {
        name: "dotenv",
        message: "Library src/ must not read dotenv/process.env directly; accept explicit Config via DI.",
    },
    {
        name: "winston",
        message: "Library src/ must depend only on AuthLogger interface, not winston.",
    },
    {
        name: "helmet",
        message: "HTTP security headers (helmet) are the host application's responsibility.",
    },
    {
        name: "swagger-ui-express",
        message: "Swagger UI belongs in host applications (examples/reference-app), not library src/.",
    },
    {
        name: "@asteasolutions/zod-to-openapi",
        message: "OpenAPI registration belongs in host applications; keep library Zod schemas side-effect free.",
    },
];

const NON_MONGOOSE_FORBIDDEN_IMPORTS = [
    ...LIBRARY_FORBIDDEN_IMPORTS,
    {
        name: "mongoose",
        message: "Isolate mongoose strictly to src/mongoose/** and src/password-reset/mongoose.ts.",
    },
];

export default tseslint.config(
    {
        ignores: [
            "dist/**",
            "dist-reference-app/**",
            "coverage/**",
            "node_modules/**",
            "docs/api/**",
            "docs/reference/**",
            "docs/.vitepress/dist/**",
            "docs/.vitepress/cache/**",
        ],
    },

    // Layer 1: Base JS & syntax-only TypeScript recommended (type checking delegated to `npm run typecheck`)
    js.configs.recommended,
    ...tseslint.configs.recommended,

    // Layer 2: SonarQube 2016 (5.6 LTS ~ 6.x) core quality + SonarJS security hotspots & vulnerabilities
    sonarjs.configs.recommended,

    // Layer 3: Node/Express security rules
    security.configs.recommended,

    {
        files: ["**/*.{ts,mts,cts,js,mjs,cjs}"],
        languageOptions: {
            ecmaVersion: "latest",
            sourceType: "module",
            globals: {
                ...globals.node,
            },
        },
        rules: {
            // Core JS/TS discipline
            eqeqeq: ["error", "always"],
            curly: ["error", "all"],
            "no-var": "error",
            "prefer-const": "error",
            "no-eval": "error",
            "no-implied-eval": "error",
            "no-new-func": "error",
            "no-script-url": "error",
            "no-return-assign": "error",
            "@typescript-eslint/no-unused-vars": [
                "error",
                {
                    argsIgnorePattern: "^_",
                    varsIgnorePattern: "^_",
                    caughtErrorsIgnorePattern: "^_",
                },
            ],
            // Handled by @typescript-eslint/no-unused-vars with ^_ ignorePattern
            "sonarjs/no-unused-vars": "off",

            // SonarQube 2016 (5.6 LTS / 6.x) core maintainability & logic rules (explicitly pinned)
            "sonarjs/cognitive-complexity": ["error", 15], // S3776
            "sonarjs/no-duplicate-string": ["warn", { threshold: 3 }], // S1192
            "sonarjs/no-identical-conditions": "error", // S1862
            "sonarjs/no-identical-expressions": "error", // S1764
            "sonarjs/no-all-duplicated-branches": "error", // S3923
            "sonarjs/no-duplicated-branches": "error", // S1871
            "sonarjs/no-collapsible-if": "error", // S1066
            "sonarjs/no-redundant-boolean": "error", // S1125
            "sonarjs/no-redundant-jump": "error", // S3626
            "sonarjs/no-inverted-boolean-check": "error", // S1940
            "sonarjs/no-unused-collection": "error", // S4030
            "sonarjs/no-dead-store": "error", // S1854
            "sonarjs/no-nested-switch": "error", // S1821
            "sonarjs/no-small-switch": "error", // S1301
            "sonarjs/no-identical-functions": "error", // S4144
            "sonarjs/no-element-overwrite": "error", // S4143
            "sonarjs/no-extra-arguments": "error", // S930
            "sonarjs/no-empty-collection": "error", // S4158
            "sonarjs/no-collection-size-mischeck": "error", // S3981
            "sonarjs/no-use-of-empty-return-value": "error", // S3699
            "sonarjs/non-existent-operator": "error", // S2757
            "sonarjs/no-gratuitous-expressions": "error", // S2589

            // SonarQube security & hotspot rules (explicitly enforced as error)
            "sonarjs/no-hardcoded-passwords": "error", // S2068
            "sonarjs/no-hardcoded-secrets": "error", // S6418
            "sonarjs/hardcoded-secret-signatures": "error",
            "sonarjs/pseudo-random": "error", // S2245
            "sonarjs/hashing": "error", // S4790
            "sonarjs/no-weak-cipher": "error", // S5547
            "sonarjs/no-weak-keys": "error", // S4426
            "sonarjs/encryption-secure-mode": "error", // S5542
            "sonarjs/weak-ssl": "error", // S4423
            "sonarjs/slow-regex": "error", // S5852 (ReDoS)
            "sonarjs/super-linear-regex": "error", // S5852
            "sonarjs/cors": "error", // S5122
            "sonarjs/csrf": "error", // S4502
            "sonarjs/cookie-no-httponly": "error", // S3330
            "sonarjs/insecure-cookie": "error", // S2092
            "sonarjs/insecure-jwt-token": "error", // S5659
            "sonarjs/os-command": "error", // S2076
            "sonarjs/no-os-command-from-path": "error", // S4036
            "sonarjs/code-eval": "error", // S1523
            "sonarjs/sql-queries": "error", // S2077
            "sonarjs/no-clear-text-protocols": "error", // S5332
            "sonarjs/unverified-certificate": "error", // S4830
            "sonarjs/unverified-hostname": "error", // S5527
            "sonarjs/x-powered-by": "error", // S5689
            "sonarjs/xml-parser-xxe": "error", // S2755
            "sonarjs/no-hardcoded-ip": "error", // S1313
            "sonarjs/no-unsafe-unzip": "error", // S5042
            "sonarjs/no-ip-forward": "error", // S5759
            "sonarjs/file-permissions": "error", // S2612
            "sonarjs/no-intrusive-permissions": "error", // S2612

            // eslint-plugin-security: promote core vulnerability checks to error, mute noisy object-injection
            "security/detect-bidi-characters": "error",
            "security/detect-buffer-noassert": "error",
            "security/detect-child-process": "error",
            "security/detect-disable-mustache-escape": "error",
            "security/detect-eval-with-expression": "error",
            "security/detect-invisible-characters": "error",
            "security/detect-new-buffer": "error",
            "security/detect-no-csrf-before-method-override": "error",
            "security/detect-non-literal-fs-filename": "error",
            "security/detect-non-literal-regexp": "error",
            "security/detect-non-literal-require": "error",
            "security/detect-object-injection": "off",
            "security/detect-possible-timing-attacks": "error",
            "security/detect-pseudoRandomBytes": "error",
            "security/detect-unsafe-regex": "error",
        },
    },

    // Layer 4a: Library-wide architectural invariants (src/)
    {
        files: ["src/**/*.ts"],
        rules: {
            "no-console": "error",
            "no-restricted-properties": [
                "error",
                {
                    object: "process",
                    property: "env",
                    message: "Library src/ must not access process.env directly; pass explicit Config via DI.",
                },
            ],
            "no-restricted-imports": [
                "error",
                {
                    paths: LIBRARY_FORBIDDEN_IMPORTS,
                },
            ],
        },
    },

    // Layer 4b: Strict optional-mongoose isolation (all src/ except src/mongoose/** and src/password-reset/mongoose.ts)
    {
        files: [
            "src/index.ts",
            "src/core/**/*.ts",
            "src/express/**/*.ts",
            "src/cli/**/*.ts",
            "src/testing/**/*.ts",
            "src/password-reset/**/*.ts",
        ],
        ignores: ["src/password-reset/mongoose.ts"],
        rules: {
            "no-restricted-imports": [
                "error",
                {
                    paths: NON_MONGOOSE_FORBIDDEN_IMPORTS,
                },
            ],
        },
    },

    // Layer 5a: Build & reference-app CLI scripts (allow local fs/process invocations)
    {
        files: ["scripts/**/*.{js,mjs,cjs,ts}", "examples/reference-app/src/scripts/**/*.ts"],
        rules: {
            "security/detect-non-literal-fs-filename": "off",
            "security/detect-child-process": "off",
            "sonarjs/os-command": "off",
            "sonarjs/no-os-command-from-path": "off",
        },
    },
    {
        files: ["scripts/**/*.{js,mjs,cjs,ts}"],
        rules: {
            "no-console": "off",
        },
    },
    {
        files: ["docs/snippets/**/*.ts"],
        rules: {
            "sonarjs/no-hardcoded-passwords": "off",
            "sonarjs/no-hardcoded-secrets": "off",
            "sonarjs/hardcoded-secret-signatures": "off",
            "sonarjs/no-duplicate-string": "off",
            "sonarjs/no-clear-text-protocols": "off",
            "security/detect-non-literal-fs-filename": "off",
        },
    },
    {
        files: ["docs/.vitepress/**/*.mts"],
        rules: {
            "security/detect-non-literal-fs-filename": "off",
        },
    },

    // Layer 5b: Test files — relax fixture-specific false positives while keeping real bug checks active
    {
        files: ["tests/**/*.ts"],
        rules: {
            "sonarjs/no-hardcoded-passwords": "off",
            "sonarjs/no-hardcoded-secrets": "off",
            "sonarjs/hardcoded-secret-signatures": "off",
            "sonarjs/no-duplicate-string": "off",
            "sonarjs/no-clear-text-protocols": "off",
            "sonarjs/no-hardcoded-ip": "off",
            "sonarjs/cognitive-complexity": "off",
            "sonarjs/no-identical-functions": "off",
            "sonarjs/pseudo-random": "off",
            "sonarjs/os-command": "off",
            "sonarjs/no-os-command-from-path": "off",
            "security/detect-non-literal-fs-filename": "off",
            "security/detect-child-process": "off",
            "security/detect-possible-timing-attacks": "off",
        },
    },

    // Layer 5c: Disable formatting rules that conflict with Prettier (MUST be last)
    eslintConfigPrettier,
);
