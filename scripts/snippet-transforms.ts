import { transformSync } from "esbuild";
import prettier, { type Options as PrettierOptions } from "prettier";
import ts from "typescript";

export type SnippetTab = "ts" | "esm" | "cjs";

export const VALID_SNIPPET_TABS: readonly SnippetTab[] = ["ts", "esm", "cjs"];

const TAB_LABELS: Readonly<Record<SnippetTab, { fenceLang: string; label: string }>> = {
    ts: { fenceLang: "ts", label: "TS" },
    esm: { fenceLang: "js", label: "JS (ESModule)" },
    cjs: { fenceLang: "js", label: "JS (CommonJS)" },
};

interface TextReplacement {
    start: number;
    end: number;
    text: string;
}

function formatCode(code: string, parser: "typescript" | "babel", prettierOptions: PrettierOptions): Promise<string> {
    return prettier
        .format(code, {
            ...prettierOptions,
            parser,
        })
        .then((formatted) => formatted.trim());
}

function ensureBlankLineAfterImports(code: string): string {
    const sourceFile = ts.createSourceFile("snippet.js", code, ts.ScriptTarget.ESNext, true, ts.ScriptKind.JS);
    let lastImportIdx = -1;
    for (let i = 0; i < sourceFile.statements.length; i += 1) {
        const stmt = sourceFile.statements[i];
        const isImport = ts.isImportDeclaration(stmt);
        const isRequire =
            ts.isVariableStatement(stmt) &&
            stmt.declarationList.declarations.every(
                (decl) =>
                    decl.initializer &&
                    ts.isCallExpression(decl.initializer) &&
                    ts.isIdentifier(decl.initializer.expression) &&
                    decl.initializer.expression.text === "require",
            );
        if (isImport || isRequire) {
            lastImportIdx = i;
        } else {
            break;
        }
    }
    if (lastImportIdx === -1 || lastImportIdx >= sourceFile.statements.length - 1) {
        return code;
    }
    const splitPos = sourceFile.statements[lastImportIdx].getEnd();
    const after = code.slice(splitPos);
    if (after.startsWith("\n\n")) {
        return code;
    }
    return `${code.slice(0, splitPos)}\n\n${after.replace(/^\r?\n/, "")}`;
}

export async function transpileTsToEsm(tsCode: string, prettierOptions: PrettierOptions): Promise<string> {
    const result = ts.transpileModule(tsCode, {
        compilerOptions: {
            target: ts.ScriptTarget.ESNext,
            module: ts.ModuleKind.ESNext,
            removeComments: false,
            verbatimModuleSyntax: false,
            isolatedModules: false,
        },
        reportDiagnostics: true,
    });

    const errors = (result.diagnostics ?? []).filter((d) => d.category === ts.DiagnosticCategory.Error);
    if (errors.length > 0) {
        const msg = errors.map((d) => ts.flattenDiagnosticMessageText(d.messageText, "\n")).join("; ");
        throw new Error(`TypeScript transpilation failed: ${msg}`);
    }

    const formatted = await formatCode(result.outputText, "babel", prettierOptions);
    return ensureBlankLineAfterImports(formatted);
}

function formatNamedBindings(namedBindings: ts.NamedImportBindings): { kind: "namespace" | "named"; text: string } {
    if (ts.isNamespaceImport(namedBindings)) {
        return { kind: "namespace", text: namedBindings.name.text };
    }
    const specifiers = namedBindings.elements.map((el) =>
        el.propertyName ? `${el.propertyName.text}: ${el.name.text}` : el.name.text,
    );
    return { kind: "named", text: `{ ${specifiers.join(", ")} }` };
}

function renderImportAsRequire(stmt: ts.ImportDeclaration): string {
    const specifier = ts.isStringLiteral(stmt.moduleSpecifier) ? stmt.moduleSpecifier.text : "";
    const reqExpr = `require(${JSON.stringify(specifier)})`;
    const clause = stmt.importClause;

    if (!clause) {
        return `${reqExpr};`;
    }

    const lines: string[] = [];
    if (clause.name) {
        lines.push(`const ${clause.name.text} = ${reqExpr};`);
    }
    if (clause.namedBindings) {
        const binding = formatNamedBindings(clause.namedBindings);
        lines.push(`const ${binding.text} = ${reqExpr};`);
    }
    return lines.join("\n");
}

function collectExportedDeclarationNames(stmt: ts.Statement): string[] {
    if ((ts.isFunctionDeclaration(stmt) || ts.isClassDeclaration(stmt)) && stmt.name) {
        return [stmt.name.text];
    }
    if (ts.isVariableStatement(stmt)) {
        const names: string[] = [];
        for (const decl of stmt.declarationList.declarations) {
            if (ts.isIdentifier(decl.name)) {
                names.push(decl.name.text);
            }
        }
        return names;
    }
    return [];
}

function findExportModifier(stmt: ts.Statement): ts.ModifierLike | undefined {
    if (!ts.canHaveModifiers(stmt)) {
        return undefined;
    }
    return ts.getModifiers(stmt)?.find((mod) => mod.kind === ts.SyntaxKind.ExportKeyword);
}

function collectCjsTransformEdits(sourceFile: ts.SourceFile): {
    replacements: TextReplacement[];
    exportedEntries: string[];
} {
    const replacements: TextReplacement[] = [];
    const exportedEntries: string[] = [];

    for (const stmt of sourceFile.statements) {
        if (ts.isImportDeclaration(stmt)) {
            replacements.push({
                start: stmt.getStart(sourceFile),
                end: stmt.getEnd(),
                text: renderImportAsRequire(stmt),
            });
            continue;
        }

        if (ts.isExportDeclaration(stmt) && stmt.exportClause && ts.isNamedExports(stmt.exportClause)) {
            for (const el of stmt.exportClause.elements) {
                exportedEntries.push(el.propertyName ? `${el.name.text}: ${el.propertyName.text}` : el.name.text);
            }
            replacements.push({ start: stmt.getStart(sourceFile), end: stmt.getEnd(), text: "" });
            continue;
        }

        const exportModifier = findExportModifier(stmt);
        if (exportModifier) {
            exportedEntries.push(...collectExportedDeclarationNames(stmt));
            replacements.push({
                start: exportModifier.getStart(sourceFile),
                end: exportModifier.getEnd(),
                text: "",
            });
        }
    }

    return { replacements, exportedEntries };
}

export async function convertEsmToCjs(esmCode: string, prettierOptions: PrettierOptions): Promise<string> {
    const sourceFile = ts.createSourceFile("snippet.mjs", esmCode, ts.ScriptTarget.ESNext, true, ts.ScriptKind.JS);
    const { replacements, exportedEntries } = collectCjsTransformEdits(sourceFile);

    let transformed = esmCode;
    for (const edit of [...replacements].sort((a, b) => b.start - a.start)) {
        transformed = transformed.slice(0, edit.start) + edit.text + transformed.slice(edit.end);
    }

    if (exportedEntries.length > 0) {
        transformed = `${transformed.trimEnd()}\n\nmodule.exports = { ${exportedEntries.join(", ")} };\n`;
    }

    const formatted = await formatCode(transformed, "babel", prettierOptions);
    return ensureBlankLineAfterImports(formatted);
}

export function validateJsSyntax(code: string, format: "esm" | "cjs", label: string): void {
    try {
        transformSync(code, {
            loader: "js",
            format,
            target: "node24",
        });
        if (format === "cjs") {
            const sf = ts.createSourceFile("snippet.cjs", code, ts.ScriptTarget.ESNext, false, ts.ScriptKind.JS);
            const hasEsmSyntax = sf.statements.some(
                (stmt) =>
                    ts.isImportDeclaration(stmt) ||
                    ts.isExportDeclaration(stmt) ||
                    ts.isExportAssignment(stmt) ||
                    findExportModifier(stmt) !== undefined,
            );
            if (hasEsmSyntax) {
                throw new Error("Generated CommonJS snippet still contains ESM import/export syntax");
            }
        }
    } catch (error) {
        const reason = error instanceof Error ? error.message : String(error);
        throw new Error(`Invalid generated ${format.toUpperCase()} syntax in snippet "${label}": ${reason}`, {
            cause: error,
        });
    }
}

export async function renderSnippetBlock(options: {
    rawCode: string;
    fenceLang: string;
    tabs?: readonly SnippetTab[];
    prettierOptions: PrettierOptions;
    label: string;
}): Promise<string[]> {
    const { rawCode, fenceLang, tabs, prettierOptions, label } = options;

    if (!tabs || tabs.length === 0) {
        return ["", `\`\`\`${fenceLang}`, rawCode, "```", ""];
    }

    const tsFormatted = await formatCode(rawCode, "typescript", prettierOptions);
    const esmFormatted =
        tabs.includes("esm") || tabs.includes("cjs") ? await transpileTsToEsm(tsFormatted, prettierOptions) : "";
    const cjsFormatted = tabs.includes("cjs") ? await convertEsmToCjs(esmFormatted, prettierOptions) : "";

    if (tabs.includes("esm")) {
        validateJsSyntax(esmFormatted, "esm", label);
    }
    if (tabs.includes("cjs")) {
        validateJsSyntax(cjsFormatted, "cjs", label);
    }

    const codeByTab: Record<SnippetTab, string> = {
        ts: tsFormatted,
        esm: esmFormatted,
        cjs: cjsFormatted,
    };

    const lines: string[] = ["", "::: code-group", ""];
    for (const tab of tabs) {
        const meta = TAB_LABELS[tab];
        lines.push(`\`\`\`${meta.fenceLang} [${meta.label}]`, codeByTab[tab], "```", "");
    }
    lines.push(":::", "");
    return lines;
}
