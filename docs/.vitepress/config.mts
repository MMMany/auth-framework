import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig, type DefaultTheme } from "vitepress";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const TYPEDOC_SIDEBAR_PATH = path.resolve(__dirname, "../api/typedoc-sidebar.json");

function loadTypedocSidebar(): DefaultTheme.SidebarItem[] {
    if (!existsSync(TYPEDOC_SIDEBAR_PATH)) {
        return [];
    }
    try {
        const raw = readFileSync(TYPEDOC_SIDEBAR_PATH, "utf8");
        return JSON.parse(raw) as DefaultTheme.SidebarItem[];
    } catch {
        return [];
    }
}

function resolveBasePath(): string {
    if (process.env.DOCS_BASE) {
        return process.env.DOCS_BASE;
    }
    const repo = process.env.GITHUB_REPOSITORY;
    if (repo && repo.includes("/")) {
        const repoName = repo.split("/")[1];
        if (repoName) {
            return `/${repoName}/`;
        }
    }
    return "/";
}

const typedocSidebar = loadTypedocSidebar();

export default defineConfig({
    lang: "ko-KR",
    title: "auth-framework",
    description: "Express 5 + Mongoose 업무용 서비스를 위한 JWT 인증·가입 승인·Append-only RBAC TypeScript 라이브러리",
    base: resolveBasePath(),
    cleanUrls: true,
    lastUpdated: true,
    srcExclude: ["superpowers/**", "snippets/**"],

    themeConfig: {
        search: {
            provider: "local",
            options: {
                translations: {
                    button: {
                        buttonText: "문서 검색",
                        buttonAriaLabel: "문서 검색",
                    },
                    modal: {
                        noResultsText: "검색 결과가 없습니다",
                        resetButtonTitle: "검색어 지우기",
                        footer: {
                            selectText: "선택",
                            navigateText: "이동",
                            closeText: "닫기",
                        },
                    },
                },
            },
        },

        nav: [
            { text: "가이드", link: "/guide/getting-started", activeMatch: "/guide/" },
            { text: "레퍼런스", link: "/reference/subpaths", activeMatch: "/reference/" },
            { text: "API 문서", link: "/api/", activeMatch: "/api/" },
        ],

        sidebar: [
            {
                text: "가이드",
                items: [
                    { text: "빠른 시작", link: "/guide/getting-started" },
                    { text: "아키텍처 & Subpath 경계", link: "/guide/architecture" },
                    { text: "Express 5 통합 (AuthKit)", link: "/guide/express-integration" },
                    { text: "영속성 & 확장 (Mongoose / Redis)", link: "/guide/persistence-and-extensibility" },
                    { text: "비밀번호 초기화 & 메일", link: "/guide/password-reset" },
                    { text: "운영 CLI & 테스트 하네스", link: "/guide/cli-and-testing" },
                    { text: "보안 모델 & 가드레일", link: "/guide/security" },
                ],
            },
            {
                text: "자동 생성 레퍼런스",
                items: [
                    { text: "Subpath Exports & 의존성", link: "/reference/subpaths" },
                    { text: "ErrorCode 레퍼런스", link: "/reference/error-codes" },
                    { text: "기본 Auth 단위 권한", link: "/reference/default-permissions" },
                ],
            },
            {
                text: "TypeScript API 레퍼런스",
                collapsed: false,
                items: [{ text: "전체 모듈 개요", link: "/api/" }, ...typedocSidebar],
            },
        ],

        socialLinks: [{ icon: "github", link: "https://github.com/MMMany/auth-framework" }],

        outline: {
            level: [2, 3],
            label: "이 페이지 목차",
        },

        docFooter: {
            prev: "이전 문서",
            next: "다음 문서",
        },

        lastUpdated: {
            text: "최종 수정",
        },

        darkModeSwitchLabel: "테마 전환",
        lightModeSwitchTitle: "라이트 모드로 전환",
        darkModeSwitchTitle: "다크 모드로 전환",
        sidebarMenuLabel: "메뉴",
        returnToTopLabel: "맨 위로",
    },
});
