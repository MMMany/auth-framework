(function () {
    const THEME_KEY = "auth_framework_docs_theme";
    const BASE_URL_KEY = "auth_framework_docs_base_url";
    const DEFAULT_BASE_URL = "http://localhost:3000";

    function getPreferredTheme() {
        const saved = localStorage.getItem(THEME_KEY);
        if (saved === "light" || saved === "dark") {
            return saved;
        }
        return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
    }

    function applyTheme(theme) {
        document.documentElement.setAttribute("data-theme", theme);
        localStorage.setItem(THEME_KEY, theme);
        const btn = document.getElementById("theme-toggle");
        if (btn) {
            btn.textContent = theme === "dark" ? "라이트 모드" : "다크 모드";
            btn.setAttribute("aria-label", theme === "dark" ? "라이트 모드로 전환" : "다크 모드로 전환");
        }
    }

    function normalizeBaseUrl(raw) {
        const trimmed = (raw || "").trim();
        if (!trimmed) {
            return DEFAULT_BASE_URL;
        }
        return trimmed.replace(/\/+$/, "");
    }

    function applyBaseUrl(url) {
        const normalized = normalizeBaseUrl(url);
        localStorage.setItem(BASE_URL_KEY, normalized);

        const input = document.getElementById("base-url-input");
        if (input && input.value !== normalized) {
            input.value = normalized;
        }

        document.querySelectorAll("code[data-template]").forEach((codeEl) => {
            const template = codeEl.getAttribute("data-template") || "";
            codeEl.textContent = template.replaceAll("{{BASE_URL}}", normalized);
        });

        document.querySelectorAll(".preset-btn").forEach((btn) => {
            const preset = normalizeBaseUrl(btn.getAttribute("data-base-url"));
            btn.classList.toggle("active", preset === normalized);
        });
    }

    function initTheme() {
        applyTheme(getPreferredTheme());
        const btn = document.getElementById("theme-toggle");
        if (btn) {
            btn.addEventListener("click", () => {
                const current = document.documentElement.getAttribute("data-theme") || "light";
                applyTheme(current === "dark" ? "light" : "dark");
            });
        }
    }

    function initBaseUrlSwitcher() {
        const input = document.getElementById("base-url-input");
        if (!input) {
            return;
        }

        document.querySelectorAll("pre > code").forEach((codeEl) => {
            if (codeEl.textContent && codeEl.textContent.includes("{{BASE_URL}}")) {
                codeEl.setAttribute("data-template", codeEl.textContent);
            }
        });

        const initial = localStorage.getItem(BASE_URL_KEY) || DEFAULT_BASE_URL;
        applyBaseUrl(initial);

        input.addEventListener("input", (event) => {
            const value = event.target.value;
            const normalized = normalizeBaseUrl(value);
            localStorage.setItem(BASE_URL_KEY, normalized);
            document.querySelectorAll("code[data-template]").forEach((codeEl) => {
                const template = codeEl.getAttribute("data-template") || "";
                codeEl.textContent = template.replaceAll("{{BASE_URL}}", normalized);
            });
            document.querySelectorAll(".preset-btn").forEach((btn) => {
                const preset = normalizeBaseUrl(btn.getAttribute("data-base-url"));
                btn.classList.toggle("active", preset === normalized);
            });
        });

        document.querySelectorAll(".preset-btn").forEach((btn) => {
            btn.addEventListener("click", () => {
                applyBaseUrl(btn.getAttribute("data-base-url") || DEFAULT_BASE_URL);
            });
        });
    }

    function initCopyButtons() {
        document.querySelectorAll(".copy-btn").forEach((btn) => {
            btn.addEventListener("click", async () => {
                const block = btn.closest(".code-block");
                const codeEl = block ? block.querySelector("pre code") : null;
                if (!codeEl) {
                    return;
                }
                try {
                    await navigator.clipboard.writeText(codeEl.textContent || "");
                    const original = btn.textContent;
                    btn.textContent = "복사됨";
                    btn.classList.add("copied");
                    setTimeout(() => {
                        btn.textContent = original;
                        btn.classList.remove("copied");
                    }, 1500);
                } catch {
                    btn.textContent = "복사 실패";
                }
            });
        });
    }

    function initErrorFilter() {
        const input = document.getElementById("error-filter-input");
        const tbody = document.getElementById("error-table-body");
        const countEl = document.getElementById("error-filter-count");
        if (!input || !tbody) {
            return;
        }

        const rows = Array.from(tbody.querySelectorAll("tr"));
        const update = () => {
            const q = input.value.trim().toLowerCase();
            let visible = 0;
            rows.forEach((row) => {
                const match = !q || (row.textContent || "").toLowerCase().includes(q);
                row.style.display = match ? "" : "none";
                if (match) {
                    visible += 1;
                }
            });
            if (countEl) {
                countEl.textContent = `${visible} / ${rows.length}개 표시`;
            }
        };

        input.addEventListener("input", update);
        update();
    }

    function initSidebar() {
        const sidebar = document.getElementById("sidebar");
        const toggle = document.getElementById("menu-toggle");
        if (toggle && sidebar) {
            toggle.addEventListener("click", () => {
                sidebar.classList.toggle("open");
            });
            sidebar.querySelectorAll("a").forEach((link) => {
                link.addEventListener("click", () => {
                    sidebar.classList.remove("open");
                });
            });
        }

        const navLinks = Array.from(document.querySelectorAll('.sidebar-links a[href^="#"]'));
        const sections = navLinks.map((link) => document.querySelector(link.getAttribute("href"))).filter(Boolean);

        if (sections.length === 0 || !("IntersectionObserver" in window)) {
            return;
        }

        const observer = new IntersectionObserver(
            (entries) => {
                entries.forEach((entry) => {
                    if (entry.isIntersecting) {
                        const id = `#${entry.target.id}`;
                        navLinks.forEach((link) => {
                            link.classList.toggle("active", link.getAttribute("href") === id);
                        });
                    }
                });
            },
            { rootMargin: "-80px 0px -70% 0px", threshold: 0 },
        );

        sections.forEach((sec) => observer.observe(sec));
    }

    document.addEventListener("DOMContentLoaded", () => {
        initTheme();
        initBaseUrlSwitcher();
        initCopyButtons();
        initErrorFilter();
        initSidebar();
    });
})();
