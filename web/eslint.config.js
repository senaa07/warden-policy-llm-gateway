import js from "@eslint/js";
import globals from "globals";
import react from "eslint-plugin-react";
import reactHooks from "eslint-plugin-react-hooks";
import tseslint from "typescript-eslint";

const banned = (name) => ({ property: name, message: `${name} is not allowed (spec §6)` });

export default tseslint.config(
  { ignores: ["dist", "node_modules", "test-results", "playwright-report"] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ["**/*.{ts,tsx}"],
    languageOptions: { globals: { ...globals.browser } },
    plugins: { react, "react-hooks": reactHooks },
    rules: {
      ...reactHooks.configs.recommended.rules,
      "react/no-danger": "error",
      "no-eval": "error",
      "no-new-func": "error",
      "no-restricted-properties": [
        "error",
        banned("innerHTML"),
        banned("outerHTML"),
        banned("localStorage"),
        banned("sessionStorage"),
        banned("cookie"),
        banned("insertAdjacentHTML"),
        { object: "document", property: "write", message: "document.write is not allowed" },
        { object: "document", property: "writeln", message: "document.writeln is not allowed" },
      ],
      "no-implied-eval": "off",
      "@typescript-eslint/no-implied-eval": "off",
      "no-restricted-syntax": [
        "error",
        {
          selector:
            "CallExpression[callee.object.name=/^(window|globalThis|self)$/][callee.property.name=/^(setTimeout|setInterval)$/][arguments.0.type=/^(Literal|TemplateLiteral)$/]",
          message: "string-form setTimeout/setInterval is eval",
        },
        {
          selector:
            "CallExpression[callee.name=/^(setTimeout|setInterval)$/][arguments.0.type='Literal']",
          message: "string-form setTimeout/setInterval is eval",
        },
        {
          selector:
            "CallExpression[callee.name=/^(setTimeout|setInterval)$/][arguments.0.type='TemplateLiteral']",
          message: "string-form setTimeout/setInterval is eval",
        },
      ],
      "no-restricted-imports": [
        "error",
        {
          patterns: [
            {
              group: [
                "@radix-ui/react-dialog",
                "@radix-ui/react-alert-dialog",
                "@radix-ui/react-select",
                "@radix-ui/react-dropdown-menu",
                "@radix-ui/react-popover",
                "@radix-ui/react-tooltip",
                "@radix-ui/react-hover-card",
                "@radix-ui/react-context-menu",
                "@radix-ui/react-menubar",
                "@radix-ui/react-navigation-menu",
                "@radix-ui/react-scroll-area",
                "@radix-ui/react-toast",
              ],
              message: "these inject <style> (react-remove-scroll); CSP style-src 'self' (R12)",
            },
          ],
          paths: [
            {
              name: "radix-ui",
              importNames: [
                "Dialog",
                "AlertDialog",
                "Select",
                "DropdownMenu",
                "Popover",
                "Tooltip",
                "HoverCard",
                "ContextMenu",
                "Menubar",
                "NavigationMenu",
                "ScrollArea",
                "Toast",
              ],
              message: "these inject <style> (react-remove-scroll); CSP style-src 'self' (R12)",
            },
          ],
        },
      ],
      "no-restricted-globals": [
        "error",
        { name: "localStorage", message: "no tokens or ids in web storage" },
        { name: "sessionStorage", message: "no tokens or ids in web storage" },
      ],
    },
  },
  {
    files: ["eslint.config.js", "vite.config.ts", "playwright.config.ts"],
    languageOptions: { globals: globals.node },
  },
  {
    // The e2e reads cookie and web storage to assert the app leaves nothing there.
    files: ["e2e/**/*.ts"],
    languageOptions: { globals: { ...globals.node, ...globals.browser } },
    rules: { "no-restricted-properties": "off", "no-restricted-globals": "off" },
  },
);
