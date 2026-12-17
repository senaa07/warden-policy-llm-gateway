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
      ],
      "no-restricted-globals": [
        "error",
        { name: "localStorage", message: "no tokens or ids in web storage" },
        { name: "sessionStorage", message: "no tokens or ids in web storage" },
      ],
    },
  },
  { files: ["eslint.config.js", "vite.config.ts"], languageOptions: { globals: globals.node } },
);
