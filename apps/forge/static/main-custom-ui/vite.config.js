import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { resolve } from "path";

export default defineConfig({
  plugins: [react()],
  base: "./",
  build: {
    outDir: "build",
    emptyOutDir: true,
    rolldownOptions: {
      input: {
        "entry": resolve(__dirname, "jira-admin-page.html"),
        "entry-2": resolve(__dirname, "jira-issue-panel.html"),
      },
    },
  },
});
