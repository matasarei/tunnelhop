import { defineConfig } from "vite";
import { sveltekit } from "@sveltejs/kit/vite";
import adapter from "@sveltejs/adapter-static";
import { vitePreprocess } from "@sveltejs/vite-plugin-svelte";
// @ts-expect-error type error without @types/node package
import process from "node:process";
const host = process.env.TAURI_DEV_HOST;

// https://vite.dev/config/
export default defineConfig(() => ({
  plugins: [
    // SvelteKit 3 reads its configuration here; svelte.config.js is no longer supported.
    // Tauri has no Node.js server to do proper SSR, so adapter-static with a fallback to
    // index.html puts the site in SPA mode.
    // See: https://svelte.dev/docs/kit/single-page-apps
    // See: https://v2.tauri.app/start/frontend/sveltekit/
    sveltekit({
      preprocess: vitePreprocess(),
      compilerOptions: {
        // Fluent's buttons are buttons: role, focus and Enter/Space come with the element,
        // which Svelte cannot see. Only these two checks, only on fluent-* elements.
        warningFilter: (warning) =>
          !(
            [
              "a11y_click_events_have_key_events",
              "a11y_no_static_element_interactions",
            ].includes(warning.code) && warning.message.includes("<fluent-")
          ),
      },
      adapter: adapter({
        fallback: "index.html",
      }),
    }),
  ],

  // Vite options tailored for Tauri development and only applied in `tauri dev` or `tauri build`
  //
  // 1. prevent Vite from obscuring rust errors
  clearScreen: false,
  // 2. tauri expects a fixed port, fail if that port is not available
  server: {
    port: 1420,
    strictPort: true,
    host: host || "127.0.0.1",
    hmr: host
      ? {
          protocol: "ws",
          host,
          port: 1421,
        }
      : undefined,
    watch: {
      // 3. tell Vite to ignore watching `src-tauri`
      ignored: ["**/src-tauri/**"],
    },
  },
}));
