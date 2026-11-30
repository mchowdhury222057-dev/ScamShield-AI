/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** Optional absolute API origin; empty = same origin (Vite proxy / nginx). */
  readonly VITE_API_URL?: string;
  /** Show demo-account quick fill on the login screen (default: true). */
  readonly VITE_SHOW_DEMO_ACCOUNTS?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
