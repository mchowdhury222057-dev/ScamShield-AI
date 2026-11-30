import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
    clearMocks: true,
    env: {
      NODE_ENV: 'test',
      DATABASE_URL: 'postgresql://test:test@localhost:6543/postgres?pgbouncer=true',
      DIRECT_URL: 'postgresql://test:test@localhost:5432/postgres',
      SUPABASE_URL: 'https://test-project.supabase.co',
      SUPABASE_SERVICE_ROLE_KEY: 'test-service-role-key',
      JWT_ACCESS_SECRET: 'test-access-secret-test-access-secret-0123456789',
      JWT_REFRESH_SECRET: 'test-refresh-secret-test-refresh-secret-012345678',
      // 32 bytes of 0x01, base64
      FIELD_ENCRYPTION_KEY: 'AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=',
      AI_SERVICE_URL: 'http://ai-service.test:8000',
      INTERNAL_SERVICE_KEY: 'test-internal-service-key-123456',
      BCRYPT_ROUNDS: '4',
    },
  },
});
