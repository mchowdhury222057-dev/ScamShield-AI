import type { PrismaClient } from '@prisma/client';
import { mockDeep } from 'vitest-mock-extended';

/** Factory for `vi.mock('../src/lib/prisma', ...)`. */
export function prismaModule() {
  return { prisma: mockDeep<PrismaClient>() };
}
