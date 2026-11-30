import { z } from 'zod';

const email = z.string().trim().toLowerCase().email('Enter a valid email').max(254);

export const registerSchema = z.object({
  email,
  password: z
    .string()
    .min(10, 'Password must be at least 10 characters')
    .max(128)
    .refine((p) => /[A-Za-z]/.test(p) && /\d/.test(p), 'Password must contain letters and numbers'),
  displayName: z.string().trim().min(2).max(60),
});

export const loginSchema = z.object({
  email,
  password: z.string().min(1).max(128),
});

export type RegisterInput = z.infer<typeof registerSchema>;
export type LoginInput = z.infer<typeof loginSchema>;
