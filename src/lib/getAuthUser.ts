import { NextRequest } from "next/server";
import { verifyToken, AUTH_COOKIE_NAME, type TokenPayload } from "./auth";
import { getTokenVersion } from "./repositories/userRepository";

/** يستخرج بيانات المستخدم المسجل دخوله من الكوكي، أو null إن لم يكن مسجلاً */
export function getAuthUser(request: NextRequest): TokenPayload | null {
  const token = request.cookies.get(AUTH_COOKIE_NAME)?.value;
  if (!token) return null;
  const payload = verifyToken(token);
  if (!payload) return null;
  // توكن صدر قبل تغيير كلمة المرور لم يعد صالحاً
  const current = getTokenVersion(payload.userId);
  return current === (payload.tokenVersion ?? 0) ? payload : null;
}
