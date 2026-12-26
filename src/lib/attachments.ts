/**
 * اسم المرفق يصل من العميل، فلا نثق به: نقبل فقط الصيغة التي يولّدها
 * مسار الرفع، وبمعرّف المستخدم نفسه. يمنع path traversal والوصول
 * لملفات مستخدمين آخرين.
 */
export function isOwnAttachment(name: string, userId: number): boolean {
  const match = /^(\d+)-[0-9a-f]{32}\.(pdf|jpg|png)$/.exec(name);
  return match !== null && Number(match[1]) === userId;
}
