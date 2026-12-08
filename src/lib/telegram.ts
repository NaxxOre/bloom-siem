import { db } from '@/lib/db'

export async function notifyTelegram(message: string): Promise<boolean> {
  const config = await db.telegramConfig.findFirst()
  if (!config || !config.enabled) return false
  try {
    const res = await fetch(`https://api.telegram.org/bot${config.botToken}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: config.chatId,
        text: message,
        parse_mode: 'HTML',
        disable_web_page_preview: true,
      }),
      signal: AbortSignal.timeout(5000),
    })
    const data = await res.json()
    return Boolean(data.ok)
  } catch {
    return false
  }
}
