// همه تنظیمات از متغیرهای محیطی؛ هیچ رمزی در کد نیست.
const env = process.env;
const config = {
  token: env.BALE_TOKEN,
  geminiKey: env.GEMINI_API_KEY,
  geminiBase: (env.GEMINI_BASE_URL || 'https://uivlfxbtrsxwmolgrkjr.supabase.co/functions/v1/Gemini-relay').replace(/\/+$/, ''),
  model: env.GEMINI_MODEL || 'gemini-2.5-flash',
  port: Number(env.PORT) || 3000,
  maxInput: 1000,      // حداکثر طول پیام مشتری
  maxPerMinute: 8,     // سقف پیام هر مشتری در دقیقه
  historyTurns: 10,
  maxChats: 500,
};

// حذف رمزها از متن خطا پیش از ثبت در لاگ
config.redact = text => [config.token, config.geminiKey]
  .filter(Boolean)
  .reduce((out, secret) => out.split(secret).join('***'), String(text));

module.exports = config;
