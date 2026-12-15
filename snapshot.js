// خواندن اطلاعات فروشگاه که اپ بازویار به سوپابیس می‌فرستد
const REFRESH_MS = 60000;
const MAX_CHARS = 30000;
let cached = { text: '', at: 0 };

function line(label, value) {
  return value === undefined || value === null || value === '' ? '' : `${label}: ${value}`;
}

function toText(data) {
  const parts = [];
  if (data.shopName) parts.push(`نام فروشگاه: ${data.shopName}`);
  if (data.persona) parts.push(`شخصیت و لحن فروشنده:\n${data.persona}`);
  if (data.knowledge) parts.push(`اطلاعات و قوانین فروشگاه:\n${data.knowledge}`);
  if (Array.isArray(data.products) && data.products.length) {
    const items = data.products.map(p => [
      `- ${p.name || 'بدون نام'}`,
      line('دسته', p.category), line('قیمت', p.price), line('رنگ', p.colors),
      line('سایز', p.sizes), line('موجودی', p.stock), line('توضیح', p.description),
    ].filter(Boolean).join(' | '));
    parts.push(`محصولات:\n${items.join('\n')}`);
  }
  return parts.join('\n\n').slice(0, MAX_CHARS);
}

async function getShopInfo() {
  const url = process.env.SYNC_URL, key = process.env.SYNC_KEY;
  if (!url || !key) return '';
    if (!url.startsWith('https://')) return '';
  if (Date.now() - cached.at < REFRESH_MS) return cached.text;
  cached.at = Date.now(); // در صورت خطا هم تا یک دقیقه دوباره تلاش نمی‌کند
  try {
    const res = await fetch(url, { headers: { 'x-sync-key': key }, signal: AbortSignal.timeout(15000) });
    if (res.ok) {
      const rows = await res.json();
      if (rows[0]?.data) cached.text = toText(rows[0].data);
    }
  } catch (e) { /* آخرین نسخه‌ی سالم نگه داشته می‌شود */ }
  return cached.text;
}

module.exports = { getShopInfo, toText };
