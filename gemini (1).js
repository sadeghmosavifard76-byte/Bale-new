const fs = require('fs');
const path = require('path');
const config = require('./config');
const { getShopInfo } = require('./snapshot');

const base = fs.readFileSync(path.join(__dirname, 'shop.txt'), 'utf8');

async function generate(contents) {
  const info = await getShopInfo();
  const system = info ? `${base}\n\n${info}` : base;
  const res = await fetch(`${config.geminiBase}/v1beta/models/${config.model}:generateContent`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-goog-api-key': config.geminiKey },
    body: JSON.stringify({ systemInstruction: { parts: [{ text: system }] }, contents }),
    signal: AbortSignal.timeout(60000),
  });
  const raw = await res.text();
  if (!res.ok) throw new Error(`Gemini ${res.status}: ${raw.slice(0, 200)}`);
  const parts = JSON.parse(raw).candidates?.[0]?.content?.parts || [];
  const answer = parts.map(p => p.text || '').join('').trim();
  if (!answer) throw new Error('Gemini: empty answer');
  return answer;
}

module.exports = { generate };
